//! Integration tests for the `diff-cli session` job protocol front-end (G2.2).
//!
//! Every test spawns the real compiled `diff-cli` binary via
//! `CARGO_BIN_EXE_diff-cli` and drives it through JSONL stdin. All fixtures are
//! inline CSV/text inputs; no mocks and no external files are required.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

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

/// Protocol stdout purity: every line is one JSON object, no blank lines.
fn jsonl_replies(output: &Output) -> (Vec<String>, Vec<Value>) {
    let text = stdout_text(output);
    let mut raw = Vec::new();
    let mut parsed = Vec::new();
    for line in text.lines() {
        assert!(
            !line.trim().is_empty(),
            "session stdout must not contain blank lines: {text:?}"
        );
        assert!(
            line.trim_start().starts_with('{'),
            "session stdout line must be a JSON object: {line:?}"
        );
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("session reply must parse: {err}; line={line:?}"));
        raw.push(line.to_string());
        parsed.push(value);
    }
    (raw, parsed)
}

// ---------------------------------------------------------------------------
// Fixture builders (diff-sdk/2 session envelope around SdkRequest)
// ---------------------------------------------------------------------------

const CHANGE_COUNT: usize = 37;

fn csv_37_left() -> String {
    let mut text = String::from("id,score\n");
    for row in 0..CHANGE_COUNT {
        text.push_str(&format!("k{row:02},0.00\n"));
    }
    text
}

fn csv_37_right() -> String {
    let mut text = String::from("id,score\n");
    for row in 0..CHANGE_COUNT {
        text.push_str(&format!("k{row:02},1.00\n"));
    }
    text
}

fn csv_37_request() -> Value {
    json!({
        "format": "csv",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": "session-csv-37",
            "scope": "session.csv",
            "left": {"locator": "left.csv"},
            "right": {"locator": "right.csv"},
            "mode": "semantic",
            "profile": {"id": "csv-score", "rule_revision": "1"},
            "rules": {
                "text": {"ignore_case": false, "ignore_line_endings": true},
                "csv": {
                    "key": "id",
                    "key_type": "text",
                    "order": "unordered",
                    "column": "score",
                    "type": "decimal",
                    "absolute_tolerance": "0.05",
                    "duplicate_keys": "ambiguous"
                }
            },
            "options": {"include_changes": true},
            "limits": {
                "read_bytes": 67_108_864u64,
                "decode_item_bytes": 4_194_304u64,
                "return_bytes": 4_194_304u64,
                "max_changes": 10_000u64,
                "time_ms": 60_000u64
            },
            "fallbacks": {"allow_byte_fallback_on_decode_error": true}
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": csv_37_left()},
            "right": {"encoding": "utf8", "data": csv_37_right()}
        }
    })
}

fn text_request(request_id: &str, scope: &str) -> Value {
    json!({
        "format": "text",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": request_id,
            "scope": scope,
            "left": {"locator": "left.txt"},
            "right": {"locator": "right.txt"},
            "mode": "semantic",
            "profile": {"id": "text/default", "rule_revision": "1"},
            "rules": {"text": {"ignore_case": false, "ignore_line_endings": true}},
            "options": {"include_changes": true},
            "limits": {
                "read_bytes": 67_108_864u64,
                "decode_item_bytes": 4_194_304u64,
                "return_bytes": 4_194_304u64,
                "max_changes": 10_000u64,
                "time_ms": 60_000u64
            },
            "fallbacks": {"allow_byte_fallback_on_decode_error": true}
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": "alpha\nbeta\n"},
            "right": {"encoding": "utf8", "data": "alpha\ngamma\n"}
        }
    })
}

fn envelope(op: &str, command_id: &str, extra: Value) -> Value {
    let mut object = json!({
        "protocol_version": "diff-sdk/2",
        "schema_version": "diff-engine/1",
        "op": op,
        "command_id": command_id
    });
    if let (Some(target), Some(source)) = (object.as_object_mut(), extra.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    } else {
        panic!("envelope extras must be a JSON object");
    }
    object
}

fn job_create(command_id: &str, request: Value, options: Option<Value>) -> Value {
    let mut extra = json!({"request": request});
    if let Some(options) = options {
        extra["options"] = options;
    }
    envelope("job.create", command_id, extra)
}

fn next_page(command_id: &str, job_id: &str, extra: Value) -> Value {
    let mut fields = json!({"job_id": job_id});
    if let (Some(target), Some(source)) = (fields.as_object_mut(), extra.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    }
    envelope("next_page", command_id, fields)
}

fn job_status(command_id: &str, job_id: &str) -> Value {
    envelope("job.status", command_id, json!({"job_id": job_id}))
}

fn job_release(command_id: &str, job_id: &str) -> Value {
    envelope("release", command_id, json!({"job_id": job_id}))
}

fn job_cancel(command_id: &str, job_id: &str, wait_ms: u64) -> Value {
    envelope(
        "cancel",
        command_id,
        json!({"job_id": job_id, "wait_ms": wait_ms}),
    )
}

fn line_of(value: &Value) -> String {
    serde_json::to_string(value).expect("serialize session line")
}

fn assert_envelope_base(reply: &Value, op: &str, command_id: &str, framing_ok: bool, ok: bool) {
    assert_eq!(reply["protocol_version"], "diff-sdk/2", "reply: {reply}");
    assert_eq!(reply["schema_version"], "diff-engine/1", "reply: {reply}");
    assert_eq!(reply["op"], op, "reply: {reply}");
    assert_eq!(reply["command_id"], command_id, "reply: {reply}");
    assert_eq!(reply["framing_ok"], framing_ok, "reply: {reply}");
    assert_eq!(reply["ok"], ok, "reply: {reply}");
}

fn error_code(reply: &Value) -> &str {
    reply["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("reply must carry error.code: {reply}"))
}

/// Normalize `CancelOutcome` serialization (string or tagged object) to a
/// lowercase textual form for tolerant assertions.
fn outcome_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.to_ascii_lowercase(),
        Value::Object(map) => map
            .keys()
            .map(|key| key.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(","),
        other => other.to_string().to_ascii_lowercase(),
    }
}

// ---------------------------------------------------------------------------
// 1. Full JSONL session sequence (valid commands, domain errors, framing errors)
// ---------------------------------------------------------------------------

#[test]
fn session_jsonl_sequence_paginates_releases_and_reports_framing_errors() {
    let mut input = String::new();

    // Blank / whitespace-only lines are ignored and produce no reply.
    input.push('\n');
    input.push_str("   \n");

    // 1. job.create: 37-change CSV.
    input.push_str(&line_of(&job_create(
        "create-1",
        csv_37_request(),
        Some(json!({"ttl_ms": 300_000})),
    )));
    input.push('\n');
    input.push_str(" \t \n");

    // 2. job.status: job-1 exists and is queued/running/completed.
    input.push_str(&line_of(&job_status("status-1", "job-1")));
    input.push('\n');

    // 3. next_page: waits for completion and returns all 37 changes.
    input.push_str(&line_of(&next_page(
        "page-1",
        "job-1",
        json!({
            "wait_ms": 30_000,
            "limit": {"max_items": 64, "max_bytes": 1_048_576}
        }),
    )));
    input.push('\n');

    // 4. job.status after page.
    input.push_str(&line_of(&job_status("status-2", "job-1")));
    input.push('\n');

    // 5. release job-1.
    input.push_str(&line_of(&job_release("release-1", "job-1")));
    input.push('\n');

    // 6. next_page after release: domain error job_released (framing valid).
    input.push_str(&line_of(&next_page("page-2", "job-1", json!({}))));
    input.push('\n');

    // 7. job.status unknown job: domain error job_not_found (framing valid).
    input.push_str(&line_of(&job_status("status-unknown", "job-missing")));
    input.push('\n');

    // 8. job.create: small text job job-2.
    input.push_str(&line_of(&job_create(
        "create-2",
        text_request("session-cancel", "cancel.txt"),
        None,
    )));
    input.push('\n');

    // 9/10. cancel then repeat cancel on job-2.
    input.push_str(&line_of(&job_cancel("cancel-1", "job-2", 5_000)));
    input.push('\n');
    input.push_str(&line_of(&job_cancel("cancel-2", "job-2", 5_000)));
    input.push('\n');

    // 11. invalid op: framing error.
    input.push_str(&line_of(&envelope(
        "bogus",
        "bad-op",
        json!({"job_id": "job-1"}),
    )));
    input.push('\n');

    // 12. wrong protocol version: framing error.
    input.push_str(&line_of(&json!({
        "protocol_version": "diff-sdk/1",
        "schema_version": "diff-engine/1",
        "op": "job.status",
        "command_id": "bad-version",
        "job_id": "job-1"
    })));
    input.push('\n');

    // 13. malformed JSON: framing error.
    input.push_str("{not valid json\n");

    let out = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&out),
        1,
        "framing errors must make session exit 1; stderr: {}",
        stderr_text(&out)
    );
    let (raw_lines, replies) = jsonl_replies(&out);
    assert_eq!(
        replies.len(),
        13,
        "exactly one reply per non-blank line; odd replies: {raw_lines:#?}"
    );

    // 1. job.create
    let create = &replies[0];
    assert_envelope_base(create, "job.create", "create-1", true, true);
    assert_eq!(create["job_id"], "job-1");
    assert_eq!(create["data"]["job_id"], "job-1");
    let created_state = create["data"]["state"].as_str().expect("state string");
    assert!(
        matches!(created_state, "queued" | "running" | "completed"),
        "unexpected job.create state: {created_state}"
    );

    // 2. job.status while queued/running/completed
    let early_status = &replies[1];
    assert_envelope_base(early_status, "job.status", "status-1", true, true);
    assert_eq!(early_status["data"]["job_id"], "job-1");
    let early_state = early_status["data"]["state"]
        .as_str()
        .expect("early state string");
    assert!(
        matches!(early_state, "queued" | "running" | "completed"),
        "unexpected early state: {early_state}"
    );

    // 3. next_page returns all 37 changes
    let page = &replies[2];
    assert_envelope_base(page, "next_page", "page-1", true, true);
    assert_eq!(page["job_id"], "job-1");
    let data = &page["data"];
    assert_eq!(data["status"], "completed", "page: {data}");
    assert_eq!(data["total_changes"], 37, "page: {data}");
    assert_eq!(data["available_changes"], 37, "page: {data}");
    assert_eq!(data["changes_truncated"], false, "page: {data}");
    assert_eq!(data["cursor_provided"], false, "page: {data}");
    let page_obj = &data["page"];
    assert_eq!(page_obj["order_version"], "path-then-ordinal-v1");
    assert_eq!(page_obj["start_ordinal"], 0);
    assert_eq!(page_obj["end_ordinal_exclusive"], 37);
    assert_eq!(page_obj["has_more"], false, "page: {page_obj}");
    assert!(page_obj["next_cursor"].is_null(), "page: {page_obj}");
    assert_eq!(page_obj["limit_applied"]["max_items"], 64);
    let items = page_obj["items"].as_array().expect("page items array");
    assert_eq!(items.len(), 37, "all 37 changes in one page");
    for (index, item) in items.iter().enumerate() {
        assert_eq!(item["ordinal"], index as u64, "ordinal order: {item}");
        assert!(
            item["change_index"].is_u64(),
            "change_index must be an integer: {item}"
        );
        assert_eq!(item["path"], "session.csv", "normalized scope: {item}");
        assert!(item["change"].is_object(), "change payload: {item}");
        assert_eq!(item["change"]["kind"], "changed", "change: {item}");
        assert_eq!(item["change"]["column"], "score", "change: {item}");
    }

    // 4. job.status after completion
    let done_status = &replies[3];
    assert_envelope_base(done_status, "job.status", "status-2", true, true);
    assert_eq!(done_status["job_id"], "job-1");
    assert_eq!(done_status["data"]["job_id"], "job-1");
    assert_eq!(done_status["data"]["state"], "completed");
    assert_eq!(done_status["data"]["result_available"], true);
    assert_eq!(done_status["data"]["total_changes"], 37);

    // 5. release
    let release = &replies[4];
    assert_envelope_base(release, "release", "release-1", true, true);
    assert_eq!(release["data"]["job_id"], "job-1");
    assert_eq!(release["data"]["released"], true);
    assert_eq!(release["data"]["previous_state"], "completed");
    assert!(release["data"]["freed_bytes"].is_number());

    // 6. next_page after release -> job_released (framing still valid)
    let after_release = &replies[5];
    assert_envelope_base(after_release, "next_page", "page-2", true, false);
    assert_eq!(error_code(after_release), "job_released");
    assert!(!after_release["error"]["message"]
        .as_str()
        .unwrap_or("")
        .is_empty());

    // 7. unknown job status -> job_not_found (framing still valid)
    let unknown = &replies[6];
    assert_envelope_base(unknown, "job.status", "status-unknown", true, false);
    assert_eq!(error_code(unknown), "job_not_found");

    // 8. second job.create
    let create_two = &replies[7];
    assert_envelope_base(create_two, "job.create", "create-2", true, true);
    assert_eq!(create_two["job_id"], "job-2");
    assert_eq!(create_two["data"]["job_id"], "job-2");

    // 9. first cancel
    let cancel_one = &replies[8];
    assert_envelope_base(cancel_one, "cancel", "cancel-1", true, true);
    assert_eq!(cancel_one["data"]["job_id"], "job-2");

    // 10. repeat cancel is idempotent (already cancelled or already terminal)
    let cancel_two = &replies[9];
    assert_envelope_base(cancel_two, "cancel", "cancel-2", true, true);
    assert_eq!(cancel_two["data"]["job_id"], "job-2");
    let second_outcome = outcome_text(&cancel_two["data"]["outcome"]);
    assert!(
        second_outcome.contains("already"),
        "repeat cancel must report an already-* outcome, got: {}",
        cancel_two["data"]["outcome"]
    );

    // 11. invalid op -> framing error
    let bad_op = &replies[10];
    assert_envelope_base(bad_op, "bogus", "bad-op", false, false);
    assert_eq!(error_code(bad_op), "invalid_request");

    // 12. wrong protocol version -> framing error
    let bad_version = &replies[11];
    assert_envelope_base(bad_version, "job.status", "bad-version", false, false);
    assert_eq!(error_code(bad_version), "invalid_request");

    // 13. malformed JSON -> framing error
    let bad_json = &replies[12];
    assert_eq!(bad_json["protocol_version"], "diff-sdk/2");
    assert_eq!(bad_json["schema_version"], "diff-engine/1");
    assert_eq!(bad_json["framing_ok"], false, "reply: {bad_json}");
    assert_eq!(bad_json["ok"], false, "reply: {bad_json}");
    assert_eq!(error_code(bad_json), "invalid_json");
    assert!(bad_json["command_id"].is_null());
    assert!(bad_json["op"].is_null());
}

// ---------------------------------------------------------------------------
// 2. Valid commands, including ok:false domain errors, exit 0
// ---------------------------------------------------------------------------

#[test]
fn session_valid_commands_with_domain_errors_exit_zero() {
    let lines = [
        line_of(&job_create(
            "c-create",
            text_request("session-ok", "ok.txt"),
            None,
        )),
        line_of(&next_page(
            "c-page",
            "job-1",
            json!({"wait_ms": 30_000, "limit": {"max_items": 64, "max_bytes": 1_048_576}}),
        )),
        line_of(&job_status("c-status", "job-1")),
        line_of(&job_release("c-release", "job-1")),
        line_of(&next_page("c-page-released", "job-1", json!({}))),
        line_of(&job_status("c-unknown", "nope")),
    ];
    let input = format!("{}\n", lines.join("\n"));
    let out = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "valid framing with ok:false domain errors must exit 0; stderr: {}",
        stderr_text(&out)
    );
    let (_, replies) = jsonl_replies(&out);
    assert_eq!(replies.len(), 6);

    assert_envelope_base(&replies[0], "job.create", "c-create", true, true);
    assert_eq!(replies[0]["job_id"], "job-1");

    assert_envelope_base(&replies[1], "next_page", "c-page", true, true);
    assert_eq!(replies[1]["data"]["status"], "completed");
    assert_eq!(replies[1]["data"]["total_changes"], 1);
    let items = replies[1]["data"]["page"]["items"]
        .as_array()
        .expect("page items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["ordinal"], 0);
    assert_eq!(items[0]["path"], "ok.txt");

    assert_envelope_base(&replies[2], "job.status", "c-status", true, true);
    assert_eq!(replies[2]["data"]["state"], "completed");

    assert_envelope_base(&replies[3], "release", "c-release", true, true);
    assert_eq!(replies[3]["data"]["released"], true);

    assert_envelope_base(&replies[4], "next_page", "c-page-released", true, false);
    assert_eq!(error_code(&replies[4]), "job_released");

    assert_envelope_base(&replies[5], "job.status", "c-unknown", true, false);
    assert_eq!(error_code(&replies[5]), "job_not_found");
}

// ---------------------------------------------------------------------------
// 3. Empty stdin / whitespace-only stdin
// ---------------------------------------------------------------------------

#[test]
fn session_empty_stdin_emits_framing_error_and_exits_one() {
    let out = run_cli(&["session"], b"");
    assert_eq!(exit_code(&out), 1, "empty stdin must exit 1");
    let (raw, replies) = jsonl_replies(&out);
    assert_eq!(raw.len(), 1, "empty stdin emits exactly one protocol line");
    assert_eq!(replies.len(), 1);
    let reply = &replies[0];
    assert_eq!(reply["protocol_version"], "diff-sdk/2");
    assert_eq!(reply["schema_version"], "diff-engine/1");
    assert_eq!(reply["framing_ok"], false);
    assert_eq!(reply["ok"], false);
    assert!(reply["command_id"].is_null());
    assert!(reply["op"].is_null());
    assert_eq!(error_code(reply), "invalid_json");
    assert!(!reply["error"]["message"].as_str().unwrap_or("").is_empty());
}

#[test]
fn session_whitespace_only_stdin_emits_nothing_and_exits_zero() {
    let out = run_cli(&["session"], b"\n  \n\t\r\n");
    assert_eq!(
        exit_code(&out),
        0,
        "whitespace-only non-empty stdin is blank lines only; stderr: {}",
        stderr_text(&out)
    );
    assert!(
        stdout_text(&out).trim().is_empty(),
        "blank lines must emit no replies, got: {}",
        stdout_text(&out)
    );
}

// ---------------------------------------------------------------------------
// 4. Invalid UTF-8 line framing error continues processing
// ---------------------------------------------------------------------------

#[test]
fn session_invalid_utf8_line_reports_framing_error_and_continues() {
    let first = line_of(&job_status("u-first", "job-a"));
    let last = line_of(&job_status("u-last", "job-b"));
    let mut input = Vec::new();
    input.extend_from_slice(first.as_bytes());
    input.push(b'\n');
    input.extend_from_slice(&[0xff, 0xfe, 0xfd]);
    input.push(b'\n');
    input.extend_from_slice(last.as_bytes());
    input.push(b'\n');

    let out = run_cli(&["session"], &input);
    assert_eq!(exit_code(&out), 1, "invalid UTF-8 line must exit 1");
    let (_, replies) = jsonl_replies(&out);
    assert_eq!(
        replies.len(),
        3,
        "one reply per non-blank line including the invalid one"
    );

    assert_envelope_base(&replies[0], "job.status", "u-first", true, false);
    assert_eq!(error_code(&replies[0]), "job_not_found");

    let middle = &replies[1];
    assert_eq!(middle["protocol_version"], "diff-sdk/2");
    assert_eq!(middle["schema_version"], "diff-engine/1");
    assert_eq!(middle["framing_ok"], false, "reply: {middle}");
    assert_eq!(middle["ok"], false, "reply: {middle}");
    assert!(middle["command_id"].is_null());
    assert!(middle["op"].is_null());
    assert_eq!(error_code(middle), "invalid_json");

    assert_envelope_base(&replies[2], "job.status", "u-last", true, false);
    assert_eq!(error_code(&replies[2]), "job_not_found");
}

// ---------------------------------------------------------------------------
// 5. Help, version and usage errors
// ---------------------------------------------------------------------------

#[test]
fn session_help_documents_command_and_usage_error_is_unchanged() {
    for args in [vec!["--help"], vec!["-h"]] {
        let out = run_cli(&args, b"");
        assert_eq!(exit_code(&out), 0);
        let text = stdout_text(&out);
        assert!(
            text.contains("diff-cli session"),
            "help must list `diff-cli session`: {text}"
        );
        assert!(
            text.contains(
                "Read JSONL diff-sdk/2 job commands (job.create/next_page/job.status/cancel/release), print one JSON reply line per command; jobs live only in this process session."
            ),
            "help must contain the session description: {text}"
        );
        assert!(text.contains("capabilities") && text.contains("jsonl"));
    }

    // Existing version output remains untouched.
    let version = run_cli(&["--version"], b"");
    assert_eq!(exit_code(&version), 0);
    let version_text = stdout_text(&version);
    assert!(version_text.starts_with("diff-cli "));
    assert!(version_text.contains("diff-sdk/1"));

    // `session` rejects arguments with usage error exit 2 and empty stdout.
    for args in [vec!["session", "--pretty"], vec!["session", "extra"]] {
        let out = run_cli(&args, b"");
        assert_eq!(
            exit_code(&out),
            2,
            "args {args:?} must exit 2; stderr: {}",
            stderr_text(&out)
        );
        assert!(out.stdout.is_empty(), "usage error must leave stdout empty");
        assert!(!stderr_text(&out).trim().is_empty());
    }
}

#[test]
fn session_job_create_rejects_options_stream_without_creating_job() {
    let create = job_create(
        "stream-reject-1",
        text_request("stream-reject-req", "s.txt"),
        Some(json!({
            "ttl_ms": 60_000u64,
            "stream": {
                "page_limit": {"max_items": 1, "max_bytes": 1_048_576},
                "capacity": 2
            }
        })),
    );
    let status = job_status("stream-reject-2", "job-1");
    let mut input = String::new();
    input.push_str(&line_of(&create));
    input.push('\n');
    input.push_str(&line_of(&status));
    input.push('\n');
    let out = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "domain error keeps exit 0: {}",
        stderr_text(&out)
    );
    let (_, replies) = jsonl_replies(&out);
    assert_eq!(replies.len(), 2);
    assert_envelope_base(&replies[0], "job.create", "stream-reject-1", true, false);
    assert_eq!(error_code(&replies[0]), "invalid_request");
    assert_eq!(replies[0]["error"]["field"], "options.stream");
    assert!(replies[0]["job_id"].is_null());
    assert_envelope_base(&replies[1], "job.status", "stream-reject-2", true, false);
    assert_eq!(error_code(&replies[1]), "job_not_found");
}

// ---------------------------------------------------------------------------
// 6. AUD-032: malformed / unknown-op / wrong-version lines each emit a valid
//    JSON envelope frame (protocol + schema version, framing_ok=false,
//    ok=false, non-empty error.code and error.message) and exit 1.
// ---------------------------------------------------------------------------

#[test]
fn aud032_session_error_frames_carry_valid_envelope_fields() {
    let mut input = String::new();

    // 1. Malformed JSON: not parseable at all.
    input.push_str("{not valid json\n");

    // 2. Unknown op: valid envelope, but the op is not recognised.
    input.push_str(&line_of(&envelope(
        "bogus.op",
        "cmd-unknown-op",
        json!({"job_id": "job-1"}),
    )));
    input.push('\n');

    // 3. Wrong protocol_version: framing error on a structurally valid line.
    input.push_str(&line_of(&json!({
        "protocol_version": "diff-sdk/1",
        "schema_version": "diff-engine/1",
        "op": "job.status",
        "command_id": "cmd-bad-version",
        "job_id": "job-1"
    })));
    input.push('\n');

    let out = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&out),
        1,
        "framing errors must make session exit 1; stderr: {}",
        stderr_text(&out)
    );
    let (_, replies) = jsonl_replies(&out);
    assert_eq!(
        replies.len(),
        3,
        "exactly one reply line per non-blank input line"
    );

    // Every error frame must carry a valid, well-formed envelope.
    for reply in &replies {
        assert_eq!(reply["protocol_version"], "diff-sdk/2", "reply: {reply}");
        assert_eq!(reply["schema_version"], "diff-engine/1", "reply: {reply}");
        assert_eq!(reply["framing_ok"], false, "reply: {reply}");
        assert_eq!(reply["ok"], false, "reply: {reply}");
        assert!(
            !error_code(reply).is_empty(),
            "error.code must be non-empty: {reply}"
        );
        assert!(
            !reply["error"]["message"].as_str().unwrap_or("").is_empty(),
            "error.message must be non-empty: {reply}"
        );
    }

    // Malformed JSON cannot echo command_id/op (they are null).
    let bad_json = &replies[0];
    assert!(bad_json["command_id"].is_null(), "reply: {bad_json}");
    assert!(bad_json["op"].is_null(), "reply: {bad_json}");

    // Unknown op and wrong version still identify themselves.
    let unknown_op = &replies[1];
    assert_eq!(
        unknown_op["command_id"], "cmd-unknown-op",
        "reply: {unknown_op}"
    );
    let bad_version = &replies[2];
    assert_eq!(
        bad_version["command_id"], "cmd-bad-version",
        "reply: {bad_version}"
    );
}
