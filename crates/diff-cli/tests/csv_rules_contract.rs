//! CLI wire integration tests for CSV rule parsing and reserved-field rejection.
//!
//! Coverage (CLI part): every test spawns the real
//! compiled `diff-cli` binary via `CARGO_BIN_EXE_diff-cli` and drives it
//! through stdin, so the assertions cover the actual wire contract of
//! `compare`, `batch`, `jsonl` and `session` — not just the library API.
//!
//! The fixed CSV pair is `"id,score\n1,10.00\n"` vs `"id,score\n1,10.0\n"`:
//! byte-wise different, numerically equal. The tests verify that:
//!
//! * `type: "decimal"` and the input-only alias `value_type: "decimal"` both
//!   produce the semantic verdict `equivalent` (one minor change);
//! * `type: "text"` / `value_type: "text"` produce `different` (one major
//!   change);
//! * omitting both switches defaults to decimal (`equivalent`);
//! * dual-fill (`type` and `value_type` together, same or conflicting values),
//!   the invalid enum value `"float"` and an explicit `"type": null` are all
//!   rejected as `invalid_request` on every transport;
//! * each reserved comparison operation (`keys`, `columns`,
//!   `relative_tolerance`, `ignore_columns`) inside `rules.csv` is rejected as
//!   `invalid_request` naming the field, across `compare`, `batch`, `jsonl`
//!   and `session`;
//! * a mixed batch keeps valid neighbors untouched: the bad item is an
//!   `invalid_request` placeholder while its `equivalent`/`different`
//!   neighbors execute normally, in order.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Fixtures: the trailing-zero-truncated CSV pair
// ---------------------------------------------------------------------------

/// Left CSV sample: one record whose score carries two decimals.
const LEFT_CSV: &str = "id,score\n1,10.00\n";
/// Right CSV sample: the same key with a trailing-zero-truncated score. The
/// byte layers differ; only decimal-aware rules make these equivalent.
const RIGHT_CSV: &str = "id,score\n1,10.0\n";

// ---------------------------------------------------------------------------
// Process helpers: spawn the real CLI and capture stdout/stderr/exit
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
    output.status.code().expect("diff-cli exit code")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout must be valid UTF-8")
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Protocol stdout purity: the whole trimmed stdout is exactly one JSON
/// object with no diagnostics mixed in.
fn parse_single_json(output: &Output) -> Value {
    let text = stdout_text(output);
    let trimmed = text.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "stdout must be one JSON object, got: {text:?}"
    );
    serde_json::from_str::<Value>(trimmed).unwrap_or_else(|error| {
        panic!("stdout must parse as one JSON document: {error}; text={text:?}")
    })
}

/// Parse every stdout line as one JSON object (JSONL / session transports).
fn jsonl_values(output: &Output) -> Vec<Value> {
    let text = stdout_text(output);
    let mut parsed = Vec::new();
    for line in text.lines() {
        assert!(
            !line.trim().is_empty(),
            "stdout must not contain blank lines: {text:?}"
        );
        let value: Value = serde_json::from_str(line).unwrap_or_else(|error| {
            panic!("every stdout line must parse as JSON: {error}; line={line:?}")
        });
        parsed.push(value);
    }
    parsed
}

// ---------------------------------------------------------------------------
// Request builders
// ---------------------------------------------------------------------------

/// Structurally complete `SdkRequest` value for the fixed CSV pair with the
/// given `rules.csv` object. Everything the request contract requires
/// (`schema_version`, ids, scope, profile, locators, limits) is present so
/// rule-level behavior is what the tests exercise.
fn request_json(id: &str, csv_rules: Value) -> Value {
    json!({
        "format": "csv",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": id,
            "scope": format!("{id}.csv"),
            "left": { "locator": format!("left/{id}.csv") },
            "right": { "locator": format!("right/{id}.csv") },
            "mode": "semantic",
            "profile": { "id": "csv-score", "rule_revision": "1" },
            "rules": { "csv": csv_rules },
            "options": { "include_changes": true },
            "limits": {
                "read_bytes": 67_108_864u64,
                "decode_item_bytes": 4_194_304u64,
                "return_bytes": 4_194_304u64,
                "max_changes": 10_000u64,
                "time_ms": 60_000u64
            },
            "fallbacks": { "allow_byte_fallback_on_decode_error": true }
        },
        "input": {
            "kind": "inline",
            "left": { "encoding": "utf8", "data": LEFT_CSV },
            "right": { "encoding": "utf8", "data": RIGHT_CSV }
        }
    })
}

/// The base `rules.csv` object used by the verdict-switch tests.
fn base_rules() -> Value {
    json!({
        "key": "id",
        "key_type": "text",
        "order": "unordered",
        "column": "score",
        "duplicate_keys": "ambiguous"
    })
}

// ---------------------------------------------------------------------------
// Response assertion helpers
// ---------------------------------------------------------------------------

/// Assert a completed pair response and return its `outcome.result` object.
fn assert_completed_pair<'a>(response: &'a Value, request_id: &str) -> &'a Value {
    assert_eq!(
        response["status"], "completed",
        "status must be completed, response: {response}"
    );
    assert_eq!(
        response["read_only"], true,
        "responses are read-only, response: {response}"
    );
    assert_eq!(
        response["applicable"], false,
        "no write-back is applicable, response: {response}"
    );
    assert_eq!(
        response["request_id"], request_id,
        "request_id must echo the request, response: {response}"
    );
    let result = &response["outcome"]["result"];
    assert!(
        result.is_object(),
        "completed response carries outcome.result: {response}"
    );
    result
}

/// Assert the completed pair verdict and the located change evidence.
fn assert_verdict_and_change(result: &Value, expected_verdict: &str, expected_importance: &str) {
    assert_eq!(
        result["semantic"]["verdict"], expected_verdict,
        "unexpected semantic verdict: {result}"
    );
    assert_eq!(
        result["bytes"]["verdict"], "different",
        "the CSV pair is byte-wise different: {result}"
    );
    assert_eq!(
        result["coverage"]["state"], "complete",
        "rule-driven comparison must be complete: {result}"
    );
    let changes = result["changes"]
        .as_array()
        .unwrap_or_else(|| panic!("changes must be an array: {result}"));
    assert_eq!(
        changes.len(),
        1,
        "exactly one located change expected: {changes:?}"
    );
    let change = &changes[0];
    assert_eq!(
        change["kind"], "changed",
        "the score cell is a cell change: {change}"
    );
    assert_eq!(
        change["importance"], expected_importance,
        "unexpected change importance: {change}"
    );
    assert_eq!(change["row_key"], "1", "key row echoed: {change}");
    assert_eq!(change["column"], "score", "value column echoed: {change}");
    assert_eq!(change["left_value"], "10.00", "left cell text: {change}");
    assert_eq!(change["right_value"], "10.0", "right cell text: {change}");
}

/// Assert the response failed with the `invalid_request` code and a message
/// naming `context` (the offending field or the duplicate-field explanation).
fn assert_invalid_request_named(response: &Value, request_id: &str, context: &str) {
    assert_eq!(
        response["status"], "failed",
        "invalid CSV rules must fail the response: {response}"
    );
    assert_eq!(
        response["request_id"], request_id,
        "request_id must be preserved on the error: {response}"
    );
    let error = &response["outcome"]["error"];
    assert_eq!(
        error["code"], "invalid_request",
        "unexpected error code: {response}"
    );
    let message = error["message"].as_str().unwrap_or_default();
    assert!(
        !message.is_empty(),
        "invalid_request errors carry a message: {response}"
    );
    assert!(
        message.contains(context),
        "message must explain the rejection with `{context}`, got: {message}"
    );
}

// ---------------------------------------------------------------------------
// Transport helpers: one request per subcommand
// ---------------------------------------------------------------------------

/// `diff-cli compare`: one JSON SdkRequest in, one CompareResponse out.
/// `compare_response` is for framing-valid requests (exit 0); rejected-rule
/// requests use [`compare_response_with_exit`] because a rule that fails to
/// deserialize is a framing failure (`framing_ok = false`, exit 1) whose
/// structured error still lands on stdout.
fn compare_response(request: &Value) -> (Output, Value) {
    compare_response_with_exit(request, 0)
}

/// Like [`compare_response`] but asserts a caller-expected exit code.
fn compare_response_with_exit(request: &Value, expected_exit: i32) -> (Output, Value) {
    let output = run_cli(&["compare"], request.to_string().as_bytes());
    assert_eq!(
        exit_code(&output),
        expected_exit,
        "compare exit code: {}",
        stderr_text(&output)
    );
    let response = parse_single_json(&output);
    (output, response)
}

/// `diff-cli batch`: one BatchRequest in, one BatchResponse out.
fn batch_response(batch: &Value) -> Value {
    let output = run_cli(&["batch"], batch.to_string().as_bytes());
    assert_eq!(
        exit_code(&output),
        0,
        "batch must exit 0: {}",
        stderr_text(&output)
    );
    parse_single_json(&output)
}

/// `diff-cli jsonl`: one SdkRequest line in, started/item/finished events out.
fn jsonl_events(request: &Value) -> Vec<Value> {
    let mut input = String::new();
    input.push_str(&request.to_string());
    input.push('\n');
    let output = run_cli(&["jsonl"], input.as_bytes());
    assert_eq!(
        exit_code(&output),
        0,
        "jsonl framing must be valid: {}",
        stderr_text(&output)
    );
    let events = jsonl_values(&output);
    assert_eq!(
        events.len(),
        3,
        "exactly one started/item/finished lifecycle expected: {events:#?}"
    );
    events
}

/// Extract the `item` response from a jsonl lifecycle triple.
fn jsonl_item<'a>(events: &'a [Value], request_id: &str) -> &'a Value {
    assert_eq!(
        events[0]["event"], "started",
        "first event: {:#?}",
        events[0]
    );
    assert_eq!(
        events[0]["request_id"], request_id,
        "started echoes id: {:#?}",
        events[0]
    );
    assert_eq!(events[1]["event"], "item", "second event: {:#?}", events[1]);
    assert_eq!(
        events[1]["request_id"], request_id,
        "item echoes id: {:#?}",
        events[1]
    );
    assert_eq!(
        events[1]["item_index"], 0,
        "item_index must be 0: {:#?}",
        events[1]
    );
    assert_eq!(
        events[2]["event"], "finished",
        "third event: {:#?}",
        events[2]
    );
    assert_eq!(
        events[2]["request_id"], request_id,
        "finished echoes id: {:#?}",
        events[2]
    );
    &events[1]["response"]
}

/// `diff-cli session`: JSONL command lines in, one JSON reply line per
/// command out. All command lines are fed to one process; because the CLI
/// processes stdin sequentially and a fresh runtime numbers its jobs
/// `job-1`, `job-2`, ..., a `next_page` line can reference the job its own
/// `job.create` line allocates. `expected_exit` is 0 when every line frames
/// cleanly and 1 when any line is a framing error (the CLI reports the
/// structured rejection on stdout either way).
fn run_session_commands_with_exit(commands: &[Value], expected_exit: i32) -> Vec<Value> {
    let mut input = String::new();
    for command in commands {
        input.push_str(&command.to_string());
        input.push('\n');
    }
    let output = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&output),
        expected_exit,
        "session exit code: {}",
        stderr_text(&output)
    );
    let replies = jsonl_values(&output);
    assert_eq!(
        replies.len(),
        commands.len(),
        "exactly one reply per command line"
    );
    replies
}

/// Run session commands whose framing is fully valid (exit 0).
fn run_session_commands(commands: &[Value]) -> Vec<Value> {
    run_session_commands_with_exit(commands, 0)
}

/// Create one job and page its result in one `session` process. Jobs live
/// only inside a single session process and the `next_page` command needs
/// the `job_id` allocated by `job.create`. A fresh session runtime numbers
/// its jobs `job-1`, `job-2`, ... (job.rs `submit`), and the CLI processes
/// stdin lines sequentially, so one process can serve a `job.create` line
/// and a `next_page` line referencing the deterministic first id together.
/// The assertion below verifies the create reply actually carries `job-1`,
/// so the paging stays honest if the numbering ever changes. Returns
/// `(job_create_reply, next_page_reply)`.
fn create_and_page(request: &Value, create_command_id: &str) -> (Value, Value) {
    let replies = run_session_commands(&[
        session_envelope(
            "job.create",
            create_command_id,
            json!({ "request": request }),
        ),
        session_envelope(
            "next_page",
            &format!("{create_command_id}-page"),
            json!({ "job_id": "job-1", "wait_ms": 30_000u64 }),
        ),
    ]);
    assert_eq!(replies.len(), 2, "one reply per command line");
    let create = replies[0].clone();
    let page = replies[1].clone();
    assert_eq!(create["framing_ok"], true, "create reply: {create}");
    assert_eq!(create["ok"], true, "create reply: {create}");
    assert_eq!(
        create["job_id"], "job-1",
        "the first job of a fresh session is job-1: {create}"
    );
    (create, page)
}

/// A `diff-sdk/2` session command envelope around the given fields.
fn session_envelope(op: &str, command_id: &str, fields: Value) -> Value {
    let mut envelope = json!({
        "protocol_version": "diff-sdk/2",
        "schema_version": "diff-engine/1",
        "op": op,
        "command_id": command_id
    });
    for (key, value) in fields
        .as_object()
        .expect("session fields must be an object")
    {
        envelope[key] = value.clone();
    }
    envelope
}

/// Assert the reply is a session framing error with `invalid_request` naming
/// `context`. Bad `rules.csv` payloads fail the typed `job.create` payload,
/// so the session reports a framing error and never allocates a job id.
fn assert_session_invalid_request(reply: &Value, command_id: &str, context: &str) {
    assert_eq!(reply["op"], "job.create", "reply: {reply}");
    assert_eq!(reply["command_id"], command_id, "reply: {reply}");
    assert_eq!(
        reply["framing_ok"], false,
        "rule deserialization failures are framing errors: {reply}"
    );
    assert_eq!(reply["ok"], false, "reply: {reply}");
    assert!(
        reply["job_id"].is_null(),
        "a rejected job.create never allocates a job id: {reply}"
    );
    assert_eq!(reply["error"]["code"], "invalid_request", "reply: {reply}");
    let message = reply["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(context),
        "message must explain the rejection with `{context}`, got: {message}"
    );
}

// ---------------------------------------------------------------------------
// Rule variants shared across transports
// ---------------------------------------------------------------------------

/// `(label, rules.csv object)` pairs whose verdict is `equivalent` with one
/// minor change: the canonical decimal switch, its input-only alias and the
/// omitted default.
fn equivalent_rule_variants() -> Vec<(&'static str, Value)> {
    let mut decimal = base_rules();
    decimal["type"] = json!("decimal");
    let mut value_type = base_rules();
    value_type["value_type"] = json!("decimal");
    vec![
        ("type-decimal", decimal),
        ("value-type-decimal", value_type),
        ("type-omitted", base_rules()),
    ]
}

/// `(label, rules.csv object)` pairs whose verdict is `different` with one
/// major change: the canonical text switch and its input-only alias.
fn different_rule_variants() -> Vec<(&'static str, Value)> {
    let mut canonical = base_rules();
    canonical["type"] = json!("text");
    let mut alias = base_rules();
    alias["value_type"] = json!("text");
    vec![("type-text", canonical), ("value-type-text", alias)]
}

/// `(label, rules.csv object, message context)` pairs that must be rejected
/// as `invalid_request` on every transport. Dual-fill conflicts are reported
/// by serde as duplicate fields even when both values agree.
fn invalid_rule_variants() -> Vec<(&'static str, Value, &'static str)> {
    let mut dual_same = base_rules();
    dual_same["type"] = json!("decimal");
    dual_same["value_type"] = json!("decimal");
    let mut dual_conflict = base_rules();
    dual_conflict["type"] = json!("text");
    dual_conflict["value_type"] = json!("decimal");
    let mut invalid_enum = base_rules();
    invalid_enum["type"] = json!("float");
    let mut null_type = base_rules();
    null_type["type"] = Value::Null;
    vec![
        ("dual-fill-same", dual_same, "duplicate field"),
        ("dual-fill-conflict", dual_conflict, "duplicate field"),
        ("enum-float", invalid_enum, "float"),
        ("type-null", null_type, "type"),
    ]
}

/// `(label, reserved field name)` pairs: each reserved comparison operation
/// must be rejected naming the field, whatever its value.
fn reserved_rule_variants() -> Vec<(&'static str, &'static str)> {
    vec![
        ("keys", "keys"),
        ("columns", "columns"),
        ("relative-tolerance", "relative_tolerance"),
        ("ignore-columns", "ignore_columns"),
    ]
}

// ---------------------------------------------------------------------------
// compare transport
// ---------------------------------------------------------------------------

#[test]
fn compare_decimal_type_switches_and_default_are_equivalent() {
    for (label, rules) in equivalent_rule_variants() {
        let request_id = format!("csv-compare-{label}");
        let request = request_json(&request_id, rules);
        let (_, response) = compare_response(&request);
        assert_eq!(
            response["format"], "csv",
            "rules.csv implies the csv format: {response}"
        );
        let result = assert_completed_pair(&response, &request_id);
        assert_verdict_and_change(result, "equivalent", "minor");
    }
}

#[test]
fn compare_text_type_switches_are_different() {
    for (label, rules) in different_rule_variants() {
        let request = request_json(&format!("csv-compare-{label}"), rules);
        let (_, response) = compare_response(&request);
        let result = assert_completed_pair(&response, &format!("csv-compare-{label}"));
        assert_verdict_and_change(result, "different", "major");
    }
}

#[test]
fn compare_dual_fill_and_invalid_enums_are_invalid_request() {
    for (label, rules, context) in invalid_rule_variants() {
        let request = request_json(&format!("csv-compare-{label}"), rules);
        let request_id = format!("csv-compare-{label}");
        // A rule that cannot deserialize fails the outer framing, so the CLI
        // exits 1 while still writing the structured invalid_request error to
        // stdout (exit codes: 0 = valid framing, 1 = framing/IO error with a
        // protocol error message on stdout).
        let (_, response) = compare_response_with_exit(&request, 1);
        assert_invalid_request_named(&response, &request_id, context);
    }
}

#[test]
fn compare_reserved_rule_fields_are_invalid_request() {
    for (label, field) in reserved_rule_variants() {
        let mut rules = base_rules();
        rules[field] = json!(["payload"]);
        let request = request_json(&format!("csv-compare-reserved-{label}"), rules);
        let request_id = format!("csv-compare-reserved-{label}");
        // Reserved fields fail `CsvRuleInput` deserialization: framing
        // failure on the wire, structured error on stdout.
        let (_, response) = compare_response_with_exit(&request, 1);
        assert_invalid_request_named(&response, &request_id, field);
    }
}

// ---------------------------------------------------------------------------
// batch transport
// ---------------------------------------------------------------------------

#[test]
fn batch_decimal_type_switches_and_default_are_equivalent() {
    let mut batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "batch-equivalent",
        "requests": []
    });
    let requests = batch["requests"].as_array_mut().expect("requests array");
    for (label, rules) in equivalent_rule_variants() {
        requests.push(request_json(&format!("csv-batch-{label}"), rules));
    }
    let response = batch_response(&batch);
    assert_eq!(response["schema_version"], "diff-engine/1");
    assert_eq!(response["batch_id"], "batch-equivalent");
    assert_eq!(response["total"], 3);
    assert_eq!(response["succeeded"], 3);
    assert_eq!(response["failed"], 0);
    assert!(
        response["errors"].is_null(),
        "a structurally valid batch carries no batch-level errors: {response}"
    );
    let responses = response["responses"].as_array().expect("responses array");
    assert_eq!(responses.len(), 3);
    for (index, (label, _)) in equivalent_rule_variants().into_iter().enumerate() {
        let request_id = format!("csv-batch-{label}");
        let result = assert_completed_pair(&responses[index], &request_id);
        assert_verdict_and_change(result, "equivalent", "minor");
    }
}

#[test]
fn batch_text_type_switches_are_different() {
    let mut batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "batch-different",
        "requests": []
    });
    let requests = batch["requests"].as_array_mut().expect("requests array");
    for (label, rules) in different_rule_variants() {
        requests.push(request_json(&format!("csv-batch-{label}"), rules));
    }
    let response = batch_response(&batch);
    assert_eq!(response["total"], 2);
    assert_eq!(response["succeeded"], 2);
    assert_eq!(response["failed"], 0);
    let responses = response["responses"].as_array().expect("responses array");
    assert_eq!(responses.len(), 2);
    for (index, (label, _)) in different_rule_variants().into_iter().enumerate() {
        let request_id = format!("csv-batch-{label}");
        let result = assert_completed_pair(&responses[index], &request_id);
        assert_verdict_and_change(result, "different", "major");
    }
}

#[test]
fn batch_dual_fill_and_invalid_enums_are_invalid_request() {
    for (label, rules, context) in invalid_rule_variants() {
        let batch = json!({
            "schema_version": "diff-engine/1",
            "batch_id": format!("batch-invalid-{label}"),
            "requests": [request_json(&format!("csv-batch-{label}"), rules)]
        });
        let response = batch_response(&batch);
        assert_eq!(
            response["total"], 1,
            "envelope stays structurally valid: {response}"
        );
        assert_eq!(response["succeeded"], 0, "response: {response}");
        assert_eq!(response["failed"], 1, "response: {response}");
        let responses = response["responses"].as_array().expect("responses array");
        assert_eq!(
            responses.len(),
            1,
            "one placeholder per item: {responses:?}"
        );
        assert_invalid_request_named(&responses[0], &format!("csv-batch-{label}"), context);
    }
}

#[test]
fn batch_reserved_rule_fields_are_invalid_request() {
    for (label, field) in reserved_rule_variants() {
        let mut rules = base_rules();
        rules[field] = json!(["payload"]);
        let batch = json!({
            "schema_version": "diff-engine/1",
            "batch_id": format!("batch-reserved-{label}"),
            "requests": [request_json(&format!("csv-batch-reserved-{label}"), rules)]
        });
        let response = batch_response(&batch);
        assert_eq!(response["total"], 1);
        assert_eq!(response["succeeded"], 0);
        assert_eq!(response["failed"], 1);
        let responses = response["responses"].as_array().expect("responses array");
        assert_eq!(responses.len(), 1);
        assert_invalid_request_named(&responses[0], &format!("csv-batch-reserved-{label}"), field);
    }
}

#[test]
fn batch_mixed_valid_and_invalid_keeps_neighbors_untouched() {
    // Item order: valid equivalent, invalid (reserved field), valid
    // equivalent, invalid (enum "float"), valid different. The bad items must
    // be `invalid_request` placeholders while every valid neighbor executes
    // with its own verdict, in order, with no cross-item contamination.
    let mut reserved = base_rules();
    reserved["relative_tolerance"] = json!("0.01");
    let mut invalid_enum = base_rules();
    invalid_enum["type"] = json!("float");

    let equivalent_one = request_json("csv-batch-mixed-equiv-1", {
        let mut rules = base_rules();
        rules["type"] = json!("decimal");
        rules
    });
    let equivalent_two = request_json("csv-batch-mixed-equiv-2", {
        let mut rules = base_rules();
        rules["value_type"] = json!("decimal");
        rules
    });
    let different = request_json("csv-batch-mixed-different", {
        let mut rules = base_rules();
        rules["type"] = json!("text");
        rules
    });
    let batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "batch-mixed",
        "requests": [
            equivalent_one,
            request_json("csv-batch-mixed-bad-reserved", reserved),
            equivalent_two,
            request_json("csv-batch-mixed-bad-enum", invalid_enum),
            different
        ]
    });
    let response = batch_response(&batch);
    assert_eq!(response["total"], 5, "response: {response}");
    assert_eq!(response["succeeded"], 3, "response: {response}");
    assert_eq!(response["failed"], 2, "response: {response}");
    let responses = response["responses"].as_array().expect("responses array");
    assert_eq!(
        responses.len(),
        5,
        "one response per item, in order: {responses:?}"
    );

    // Valid neighbors keep their own verdicts and evidence.
    let result = assert_completed_pair(&responses[0], "csv-batch-mixed-equiv-1");
    assert_verdict_and_change(result, "equivalent", "minor");
    let result = assert_completed_pair(&responses[2], "csv-batch-mixed-equiv-2");
    assert_verdict_and_change(result, "equivalent", "minor");
    let result = assert_completed_pair(&responses[4], "csv-batch-mixed-different");
    assert_verdict_and_change(result, "different", "major");

    // Invalid items are clean invalid_request placeholders naming the field.
    assert_invalid_request_named(
        &responses[1],
        "csv-batch-mixed-bad-reserved",
        "relative_tolerance",
    );
    assert_invalid_request_named(&responses[3], "csv-batch-mixed-bad-enum", "float");
}

// ---------------------------------------------------------------------------
// jsonl transport
// ---------------------------------------------------------------------------

#[test]
fn jsonl_decimal_type_switches_and_default_are_equivalent() {
    for (label, rules) in equivalent_rule_variants() {
        let request = request_json(&format!("csv-jsonl-{label}"), rules);
        let request_id = format!("csv-jsonl-{label}");
        let events = jsonl_events(&request);
        let response = jsonl_item(&events, &request_id);
        assert_eq!(
            events[2]["status"], "completed",
            "finished: {:#?}",
            events[2]
        );
        assert_eq!(events[2]["error_count"], 0, "finished: {:#?}", events[2]);
        assert_eq!(events[2]["framing_ok"], true, "finished: {:#?}", events[2]);
        let result = assert_completed_pair(response, &request_id);
        assert_verdict_and_change(result, "equivalent", "minor");
    }
}

#[test]
fn jsonl_text_type_switches_are_different() {
    for (label, rules) in different_rule_variants() {
        let request = request_json(&format!("csv-jsonl-{label}"), rules);
        let request_id = format!("csv-jsonl-{label}");
        let events = jsonl_events(&request);
        let response = jsonl_item(&events, &request_id);
        assert_eq!(
            events[2]["status"], "completed",
            "finished: {:#?}",
            events[2]
        );
        let result = assert_completed_pair(response, &request_id);
        assert_verdict_and_change(result, "different", "major");
    }
}

#[test]
fn jsonl_dual_fill_and_invalid_enums_are_invalid_request() {
    for (label, rules, context) in invalid_rule_variants() {
        let request = request_json(&format!("csv-jsonl-{label}"), rules);
        let request_id = format!("csv-jsonl-{label}");
        let mut input = String::new();
        input.push_str(&request.to_string());
        input.push('\n');
        let output = run_cli(&["jsonl"], input.as_bytes());
        assert_eq!(
            exit_code(&output),
            1,
            "a framing-invalid line makes jsonl exit 1: {}",
            stderr_text(&output)
        );
        let events = jsonl_values(&output);
        assert_eq!(events.len(), 3, "one lifecycle per line: {events:#?}");
        assert_eq!(events[2]["framing_ok"], false, "finished: {:#?}", events[2]);
        assert_eq!(events[2]["error_count"], 1, "finished: {:#?}", events[2]);
        let response = jsonl_item(&events, &request_id);
        assert_invalid_request_named(response, &request_id, context);
    }
}

#[test]
fn jsonl_reserved_rule_fields_are_invalid_request() {
    for (label, field) in reserved_rule_variants() {
        let mut rules = base_rules();
        rules[field] = json!(["payload"]);
        let request = request_json(&format!("csv-jsonl-reserved-{label}"), rules);
        let request_id = format!("csv-jsonl-reserved-{label}");
        let mut input = String::new();
        input.push_str(&request.to_string());
        input.push('\n');
        let output = run_cli(&["jsonl"], input.as_bytes());
        assert_eq!(exit_code(&output), 1, "exit 1: {}", stderr_text(&output));
        let events = jsonl_values(&output);
        assert_eq!(events.len(), 3, "one lifecycle per line: {events:#?}");
        assert_eq!(events[2]["framing_ok"], false, "finished: {:#?}", events[2]);
        let response = jsonl_item(&events, &request_id);
        assert_invalid_request_named(response, &request_id, field);
    }
}

#[test]
fn jsonl_mixed_lines_keep_valid_requests_untouched() {
    // One process, five lines: valid, invalid, valid, invalid, valid. Each
    // line is framed independently; the invalid lines never disturb the
    // valid ones and the stream-wide duplicate-id rule stays satisfied.
    let mut reserved = base_rules();
    reserved["ignore_columns"] = json!(["note"]);
    let mut invalid_enum = base_rules();
    invalid_enum["type"] = json!("float");

    let mut input = String::new();
    input.push_str(
        &request_json("csv-jsonl-mixed-equiv", {
            let mut rules = base_rules();
            rules["type"] = json!("decimal");
            rules
        })
        .to_string(),
    );
    input.push('\n');
    input.push_str(&request_json("csv-jsonl-mixed-bad-reserved", reserved).to_string());
    input.push('\n');
    input.push_str(
        &request_json("csv-jsonl-mixed-equiv2", {
            let mut rules = base_rules();
            rules["value_type"] = json!("decimal");
            rules
        })
        .to_string(),
    );
    input.push('\n');
    input.push_str(&request_json("csv-jsonl-mixed-bad-enum", invalid_enum).to_string());
    input.push('\n');
    input.push_str(
        &request_json("csv-jsonl-mixed-different", {
            let mut rules = base_rules();
            rules["type"] = json!("text");
            rules
        })
        .to_string(),
    );
    input.push('\n');

    let output = run_cli(&["jsonl"], input.as_bytes());
    assert_eq!(
        exit_code(&output),
        1,
        "framing-invalid lines make jsonl exit 1: {}",
        stderr_text(&output)
    );
    let events = jsonl_values(&output);
    assert_eq!(events.len(), 15, "3 events per line, in order: {events:#?}");

    // Valid neighbors keep their verdicts.
    let response = jsonl_item(&events[0..3], "csv-jsonl-mixed-equiv");
    let result = assert_completed_pair(response, "csv-jsonl-mixed-equiv");
    assert_verdict_and_change(result, "equivalent", "minor");
    let response = jsonl_item(&events[6..9], "csv-jsonl-mixed-equiv2");
    let result = assert_completed_pair(response, "csv-jsonl-mixed-equiv2");
    assert_verdict_and_change(result, "equivalent", "minor");
    let response = jsonl_item(&events[12..15], "csv-jsonl-mixed-different");
    let result = assert_completed_pair(response, "csv-jsonl-mixed-different");
    assert_verdict_and_change(result, "different", "major");

    // Valid and invalid lines report accurate per-line framing status.
    assert_eq!(events[2]["framing_ok"], true, "finished: {:#?}", events[2]);
    let response = jsonl_item(&events[3..6], "csv-jsonl-mixed-bad-reserved");
    assert_invalid_request_named(response, "csv-jsonl-mixed-bad-reserved", "ignore_columns");
    assert_eq!(events[5]["framing_ok"], false, "finished: {:#?}", events[5]);
    let response = jsonl_item(&events[9..12], "csv-jsonl-mixed-bad-enum");
    assert_invalid_request_named(response, "csv-jsonl-mixed-bad-enum", "float");
    assert_eq!(
        events[11]["framing_ok"], false,
        "finished: {:#?}",
        events[11]
    );
}

// ---------------------------------------------------------------------------
// session transport
// ---------------------------------------------------------------------------

#[test]
fn session_job_create_with_valid_rules_completes_with_expected_verdict() {
    let mut cases: Vec<(&'static str, Value, &'static str)> = Vec::new();
    for (label, rules) in equivalent_rule_variants() {
        cases.push((label, rules, "minor"));
    }
    for (label, rules) in different_rule_variants() {
        cases.push((label, rules, "major"));
    }

    for (label, rules, expected_importance) in cases {
        let request_id = format!("csv-session-{label}");
        let (create, page) = create_and_page(&request_json(&request_id, rules), "cmd-create");

        // The create reply accepts the job and echoes the request id.
        assert_eq!(create["op"], "job.create", "reply: {create}");
        assert_eq!(create["command_id"], "cmd-create", "reply: {create}");
        assert_eq!(create["framing_ok"], true, "reply: {create}");
        assert_eq!(create["ok"], true, "reply: {create}");
        assert_eq!(
            create["data"]["request_id"], request_id,
            "status echoes the request id: {create}"
        );

        // next_page waits for the job and serves the change evidence.
        assert_eq!(page["op"], "next_page", "reply: {page}");
        assert_eq!(page["framing_ok"], true, "reply: {page}");
        assert_eq!(page["ok"], true, "reply: {page}");
        assert_eq!(page["data"]["status"], "completed", "page: {page}");
        assert_eq!(
            page["data"]["request_id"], request_id,
            "page echoes the request id: {page}"
        );
        let items = page["data"]["page"]["items"]
            .as_array()
            .unwrap_or_else(|| panic!("page items must be an array: {page}"));
        assert_eq!(items.len(), 1, "one located change expected: {items:?}");
        assert_eq!(items[0]["change"]["kind"], "changed", "item: {items:?}");
        assert_eq!(items[0]["change"]["row_key"], "1", "item: {items:?}");
        assert_eq!(items[0]["change"]["column"], "score", "item: {items:?}");
        assert_eq!(
            items[0]["change"]["importance"], expected_importance,
            "item: {items:?}"
        );
    }
}

#[test]
fn session_job_create_with_invalid_rules_is_invalid_request() {
    let mut cases: Vec<(String, Value, &'static str)> = Vec::new();
    for (label, rules, context) in invalid_rule_variants() {
        cases.push((
            format!("csv-session-invalid-{label}"),
            request_json(&format!("csv-session-invalid-{label}"), rules),
            context,
        ));
    }
    for (label, field) in reserved_rule_variants() {
        let mut rules = base_rules();
        rules[field] = json!(["payload"]);
        cases.push((
            format!("csv-session-reserved-{label}"),
            request_json(&format!("csv-session-reserved-{label}"), rules),
            field,
        ));
    }

    let mut commands = Vec::new();
    for case in &cases {
        commands.push(session_envelope(
            "job.create",
            "cmd-session",
            json!({ "request": case.1 }),
        ));
    }
    let replies = run_session_commands_with_exit(&commands, 1);
    assert_eq!(replies.len(), cases.len());
    for (index, reply) in replies.iter().enumerate() {
        let (_, _, context) = &cases[index];
        assert_session_invalid_request(reply, "cmd-session", context);
        let message = reply["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("invalid job.create fields"),
            "session rejections explain the payload failure: {message}"
        );
    }
}

#[test]
fn session_invalid_job_create_does_not_disturb_later_valid_jobs() {
    // A rejected create (reserved field) must not allocate a job id and must
    // not disturb the following valid job: the session keeps serving both.
    let mut reserved = base_rules();
    reserved["keys"] = json!(["id"]);
    let valid = request_json("csv-session-after-invalid", {
        let mut rules = base_rules();
        rules["type"] = json!("text");
        rules
    });
    let replies = run_session_commands_with_exit(
        &[
            session_envelope(
                "job.create",
                "cmd-create-bad",
                json!({ "request": request_json("csv-session-bad", reserved) }),
            ),
            session_envelope("job.create", "cmd-create-good", json!({ "request": valid })),
            session_envelope(
                "next_page",
                "cmd-page-good",
                // The rejected create never allocates a job, so the valid job
                // is the session's first job: job-1.
                json!({ "job_id": "job-1", "wait_ms": 30_000u64 }),
            ),
        ],
        1,
    );
    assert_eq!(replies.len(), 3);

    assert_session_invalid_request(&replies[0], "cmd-create-bad", "keys");

    let create = &replies[1];
    assert_eq!(create["op"], "job.create", "reply: {create}");
    assert_eq!(create["command_id"], "cmd-create-good");
    assert_eq!(create["framing_ok"], true, "reply: {create}");
    assert_eq!(create["ok"], true, "reply: {create}");
    assert_eq!(
        create["job_id"], "job-1",
        "the rejected create did not consume a job id: {create}"
    );
    assert_eq!(
        create["data"]["request_id"], "csv-session-after-invalid",
        "reply: {create}"
    );

    // The valid job completes and serves its own change evidence.
    let page = &replies[2];
    assert_eq!(page["ok"], true, "page: {page}");
    assert_eq!(page["data"]["status"], "completed", "page: {page}");
    let items = page["data"]["page"]["items"]
        .as_array()
        .expect("page items");
    assert_eq!(items.len(), 1, "items: {items:?}");
    assert_eq!(
        items[0]["change"]["importance"], "major",
        "items: {items:?}"
    );
}
