//! Integration tests for the diff-cli wire protocol (G2.1 T10 / V10).
//!
//! Every test spawns the real compiled `diff-cli` binary via
//! `CARGO_BIN_EXE_diff-cli` and compares its stdout with the direct
//! `diff-sdk` API. No mocks are used.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "directory")]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

const MTIME: i64 = 1_700_000_000;
const REVIEW_LHS: &str = "id,score\n1,10.00\n2,20.00\n";
const WITHIN_RHS: &str = "id,score\n2,20.00\n1,10.04\n";
const BOUNDARY_RHS: &str = "id,score\n2,20.00\n1,10.05\n";
const OUTSIDE_RHS: &str = "id,score\n2,20.00\n1,10.06\n";

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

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

/// Spawn the CLI with its stdout redirected to an already-open `File`
/// (used to exercise a stdout write failure with a read-only handle).
fn run_cli_with_stdout_file(args: &[&str], stdin: &[u8], file: std::fs::File) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-cli"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(file))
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

/// Protocol stdout purity: the whole trimmed stdout is exactly one JSON
/// object, with no diagnostics or cargo output mixed in.
fn parse_single_json(output: &Output) -> Value {
    let text = stdout_text(output);
    let trimmed = text.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "stdout must be one JSON object, got: {text:?}"
    );
    serde_json::from_str::<Value>(trimmed).unwrap_or_else(|err| {
        panic!("stdout must parse as one JSON document: {err}; text={text:?}")
    })
}

fn jsonl_lines(output: &Output) -> (Vec<String>, Vec<Value>) {
    let text = stdout_text(output);
    let mut raw = Vec::new();
    let mut parsed = Vec::new();
    for line in text.lines() {
        assert!(
            !line.trim().is_empty(),
            "JSONL stdout must not contain blank lines: {text:?}"
        );
        assert!(
            line.trim_start().starts_with('{'),
            "JSONL line must be a JSON object: {line:?}"
        );
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("JSONL line must parse: {err}; line={line:?}"));
        raw.push(line.to_string());
        parsed.push(value);
    }
    (raw, parsed)
}

// ---------------------------------------------------------------------------
// Temp directory guard
// ---------------------------------------------------------------------------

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
            "diff-cli-wire-{label}-{}-{nonce}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let target = self.path.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("create temp subdir");
        }
        std::fs::write(target, data).expect("write temp file");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(feature = "directory")]
fn pin_mtime(path: &Path) {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap_or_else(|err| panic!("open {} for mtime: {err}", path.display()));
    file.set_modified(UNIX_EPOCH + Duration::from_secs(MTIME as u64))
        .unwrap_or_else(|err| panic!("set mtime {}: {err}", path.display()));
}

// ---------------------------------------------------------------------------
// Fixture builders (wire JSON)
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn base_request(id: &str, scope: &str, mode: &str) -> Value {
    json!({
        "schema_version": "diff-engine/1",
        "request_id": id,
        "scope": scope,
        "left": {"locator": "left/demo.txt"},
        "right": {"locator": "right/demo.txt"},
        "mode": mode,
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
    })
}

fn inline_input(left: (&str, &str), right: (&str, &str)) -> Value {
    json!({
        "kind": "inline",
        "left": {"encoding": left.0, "data": left.1},
        "right": {"encoding": right.0, "data": right.1}
    })
}

fn text_request(id: &str, left: &str, right: &str) -> Value {
    json!({
        "format": "text",
        "request": base_request(id, "demo.txt", "semantic"),
        "input": inline_input(("utf8", left), ("utf8", right))
    })
}

fn text_request_inferred(id: &str, left: &str, right: &str) -> Value {
    // `format` omitted: Semantic without csv rules derives `text`.
    json!({
        "request": base_request(id, "demo.txt", "semantic"),
        "input": inline_input(("utf8", left), ("utf8", right))
    })
}

fn csv_request_value(
    id: &str,
    scope: &str,
    format: Option<&str>,
    encoding: &str,
    lhs_data: &str,
    rhs_data: &str,
) -> Value {
    let request = json!({
        "schema_version": "diff-engine/1",
        "request_id": id,
        "scope": scope,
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
    });
    let mut value = json!({
        "request": request,
        "input": inline_input((encoding, lhs_data), (encoding, rhs_data))
    });
    if let Some(format) = format {
        value["format"] = Value::String(format.to_string());
    }
    value
}

fn csv_request(id: &str, encoding: &str, lhs: &str, rhs: &str) -> Value {
    let (lhs_data, rhs_data) = if encoding == "hex" {
        (hex(lhs.as_bytes()), hex(rhs.as_bytes()))
    } else {
        (lhs.to_string(), rhs.to_string())
    };
    csv_request_value(
        id,
        &format!("{id}.csv"),
        Some("csv"),
        encoding,
        &lhs_data,
        &rhs_data,
    )
}

fn bytes_request(id: &str, left_hex: &str, right_hex: &str) -> Value {
    let mut request = base_request(id, "demo.bin", "exact");
    request["profile"] = json!({"id": "bytes/exact", "rule_revision": "1"});
    json!({
        "format": "bytes",
        "request": request,
        "input": inline_input(("hex", left_hex), ("hex", right_hex))
    })
}

fn unsupported_request(id: &str) -> Value {
    let mut request = base_request(id, "demo.yaml", "semantic");
    request["profile"] = json!({"id": "yaml/default", "rule_revision": "1"});
    json!({
        "format": "yaml",
        "request": request,
        "input": inline_input(("utf8", "a: 1\n"), ("utf8", "a: 2\n"))
    })
}

fn missing_file_request(id: &str, temp: &TempDir) -> Value {
    let left = temp.path().join("does-not-exist-left.txt");
    let right = temp.path().join("does-not-exist-right.txt");
    json!({
        "format": "text",
        "request": base_request(id, "missing.txt", "semantic"),
        "input": {
            "kind": "files",
            "left_path": left.to_string_lossy(),
            "right_path": right.to_string_lossy()
        }
    })
}

fn old_schema_request(id: &str) -> Value {
    let mut request = text_request(id, "alpha\n", "beta\n");
    request["request"]["schema_version"] = json!("draft-1");
    request
}

fn with_unknown_fields(mut request: Value) -> Value {
    request["future_top_field"] = json!({"anything": [1, 2, 3]});
    request["request"]["future_request_field"] = json!(true);
    request["request"]["rules"]["future_rule_field"] = json!("ignored");
    request["input"]["future_input_field"] = json!(42);
    request["input"]["left"]["future_byte_input_field"] = json!({"x": "y"});
    request
}

fn directory_request(
    id: &str,
    left_root: &Path,
    right_root: &Path,
    format: Option<&str>,
    csv: bool,
) -> Value {
    let request = if csv {
        let base = csv_request_value(id, "dir", None, "utf8", "", "");
        base["request"].clone()
    } else {
        let mut base = base_request(id, "dir", "semantic");
        base["profile"] = json!({"id": "text/default", "rule_revision": "1"});
        base
    };
    let mut value = json!({
        "request": request,
        "input": {
            "kind": "local_directory",
            "left_root": left_root.to_string_lossy(),
            "right_root": right_root.to_string_lossy()
        }
    });
    if let Some(format) = format {
        value["format"] = Value::String(format.to_string());
    }
    value
}

// ---------------------------------------------------------------------------
// Direct SDK helpers
// ---------------------------------------------------------------------------

fn sdk_compare(input: &Value) -> Value {
    let request: diff_sdk::SdkRequest =
        serde_json::from_value(input.clone()).expect("fixture must deserialize as SdkRequest");
    serde_json::to_value(diff_sdk::compare(&request)).expect("serialize CompareResponse")
}

fn sdk_batch(requests: &[Value]) -> Value {
    let parsed: Vec<diff_sdk::SdkRequest> = requests
        .iter()
        .map(|value| {
            serde_json::from_value(value.clone()).expect("batch item must be an SdkRequest")
        })
        .collect();
    serde_json::to_value(diff_sdk::batch(&parsed)).expect("serialize BatchResponse")
}

#[allow(clippy::result_large_err)]
fn reassemble_jsonl(jsonl: &str) -> Result<Vec<Value>, diff_sdk::SdkError> {
    diff_sdk::wire::reassemble_jsonl(jsonl).map(|responses| {
        responses
            .into_iter()
            .map(|response| serde_json::to_value(response).expect("serialize CompareResponse"))
            .collect()
    })
}

fn cli_compare(input: &Value) -> (Output, Value) {
    let bytes = serde_json::to_vec(input).expect("serialize request JSON");
    let output = run_cli(&["compare"], &bytes);
    let value = parse_single_json(&output);
    (output, value)
}

fn cli_batch(input: &Value) -> (Output, Value) {
    let bytes = serde_json::to_vec(input).expect("serialize batch JSON");
    let output = run_cli(&["batch"], &bytes);
    let value = parse_single_json(&output);
    (output, value)
}

fn outcome_error_code(response: &Value) -> Option<&str> {
    if response["outcome"]["kind"] == "error" {
        response["outcome"]["error"]["code"].as_str()
    } else {
        None
    }
}

fn assert_event_lifecycle(group: &[Value], expected_request_id: Option<&str>) {
    assert_eq!(
        group.len(),
        3,
        "each input line emits started/item/finished"
    );
    let (started, item, finished) = (&group[0], &group[1], &group[2]);
    assert_eq!(started["event"], "started");
    assert_eq!(item["event"], "item");
    assert_eq!(finished["event"], "finished");
    for event in group {
        assert_eq!(event["schema_version"], "diff-engine/1");
    }
    let response = &item["response"];
    assert_eq!(item["item_index"], 0);
    assert_eq!(finished["item_count"], 1);
    assert_eq!(started["request_id"], response["request_id"]);
    assert_eq!(item["request_id"], response["request_id"]);
    assert_eq!(finished["request_id"], response["request_id"]);
    assert_eq!(finished["status"], response["status"]);
    let expects_error = response["status"] == "failed" || response["outcome"]["kind"] == "error";
    assert_eq!(
        finished["error_count"],
        json!(if expects_error { 1 } else { 0 })
    );
    assert!(finished["framing_ok"].is_boolean());
    if let Some(id) = expected_request_id {
        assert_eq!(started["request_id"], id);
    }
}

// ---------------------------------------------------------------------------
// 1. Capabilities
// ---------------------------------------------------------------------------

#[test]
fn capabilities_stdout_is_pure_json_and_matches_sdk() {
    let out = run_cli(&["capabilities"], b"ignored stdin");
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let value = parse_single_json(&out);
    let direct = serde_json::to_value(diff_sdk::capabilities()).expect("serialize capabilities");
    assert_eq!(value, direct);

    assert_eq!(value["schema_version"], "diff-engine/1");
    assert_eq!(value["sdk_version"], "0.1.0");
    assert_eq!(value["protocol_version"], "diff-sdk/1");
    assert_eq!(value["read_only"], true);
    assert_eq!(value["applicable_always_false"], true);
    assert_eq!(value["write_back"], false);

    let directory_available = cfg!(feature = "directory");
    assert_eq!(
        value["features"]["directory_inputs"],
        json!(directory_available)
    );
    assert_eq!(value["features"]["batch"], true);
    assert_eq!(value["features"]["inline_inputs"], true);
    assert_eq!(value["features"]["file_inputs"], true);
    assert_eq!(value["features"]["jsonl_events"], true);
    assert_eq!(value["features"]["pagination"], true);
    assert_eq!(value["features"]["cancellation"], true);
    assert_eq!(value["features"]["job_release"], true);
    assert_eq!(value["features"]["job_status"], true);
    assert_eq!(value["features"]["persistence"], false);
    assert_eq!(
        value["protocol_versions"],
        json!(["diff-sdk/1", "diff-sdk/2"])
    );
    assert_eq!(value["job_protocol_version"], "diff-sdk/2");

    // Deterministic limitations map and qualified mode descriptions pass through.
    let limitations = value["limitations"]
        .as_object()
        .expect("capabilities must carry a limitations map");
    assert!(!limitations.is_empty(), "limitations must not be empty");
    assert!(
        limitations.values().all(|reason| reason
            .as_str()
            .map(|r| !r.trim().is_empty())
            .unwrap_or(false)),
        "every limitation must be non-empty text"
    );
    let modes = value["modes"].as_array().expect("modes array");
    let quick = modes
        .iter()
        .find(|mode| mode["id"] == "quick")
        .expect("quick mode entry");
    let quick_description = quick["description"].as_str().expect("quick description");
    assert!(
        quick_description.to_ascii_lowercase().contains("metadata"),
        "quick description must qualify metadata-only behavior: {quick_description}"
    );
    for mode in modes {
        assert!(mode["description"]
            .as_str()
            .map(|text| !text.trim().is_empty())
            .unwrap_or(false));
    }
    let locating = value["locating"]
        .as_object()
        .expect("locating must be an object");
    assert!(!locating.is_empty());
    assert!(
        locating
            .values()
            .all(|text| text.as_str().map(|t| !t.trim().is_empty()).unwrap_or(false)),
        "every locating entry must carry a qualified description"
    );
    let limits_units = value["limits"]["units"]
        .as_object()
        .expect("limits.units must be an object");
    for key in [
        "read_bytes",
        "decode_item_bytes",
        "return_bytes",
        "max_changes",
        "time_ms",
    ] {
        let unit = limits_units[key]
            .as_str()
            .unwrap_or_else(|| panic!("limits.units[{key}] missing"));
        assert!(!unit.trim().is_empty());
    }
    assert_eq!(value["limits"]["zero_means_zero_allowance"], true);

    let formats = value["formats"]
        .as_array()
        .expect("formats must be an array");
    for id in ["bytes", "text", "csv", "local_directory"] {
        assert!(
            formats.iter().any(|entry| entry["id"] == id),
            "capabilities formats must contain {id}"
        );
    }
    let directory = formats
        .iter()
        .find(|entry| entry["id"] == "local_directory")
        .expect("local_directory entry");
    assert_eq!(directory["available"], json!(directory_available));
    if directory_available {
        assert!(
            value["unavailable_reasons"]
                .get("local_directory")
                .map(|reason| reason.is_null())
                .unwrap_or(true),
            "enabled directory must not report an unavailable reason"
        );
    } else {
        let reason = value["unavailable_reasons"]["local_directory"]
            .as_str()
            .expect("disabled directory must explain why it is unavailable");
        assert!(!reason.is_empty());
        let format_reason = directory["unavailable_reason"]
            .as_str()
            .expect("disabled local_directory format must explain why");
        assert!(!format_reason.is_empty());
    }

    // --pretty formats the same value across lines.
    let pretty_out = run_cli(&["capabilities", "--pretty"], b"");
    assert_eq!(exit_code(&pretty_out), 0);
    let pretty_value = parse_single_json(&pretty_out);
    assert_eq!(pretty_value, value);
    let pretty_text = stdout_text(&pretty_out);
    assert!(
        pretty_text.trim().contains('\n'),
        "pretty capabilities should span multiple lines"
    );
}

// ---------------------------------------------------------------------------
// 2. Text compare
// ---------------------------------------------------------------------------

#[test]
fn compare_text_request_matches_sdk_exactly() {
    let input = text_request("text-1", "alpha\nbeta\n", "alpha\ngamma\n");
    let (out, value) = cli_compare(&input);
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));

    let direct = sdk_compare(&input);
    assert_eq!(value, direct, "CLI JSON must equal direct SDK response");

    assert_eq!(value["schema_version"], "diff-engine/1");
    assert_eq!(value["request_id"], "text-1");
    assert_eq!(value["format"], "text");
    assert_eq!(value["status"], "completed");
    assert_eq!(value["read_only"], true);
    assert_eq!(value["applicable"], false);
    assert_eq!(value["outcome"]["kind"], "pair");

    let result = &value["outcome"]["result"];
    assert_eq!(result["schema_version"], "diff-engine/1");
    assert_eq!(result["request_id"], "text-1");
    assert_eq!(result["scope"], "demo.txt");
    assert_eq!(result["state"], "completed");
    assert_eq!(result["mode"], "semantic");
    assert_eq!(result["profile_id"], "text/default");
    assert_eq!(result["rule_revision"], "1");
    assert_eq!(result["adapter_version"], "text-rules/1");
    let left_rev = result["left"]["revision"].as_str().expect("left revision");
    let right_rev = result["right"]["revision"]
        .as_str()
        .expect("right revision");
    assert!(left_rev.starts_with("blake3:"), "{left_rev}");
    assert!(right_rev.starts_with("blake3:"), "{right_rev}");
    assert_ne!(left_rev, right_rev);
    assert_eq!(result["bytes"]["verdict"], "different");
    assert_eq!(result["bytes"]["basis"], "bytewise");
    assert_eq!(result["bytes"]["coverage"], "complete");
    assert_eq!(result["semantic"]["verdict"], "different");
    assert_eq!(result["semantic"]["basis"], "text_rules");
    assert_eq!(result["semantic"]["coverage"], "complete");
    assert_eq!(result["coverage"]["state"], "complete");
    assert_eq!(result["coverage"]["bytes"], "complete");
    assert_eq!(result["coverage"]["semantic"], "complete");
    assert!(result["errors"]
        .as_array()
        .expect("errors array")
        .is_empty());
    assert_eq!(result["applicable"], false);
    assert_eq!(
        result["changes"].as_array().expect("changes array").len(),
        1
    );

    // Inferred format (no explicit `format`) derives text for Semantic without CSV rules.
    let inferred = text_request_inferred("text-2", "alpha\nbeta\n", "alpha\ngamma\n");
    let (inferred_out, inferred_value) = cli_compare(&inferred);
    assert_eq!(exit_code(&inferred_out), 0);
    assert_eq!(inferred_value, sdk_compare(&inferred));
    assert_eq!(inferred_value["format"], "text");

    // --pretty output parses to the same JSON value.
    let pretty = run_cli(
        &["compare", "--pretty"],
        &serde_json::to_vec(&input).expect("serialize"),
    );
    assert_eq!(exit_code(&pretty), 0);
    let pretty_value = parse_single_json(&pretty);
    assert_eq!(pretty_value, value);
    assert!(stdout_text(&pretty).trim().contains('\n'));
}

// ---------------------------------------------------------------------------
// 3. CSV review.json-equivalent samples
// ---------------------------------------------------------------------------

#[test]
fn csv_wire_type_controls_the_actual_verdict() {
    let mut input = csv_request("typed", "utf8", "id,score\n1,10.00\n", "id,score\n1,10.0\n");
    for (kind, expected) in [("text", "different"), ("decimal", "equivalent")] {
        for field in ["value_type", "type"] {
            input["request"]["rules"]["csv"] = json!({
                "key":"id", "column":"score", (field):kind
            });
            let (out, value) = cli_compare(&input);
            assert_eq!(exit_code(&out), 0);
            assert_eq!(value, sdk_compare(&input));
            let result = &value["outcome"]["result"];
            assert_eq!(result["bytes"]["verdict"], "different");
            assert_eq!(result["semantic"]["verdict"], expected, "{field}={kind}");
            assert_eq!(result["coverage"]["state"], "complete");
        }
    }
}

#[test]
fn csv_wire_conflicts_and_unsupported_rules_are_request_errors() {
    for (field, rule) in [
        ("value_type", json!("text")),
        ("keys", json!(["model", "id"])),
        ("columns", json!({"score":{"absolute_tolerance":"0"}})),
        ("ignore_columns", json!(["score"])),
        ("relative_tolerance", json!("0.1")),
    ] {
        let mut input = csv_request("invalid-rules", "utf8", REVIEW_LHS, WITHIN_RHS);
        input["request"]["rules"]["csv"][field] = rule;
        let (out, value) = cli_compare(&input);
        assert_eq!(exit_code(&out), 1, "{field}");
        assert_eq!(value["status"], "failed");
        assert_eq!(value["outcome"]["error"]["code"], "invalid_request");
        assert!(value["outcome"].get("result").is_none());
    }
}

#[test]
fn compare_csv_review_samples_match_sdk_and_fixed_expectations() {
    let cases: [(&str, &str, &str, &str, &str); 3] = [
        ("within", WITHIN_RHS, "10.04", "minor", "equivalent"),
        ("boundary", BOUNDARY_RHS, "10.05", "minor", "equivalent"),
        ("outside", OUTSIDE_RHS, "10.06", "major", "different"),
    ];
    for (id, rhs, right_value, importance, semantic_verdict) in cases {
        for encoding in ["utf8", "hex"] {
            let input = csv_request(id, encoding, REVIEW_LHS, rhs);
            let (out, value) = cli_compare(&input);
            assert_eq!(
                exit_code(&out),
                0,
                "CSV {id}/{encoding} failed: {}",
                stderr_text(&out)
            );
            let direct = sdk_compare(&input);
            assert_eq!(value, direct, "CLI vs SDK mismatch for CSV {id}/{encoding}");

            assert_eq!(value["schema_version"], "diff-engine/1");
            assert_eq!(value["request_id"], id);
            assert_eq!(value["format"], "csv");
            assert_eq!(value["status"], "completed");
            assert_eq!(value["read_only"], true);
            assert_eq!(value["applicable"], false);
            assert_eq!(value["outcome"]["kind"], "pair");

            let result = &value["outcome"]["result"];
            assert_eq!(result["request_id"], id);
            assert_eq!(result["scope"], format!("{id}.csv"));
            assert_eq!(result["state"], "completed");
            assert_eq!(result["profile_id"], "csv-score");
            assert_eq!(result["rule_revision"], "1");
            assert_eq!(result["adapter_version"], "csv-table/1");
            assert_eq!(result["bytes"]["verdict"], "different");
            assert_eq!(result["bytes"]["basis"], "bytewise");
            assert_eq!(result["bytes"]["coverage"], "complete");
            assert_eq!(result["semantic"]["verdict"], semantic_verdict);
            assert_eq!(result["semantic"]["basis"], "csv_cells");
            assert_eq!(result["semantic"]["coverage"], "complete");
            assert_eq!(result["coverage"]["state"], "complete");
            assert!(result["errors"].as_array().expect("errors").is_empty());
            assert_eq!(result["left"]["size_bytes"], 25);
            assert_eq!(result["right"]["size_bytes"], 25);
            assert_eq!(result["applicable"], false);

            let changes = result["changes"].as_array().expect("changes array");
            assert_eq!(changes.len(), 1, "exactly one located CSV change");
            let change = &changes[0];
            assert_eq!(change["kind"], "changed");
            assert_eq!(change["importance"], importance);
            assert_eq!(change["row_key"], "1");
            assert_eq!(change["column"], "score");
            assert_eq!(change["left_value"], "10.00");
            assert_eq!(change["right_value"], right_value);
            assert_eq!(change["left_record"], 1);
            assert_eq!(change["right_record"], 2);
            assert_eq!(change["left"]["span"]["start"], 11);
            assert_eq!(change["left"]["span"]["end"], 16);
            assert_eq!(change["right"]["span"]["start"], 19);
            assert_eq!(change["right"]["span"]["end"], 24);
            assert!(change["left"].get("line").is_none());
            assert!(change["left"].get("normalized").is_none());
            assert!(change["right"].get("line").is_none());
            assert!(change["right"].get("normalized").is_none());
        }
    }

    // Sanity: the fixture strings really are 25 bytes each.
    assert_eq!(REVIEW_LHS.len(), 25);
    assert_eq!(WITHIN_RHS.len(), 25);
    assert_eq!(BOUNDARY_RHS.len(), 25);
    assert_eq!(OUTSIDE_RHS.len(), 25);
    assert_eq!(MTIME, 1_700_000_000);
}

// ---------------------------------------------------------------------------
// 4. JSONL mixed stream
// ---------------------------------------------------------------------------

#[test]
fn jsonl_mixed_stream_events_lifecycle_and_equality() {
    let temp = TempDir::new("jsonl-mixed");

    // Input lines: Some(request JSON) or None for a blank line / malformed line.
    enum Line {
        Blank,
        Request { key: &'static str, value: Value },
        Malformed(&'static str),
    }

    let mut lines: Vec<Line> = vec![
        Line::Request {
            key: "text",
            value: text_request("j-text", "alpha\nbeta\n", "alpha\ngamma\n"),
        },
        Line::Blank,
        Line::Request {
            key: "within",
            value: csv_request("j-within", "utf8", REVIEW_LHS, WITHIN_RHS),
        },
        Line::Request {
            key: "boundary",
            value: csv_request("j-boundary", "utf8", REVIEW_LHS, BOUNDARY_RHS),
        },
        Line::Request {
            key: "outside",
            value: csv_request("j-outside", "hex", REVIEW_LHS, OUTSIDE_RHS),
        },
        Line::Request {
            key: "bytes",
            value: bytes_request("j-bytes", "000102ff", "000102fe"),
        },
    ];

    #[cfg(feature = "directory")]
    let temp_dir = {
        let left = TempDir::new("jsonl-dir-left");
        let right = TempDir::new("jsonl-dir-right");
        for (name, content) in [
            ("within.csv", WITHIN_RHS),
            ("boundary.csv", BOUNDARY_RHS),
            ("outside.csv", OUTSIDE_RHS),
        ] {
            left.write(name, REVIEW_LHS.as_bytes());
            right.write(name, content.as_bytes());
        }
        let request = directory_request(
            "j-dir",
            left.path(),
            right.path(),
            Some("local_directory"),
            true,
        );
        lines.push(Line::Request {
            key: "directory",
            value: request,
        });
        (left, right)
    };

    lines.push(Line::Request {
        key: "unsupported",
        value: unsupported_request("j-unsupported"),
    });
    lines.push(Line::Request {
        key: "missing",
        value: missing_file_request("j-missing", &temp),
    });
    lines.push(Line::Request {
        key: "same",
        value: text_request("j-same", "alpha\nbeta\n", "alpha\nbeta\n"),
    });
    lines.push(Line::Request {
        key: "empty",
        value: text_request("j-empty", "", ""),
    });
    lines.push(Line::Request {
        key: "dup_first",
        value: text_request("j-dup", "alpha\n", "beta\n"),
    });
    lines.push(Line::Request {
        key: "dup_second",
        value: text_request("j-dup", "alpha\n", "gamma\n"),
    });
    lines.push(Line::Request {
        key: "old_schema",
        value: old_schema_request("j-old"),
    });
    lines.push(Line::Request {
        key: "unknown_fields",
        value: with_unknown_fields(text_request("j-unknown", "one\n", "two\n")),
    });
    lines.push(Line::Malformed("{not valid json"));
    lines.push(Line::Request {
        key: "after_malformed",
        value: text_request("j-after", "x\n", "y\n"),
    });

    let mut input = String::new();
    let mut requests_by_event_group: Vec<Option<(&'static str, &Value)>> = Vec::new();
    for line in &lines {
        match line {
            Line::Blank => input.push('\n'),
            Line::Request { key, value } => {
                input.push_str(&serde_json::to_string(value).expect("serialize line"));
                input.push('\n');
                requests_by_event_group.push(Some((key, value)));
            }
            Line::Malformed(text) => {
                input.push_str(text);
                input.push('\n');
                requests_by_event_group.push(None);
            }
        }
    }

    let out = run_cli(&["jsonl"], input.as_bytes());
    assert_eq!(exit_code(&out), 1, "malformed line must make jsonl exit 1");
    let (raw_lines, events) = jsonl_lines(&out);
    assert_eq!(
        events.len(),
        requests_by_event_group.len() * 3,
        "each nonblank input line must emit exactly 3 events (blank lines are ignored)"
    );
    assert_eq!(raw_lines.len(), events.len());

    let mut expected_valid_responses: Vec<Value> = Vec::new();
    let mut valid_jsonl_for_reassemble = String::new();

    for (index, expected) in requests_by_event_group.iter().enumerate() {
        let group = &events[index * 3..index * 3 + 3];
        match expected {
            None => {
                // Malformed JSON line: lifecycle with invalid_json, request_id null, framing_ok false.
                assert_event_lifecycle(group, None);
                let (started, item, finished) = (&group[0], &group[1], &group[2]);
                assert_eq!(started["request_id"], Value::Null);
                assert_eq!(started["format"], Value::Null);
                assert_eq!(finished["framing_ok"], false);
                let response = &item["response"];
                assert_eq!(response["request_id"], Value::Null);
                assert_eq!(response["status"], "failed");
                assert_eq!(response["outcome"]["kind"], "error");
                assert_eq!(response["read_only"], true);
                assert_eq!(response["applicable"], false);
                let code = outcome_error_code(response).expect("error code");
                assert_eq!(
                    code, "invalid_json",
                    "syntactically invalid JSON line must report invalid_json"
                );
            }
            Some((key, value)) => {
                let id = value["request"]["request_id"].as_str();
                assert_event_lifecycle(group, id);
                let (item, finished) = (&group[1], &group[2]);
                assert_eq!(finished["framing_ok"], true);
                let response = &item["response"];

                if *key == "dup_second" {
                    // Stream-level duplicate: later occurrence does not compare.
                    assert_eq!(response["status"], "failed");
                    assert_eq!(response["outcome"]["kind"], "error");
                    assert_eq!(response["outcome"]["error"]["code"], "duplicate_request_id");
                    assert_eq!(response["outcome"]["error"]["field"], "request_id");
                    assert_eq!(response["request_id"], "j-dup");
                    // Standalone compare of the same request would still succeed;
                    // the duplicate rule is per JSONL stream.
                    let (standalone_out, standalone_value) = cli_compare(value);
                    assert_eq!(exit_code(&standalone_out), 0);
                    assert_eq!(standalone_value, sdk_compare(value));
                    assert_eq!(standalone_value["outcome"]["kind"], "pair");
                } else if *key == "old_schema" {
                    assert_eq!(response["status"], "failed");
                    assert_eq!(response["outcome"]["kind"], "error");
                    assert_eq!(response["outcome"]["error"]["code"], "invalid_request");
                    assert_eq!(response["request_id"], "j-old");
                    assert_eq!(response, &sdk_compare(value));
                    let (standalone_out, standalone_value) = cli_compare(value);
                    assert_eq!(exit_code(&standalone_out), 0);
                    assert_eq!(&standalone_value, response);
                } else {
                    let direct = sdk_compare(value);
                    assert_eq!(
                        response, &direct,
                        "JSONL item.response must equal direct SDK for {key}"
                    );
                    let (standalone_out, standalone_value) = cli_compare(value);
                    assert_eq!(exit_code(&standalone_out), 0);
                    assert_eq!(
                        standalone_value, direct,
                        "CLI compare must equal direct SDK for {key}"
                    );
                    match *key {
                        "unsupported" => {
                            assert_eq!(outcome_error_code(response), Some("unsupported_format"));
                            assert_eq!(response["status"], "failed");
                        }
                        "missing" => {
                            assert_eq!(outcome_error_code(response), Some("read_error"));
                            assert_eq!(response["status"], "failed");
                        }
                        "same" => {
                            assert_eq!(response["status"], "completed");
                            let result = &response["outcome"]["result"];
                            assert_eq!(result["bytes"]["verdict"], "same");
                            assert_eq!(result["semantic"]["verdict"], "equivalent");
                        }
                        "unknown_fields" => {
                            let clean = text_request("j-unknown", "one\n", "two\n");
                            assert_eq!(response, &sdk_compare(&clean));
                        }
                        _ => {}
                    }
                }

                // Reassemble the framing-valid subset (the framing-invalid
                // malformed line is excluded from this subset).
                expected_valid_responses.push(response.clone());
                for raw in &raw_lines[index * 3..index * 3 + 3] {
                    valid_jsonl_for_reassemble.push_str(raw);
                    valid_jsonl_for_reassemble.push('\n');
                }
            }
        }
    }

    // Reassemble the framing-valid portion via the SDK helper.
    let reassembled = reassemble_jsonl(&valid_jsonl_for_reassemble)
        .expect("well-formed JSONL stream must reassemble");
    assert_eq!(reassembled, expected_valid_responses);

    #[cfg(feature = "directory")]
    {
        let response = expected_valid_responses
            .iter()
            .find(|response| response["request_id"] == "j-dir")
            .expect("directory response present");
        assert_eq!(response["status"], "completed");
        assert_eq!(response["outcome"]["kind"], "directory");
        assert_eq!(response["outcome"]["report"]["state"], "complete");
        let _ = &temp_dir;
    }
}

#[test]
fn jsonl_valid_stream_reassembles_and_truncation_is_incomplete() {
    let requests = vec![
        text_request("stream-text", "alpha\n", "beta\n"),
        csv_request("stream-csv", "utf8", REVIEW_LHS, WITHIN_RHS),
        bytes_request("stream-bytes", "00ff", "00fe"),
        unsupported_request("stream-unsupported"),
    ];
    let mut input = String::new();
    for request in &requests {
        input.push_str(&serde_json::to_string(request).expect("serialize"));
        input.push('\n');
    }
    let out = run_cli(&["jsonl"], input.as_bytes());
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let (raw_lines, events) = jsonl_lines(&out);
    assert_eq!(events.len(), requests.len() * 3);
    for group in events.chunks(3) {
        assert_event_lifecycle(group, None);
        assert_eq!(group[2]["framing_ok"], true);
    }

    let full_text = stdout_text(&out);
    let reassembled = reassemble_jsonl(&full_text).expect("complete stream must reassemble");
    assert_eq!(reassembled.len(), requests.len());
    for (response, request) in reassembled.iter().zip(requests.iter()) {
        assert_eq!(response, &sdk_compare(request));
    }

    // Drop the last `finished` line: the stream is incomplete and must be rejected.
    assert_eq!(raw_lines.len(), requests.len() * 3);
    let truncated_text = format!("{}\n", raw_lines[..raw_lines.len() - 1].join("\n"));
    let err = reassemble_jsonl(&truncated_text).expect_err("truncated stream must not reassemble");
    let err_value = serde_json::to_value(&err).expect("serialize SdkError");
    assert_eq!(
        err_value["code"], "incomplete_stream",
        "dropping finished must report incomplete_stream: {err_value}"
    );
    // Every remaining line individually still parses as JSON.
    for line in truncated_text.lines() {
        let value: Value = serde_json::from_str(line).expect("truncated line still parses");
        assert!(value["event"].is_string());
    }

    // Dropping an `item` line is also incomplete/invalid.
    let mut without_item: Vec<String> = raw_lines.clone();
    without_item.remove(1);
    let without_item_text = format!("{}\n", without_item.join("\n"));
    let err = reassemble_jsonl(&without_item_text).expect_err("missing item must not reassemble");
    let err_value = serde_json::to_value(&err).expect("serialize SdkError");
    assert_eq!(
        err_value["code"], "incomplete_stream",
        "missing item must report incomplete_stream: {err_value}"
    );
}

// ---------------------------------------------------------------------------
// 5. Batch JSON mode
// ---------------------------------------------------------------------------

#[test]
fn batch_mixed_requests_match_sdk_and_per_request_compare() {
    let temp = TempDir::new("batch-mixed");
    let text = text_request("b-text", "alpha\nbeta\n", "alpha\ngamma\n");
    let csv = csv_request("b-csv", "utf8", REVIEW_LHS, BOUNDARY_RHS);
    let unsupported = unsupported_request("b-unsupported");
    let missing = missing_file_request("b-missing", &temp);
    let requests = vec![
        text.clone(),
        csv.clone(),
        unsupported.clone(),
        missing.clone(),
    ];
    let batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "batch-1",
        "requests": requests
    });

    let (out, value) = cli_batch(&batch);
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let direct = sdk_batch(&requests);
    // The direct `batch(&[SdkRequest])` API has no batch_id parameter, so its
    // response omits batch_id; every other field must match exactly.
    assert!(direct.get("batch_id").is_none());
    let mut cli_without_batch_id = value.clone();
    cli_without_batch_id
        .as_object_mut()
        .expect("batch response object")
        .remove("batch_id");
    assert_eq!(
        cli_without_batch_id, direct,
        "CLI batch payload must equal direct SDK batch"
    );

    assert_eq!(value["schema_version"], "diff-engine/1");
    assert_eq!(value["batch_id"], "batch-1");
    assert_eq!(value["total"], 4);
    assert_eq!(value["succeeded"], 2);
    assert_eq!(value["failed"], 2);
    let responses = value["responses"].as_array().expect("responses array");
    assert_eq!(responses.len(), 4);
    let expected_ids = ["b-text", "b-csv", "b-unsupported", "b-missing"];
    for (response, id) in responses.iter().zip(expected_ids.iter()) {
        assert_eq!(response["request_id"], *id);
    }
    assert_eq!(responses[0]["status"], "completed");
    assert_eq!(responses[0]["outcome"]["kind"], "pair");
    assert_eq!(
        responses[0]["outcome"]["result"]["semantic"]["verdict"],
        "different"
    );
    assert_eq!(responses[1]["status"], "completed");
    assert_eq!(
        responses[1]["outcome"]["result"]["semantic"]["verdict"],
        "equivalent"
    );
    assert_eq!(
        responses[1]["outcome"]["result"]["changes"][0]["importance"],
        "minor"
    );
    assert_eq!(responses[2]["status"], "failed");
    assert_eq!(
        outcome_error_code(&responses[2]),
        Some("unsupported_format")
    );
    assert_eq!(responses[3]["status"], "failed");
    assert_eq!(outcome_error_code(&responses[3]), Some("read_error"));
    assert!(responses[3]["outcome"]["error"]["path"].is_string());

    // Per-request CLI compare must equal the batch response for each item.
    for (request, response) in requests.iter().zip(responses.iter()) {
        let (single_out, single_value) = cli_compare(request);
        assert_eq!(exit_code(&single_out), 0);
        assert_eq!(
            &single_value, response,
            "batch response must equal CLI compare"
        );
        assert_eq!(&single_value, &sdk_compare(request));
    }

    // Empty batch is valid with zero totals.
    let empty_requests: Vec<Value> = Vec::new();
    let empty_batch = json!({"schema_version": "diff-engine/1", "requests": empty_requests});
    let (empty_out, empty_value) = cli_batch(&empty_batch);
    assert_eq!(exit_code(&empty_out), 0);
    assert_eq!(empty_value, sdk_batch(&empty_requests));
    assert_eq!(empty_value["total"], 0);
    assert_eq!(empty_value["succeeded"], 0);
    assert_eq!(empty_value["failed"], 0);
    assert_eq!(empty_value["responses"], json!([]));
    assert!(empty_value
        .get("errors")
        .map(|errors| errors.as_array().map(|a| a.is_empty()).unwrap_or(true))
        .unwrap_or(true));
}

#[test]
fn batch_duplicate_request_ids_are_flagged_without_affecting_unique_items() {
    let dup_a = text_request("dup", "alpha\n", "beta\n");
    let unique_a = text_request("unique-1", "alpha\n", "alpha\n");
    let dup_b = csv_request("dup", "utf8", REVIEW_LHS, WITHIN_RHS);
    let unique_b = bytes_request("unique-2", "0102", "0102");
    let requests = vec![
        dup_a.clone(),
        unique_a.clone(),
        dup_b.clone(),
        unique_b.clone(),
    ];
    let batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "dup-batch",
        "requests": requests
    });

    let (out, value) = cli_batch(&batch);
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let direct = sdk_batch(&requests);
    assert!(direct.get("batch_id").is_none());
    let mut cli_without_batch_id = value.clone();
    cli_without_batch_id
        .as_object_mut()
        .expect("batch response object")
        .remove("batch_id");
    assert_eq!(cli_without_batch_id, direct);
    assert_eq!(value["batch_id"], "dup-batch");

    assert_eq!(value["total"], 4);
    assert_eq!(value["succeeded"], 2);
    assert_eq!(value["failed"], 2);
    let responses = value["responses"].as_array().expect("responses array");
    assert_eq!(responses.len(), 4);
    for index in [0usize, 2] {
        let response = &responses[index];
        assert_eq!(response["request_id"], "dup");
        assert_eq!(response["status"], "failed");
        assert_eq!(response["outcome"]["kind"], "error");
        assert_eq!(response["outcome"]["error"]["code"], "duplicate_request_id");
        assert_eq!(response["outcome"]["error"]["field"], "request_id");
    }
    assert_eq!(responses[1]["request_id"], "unique-1");
    assert_eq!(responses[1]["status"], "completed");
    assert_eq!(
        responses[1]["outcome"]["result"]["bytes"]["verdict"],
        "same"
    );
    assert_eq!(responses[3]["request_id"], "unique-2");
    assert_eq!(responses[3]["status"], "completed");
    assert_eq!(
        responses[3]["outcome"]["result"]["bytes"]["verdict"],
        "same"
    );
}

#[test]
fn batch_malformed_items_preserve_count_and_order() {
    let valid = text_request("b-valid", "alpha\n", "beta\n");
    let raw_batch = format!(
        r#"{{"schema_version":"diff-engine/1","batch_id":"b-malformed","requests":[{},{{"bad":true}},42,{{"format":"text","request":{{"schema_version":"diff-engine/1"}},"input":{{"kind":"inline"}}}}]}}"#,
        serde_json::to_string(&valid).expect("serialize valid request")
    );
    let out = run_cli(&["batch"], raw_batch.as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "valid batch framing must exit 0; stderr: {}",
        stderr_text(&out)
    );
    let value = parse_single_json(&out);

    assert_eq!(value["batch_id"], "b-malformed");
    assert_eq!(value["total"], 4);
    assert_eq!(value["succeeded"], 1);
    assert_eq!(value["failed"], 3);
    let responses = value["responses"].as_array().expect("responses array");
    assert_eq!(responses.len(), 4);
    assert_eq!(responses[0], sdk_compare(&valid));
    let (single_out, single_value) = cli_compare(&valid);
    assert_eq!(exit_code(&single_out), 0);
    assert_eq!(responses[0], single_value);
    for response in &responses[1..] {
        assert_eq!(response["request_id"], Value::Null);
        assert_eq!(response["status"], "failed");
        assert_eq!(response["outcome"]["kind"], "error");
        assert_eq!(response["read_only"], true);
        assert_eq!(response["applicable"], false);
        let code = outcome_error_code(response).expect("error code");
        assert_eq!(
            code, "invalid_request",
            "malformed batch item placeholder must report invalid_request"
        );
    }
}

#[test]
fn batch_top_level_errors_output_batch_error_protocol_and_exit_1() {
    struct Case {
        label: &'static str,
        input: Vec<u8>,
        expected_code: &'static str,
        expected_field: Option<&'static str>,
    }
    let cases = vec![
        Case {
            label: "malformed_json",
            input: b"{not json".to_vec(),
            expected_code: "invalid_json",
            expected_field: None,
        },
        Case {
            label: "empty_stdin",
            input: Vec::new(),
            expected_code: "invalid_json",
            expected_field: None,
        },
        Case {
            label: "whitespace_only_stdin",
            input: b"   \n\t".to_vec(),
            expected_code: "invalid_json",
            expected_field: None,
        },
        Case {
            label: "invalid_utf8",
            input: vec![0xff, 0xfe, 0x00],
            expected_code: "invalid_json",
            expected_field: None,
        },
        Case {
            label: "missing_requests",
            input: br#"{"schema_version":"diff-engine/1","batch_id":"b-missing"}"#.to_vec(),
            expected_code: "invalid_request",
            expected_field: Some("requests"),
        },
        Case {
            label: "missing_schema_version",
            input: br#"{"requests":[]}"#.to_vec(),
            expected_code: "invalid_request",
            expected_field: Some("schema_version"),
        },
        Case {
            label: "schema_non_string",
            input: br#"{"schema_version":1,"requests":[]}"#.to_vec(),
            expected_code: "invalid_request",
            expected_field: Some("schema_version"),
        },
        Case {
            label: "old_top_schema",
            input: br#"{"schema_version":"draft-1","requests":[]}"#.to_vec(),
            expected_code: "invalid_request",
            expected_field: Some("schema_version"),
        },
        Case {
            label: "requests_non_array_object",
            input: br#"{"schema_version":"diff-engine/1","requests":{}}"#.to_vec(),
            expected_code: "invalid_request",
            expected_field: Some("requests"),
        },
        Case {
            label: "requests_non_array_string",
            input: br#"{"schema_version":"diff-engine/1","requests":"nope"}"#.to_vec(),
            expected_code: "invalid_request",
            expected_field: Some("requests"),
        },
        Case {
            label: "batch_id_number",
            input: br#"{"schema_version":"diff-engine/1","batch_id":123,"requests":[]}"#.to_vec(),
            expected_code: "invalid_request",
            expected_field: Some("batch_id"),
        },
        Case {
            label: "batch_id_bool",
            input: br#"{"schema_version":"diff-engine/1","batch_id":true,"requests":[]}"#.to_vec(),
            expected_code: "invalid_request",
            expected_field: Some("batch_id"),
        },
        Case {
            label: "batch_id_array",
            input: br#"{"schema_version":"diff-engine/1","batch_id":[],"requests":[]}"#.to_vec(),
            expected_code: "invalid_request",
            expected_field: Some("batch_id"),
        },
        Case {
            label: "batch_id_object",
            input: br#"{"schema_version":"diff-engine/1","batch_id":{},"requests":[]}"#.to_vec(),
            expected_code: "invalid_request",
            expected_field: Some("batch_id"),
        },
        Case {
            label: "top_level_array",
            input: b"[]".to_vec(),
            expected_code: "invalid_request",
            expected_field: None,
        },
        Case {
            label: "top_level_string",
            input: br#""batch""#.to_vec(),
            expected_code: "invalid_request",
            expected_field: None,
        },
        Case {
            label: "top_level_number",
            input: b"42".to_vec(),
            expected_code: "invalid_request",
            expected_field: None,
        },
        Case {
            label: "top_level_bool",
            input: b"true".to_vec(),
            expected_code: "invalid_request",
            expected_field: None,
        },
        Case {
            label: "top_level_null",
            input: b"null".to_vec(),
            expected_code: "invalid_request",
            expected_field: None,
        },
    ];
    for case in cases {
        let label = case.label;
        let out = run_cli(&["batch"], &case.input);
        assert_eq!(
            exit_code(&out),
            1,
            "batch top-level error {label} must exit 1; stderr: {}",
            stderr_text(&out)
        );
        let value = parse_single_json(&out);
        assert_eq!(value["schema_version"], "diff-engine/1", "{label}");
        assert_eq!(value["total"], 0, "{label}");
        assert_eq!(value["succeeded"], 0, "{label}");
        assert_eq!(value["failed"], 0, "{label}");
        assert_eq!(value["responses"], json!([]), "{label}");
        let errors = value["errors"]
            .as_array()
            .unwrap_or_else(|| panic!("{label}: batch errors array required"));
        assert_eq!(errors.len(), 1, "{label}: exactly one batch-level error");
        assert_eq!(
            errors[0]["code"], case.expected_code,
            "{label}: exact batch error code"
        );
        if let Some(field) = case.expected_field {
            assert_eq!(errors[0]["field"], field, "{label}: error field");
        }
        assert!(errors[0]["message"]
            .as_str()
            .map(|m| !m.is_empty())
            .unwrap_or(false));
    }
}

// ---------------------------------------------------------------------------
// 6. Directory compare (feature gated)
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
#[test]
fn directory_compare_cli_and_jsonl_match_sdk_and_partial_orphan() {
    let left = TempDir::new("dir-left");
    let right = TempDir::new("dir-right");
    for (name, rhs) in [
        ("boundary.csv", BOUNDARY_RHS),
        ("outside.csv", OUTSIDE_RHS),
        ("within.csv", WITHIN_RHS),
    ] {
        left.write(name, REVIEW_LHS.as_bytes());
        right.write(name, rhs.as_bytes());
    }
    let request = directory_request(
        "dir-c",
        left.path(),
        right.path(),
        Some("local_directory"),
        true,
    );
    let (out, value) = cli_compare(&request);
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let direct = sdk_compare(&request);
    assert_eq!(value, direct);

    assert_eq!(value["status"], "completed");
    assert_eq!(value["format"], "local_directory");
    assert_eq!(value["read_only"], true);
    assert_eq!(value["applicable"], false);
    assert_eq!(value["outcome"]["kind"], "directory");
    assert_eq!(value["request_id"], "dir-c");
    let report = &value["outcome"]["report"];
    assert_eq!(report["state"], "complete");
    assert_eq!(report["results_valid"], true);
    assert_eq!(report["adapter_version"], "dir-local/1");
    assert_eq!(report["profile_id"], "csv-score");
    assert_eq!(report["rule_revision"], "1");
    let entries = report["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 3);
    let rels: Vec<&str> = entries
        .iter()
        .map(|entry| entry["rel"].as_str().expect("rel"))
        .collect();
    assert_eq!(rels, vec!["boundary.csv", "outside.csv", "within.csv"]);
    for entry in entries {
        assert_eq!(entry["outcome"]["kind"], "compared");
        assert_eq!(entry["outcome"]["adapter"], "csv");
        assert!(entry["outcome"]["semantic_skip"].is_null());
    }
    let find = |rel: &str| {
        entries
            .iter()
            .find(|entry| entry["rel"] == rel)
            .unwrap_or_else(|| panic!("missing entry {rel}"))
    };
    let within = &find("within.csv")["outcome"]["result"];
    assert_eq!(within["semantic"]["verdict"], "equivalent");
    assert_eq!(within["changes"][0]["importance"], "minor");
    assert_eq!(within["changes"][0]["left"]["span"]["start"], 11);
    assert_eq!(within["changes"][0]["right"]["span"]["end"], 24);
    let boundary = &find("boundary.csv")["outcome"]["result"];
    assert_eq!(boundary["semantic"]["verdict"], "equivalent");
    assert_eq!(boundary["changes"][0]["importance"], "minor");
    let outside = &find("outside.csv")["outcome"]["result"];
    assert_eq!(outside["semantic"]["verdict"], "different");
    assert_eq!(outside["changes"][0]["importance"], "major");

    // JSONL entry for the same directory request must match.
    let line = serde_json::to_string(&request).expect("serialize");
    let jsonl_out = run_cli(&["jsonl"], format!("{line}\n").as_bytes());
    assert_eq!(exit_code(&jsonl_out), 0);
    let (_, events) = jsonl_lines(&jsonl_out);
    assert_event_lifecycle(&events, Some("dir-c"));
    assert_eq!(events[2]["framing_ok"], true);
    assert_eq!(events[1]["response"], value);
    let reassembled = reassemble_jsonl(&stdout_text(&jsonl_out)).expect("reassemble directory");
    assert_eq!(reassembled, vec![value.clone()]);

    // Clean one-sided orphan run (AUD-031): results_valid=true, state=complete.
    let pleft = TempDir::new("dir-partial-left");
    let pright = TempDir::new("dir-partial-right");
    pleft.write("a.txt", b"hello\n");
    pleft.write("orphan.txt", b"only on left\n");
    pright.write("a.txt", b"hello world\n");
    let partial_request = directory_request("dir-p", pleft.path(), pright.path(), None, false);
    let (pout, pvalue) = cli_compare(&partial_request);
    assert_eq!(exit_code(&pout), 0, "stderr: {}", stderr_text(&pout));
    assert_eq!(pvalue, sdk_compare(&partial_request));
    assert_eq!(pvalue["status"], "completed");
    assert_eq!(pvalue["outcome"]["kind"], "directory");
    let preport = &pvalue["outcome"]["report"];
    assert_eq!(preport["state"], "complete");
    assert_eq!(preport["results_valid"], true);
    let pentries = preport["entries"].as_array().expect("entries");
    let orphan = pentries
        .iter()
        .find(|entry| entry["rel"] == "orphan.txt")
        .expect("orphan entry");
    assert_eq!(orphan["outcome"]["kind"], "left_only");
    let a = pentries
        .iter()
        .find(|entry| entry["rel"] == "a.txt")
        .expect("a.txt entry");
    assert_eq!(a["outcome"]["kind"], "compared");
    assert_eq!(a["outcome"]["result"]["semantic"]["verdict"], "different");
    // JSONL matches as well.
    let pline = serde_json::to_string(&partial_request).expect("serialize");
    let pjsonl = run_cli(&["jsonl"], format!("{pline}\n").as_bytes());
    assert_eq!(exit_code(&pjsonl), 0);
    let (_, pevents) = jsonl_lines(&pjsonl);
    assert_event_lifecycle(&pevents, Some("dir-p"));
    assert_eq!(pevents[1]["response"], pvalue);

    // Genuine partial run: file-vs-directory type conflict stays results_valid=true, state=partial.
    pleft.write("conflict", b"file\n");
    std::fs::create_dir_all(pright.path().join("conflict")).expect("conflict dir");
    let conflict_req = directory_request("dir-pc", pleft.path(), pright.path(), None, false);
    let (cout, cvalue) = cli_compare(&conflict_req);
    assert_eq!(exit_code(&cout), 0, "stderr: {}", stderr_text(&cout));
    assert_eq!(cvalue, sdk_compare(&conflict_req));
    assert_eq!(cvalue["status"], "partial");
    assert_eq!(cvalue["outcome"]["report"]["state"], "partial");
    assert_eq!(cvalue["outcome"]["report"]["results_valid"], true);
}

#[cfg(not(feature = "directory"))]
#[test]
fn directory_request_without_feature_returns_structured_unsupported_format() {
    let left = TempDir::new("dir-nofeat-left");
    let right = TempDir::new("dir-nofeat-right");
    left.write("a.txt", b"a\n");
    right.write("a.txt", b"a\n");
    let request = directory_request("dir-off", left.path(), right.path(), None, false);
    let (out, value) = cli_compare(&request);
    assert_eq!(
        exit_code(&out),
        0,
        "unsupported format is a valid request; stderr: {}",
        stderr_text(&out)
    );
    assert_eq!(value, sdk_compare(&request));
    assert_eq!(value["status"], "failed");
    assert_eq!(value["request_id"], "dir-off");
    assert_eq!(value["outcome"]["kind"], "error");
    assert_eq!(value["outcome"]["error"]["code"], "unsupported_format");
    assert_eq!(value["outcome"]["error"]["format"], "local_directory");
}

// ---------------------------------------------------------------------------
// 7. Invalid inputs, framing errors, help/version and usage errors
// ---------------------------------------------------------------------------

#[test]
fn compare_invalid_inputs_produce_protocol_errors() {
    struct Case {
        label: &'static str,
        input: Vec<u8>,
        expected_code: &'static str,
    }
    // JSON syntax errors, empty/non-UTF-8 stdin: exact invalid_json.
    // Valid JSON missing/wrong fields or wrong top-level type: exact invalid_request.
    let framing_cases = vec![
        Case {
            label: "malformed_json",
            input: b"{not json".to_vec(),
            expected_code: "invalid_json",
        },
        Case {
            label: "empty_stdin",
            input: Vec::new(),
            expected_code: "invalid_json",
        },
        Case {
            label: "whitespace_only_stdin",
            input: b"   \n\t".to_vec(),
            expected_code: "invalid_json",
        },
        Case {
            label: "invalid_utf8",
            input: vec![0xff, 0xfe, b'{'],
            expected_code: "invalid_json",
        },
        Case {
            label: "missing_fields",
            input: br#"{"format":"text"}"#.to_vec(),
            expected_code: "invalid_request",
        },
        Case {
            label: "not_json_object_top_level",
            input: br#"{"format":"text","request":42,"input":{}}"#.to_vec(),
            expected_code: "invalid_request",
        },
        Case {
            label: "top_level_array",
            input: b"[]".to_vec(),
            expected_code: "invalid_request",
        },
        Case {
            label: "top_level_string",
            input: br#""text""#.to_vec(),
            expected_code: "invalid_request",
        },
        Case {
            label: "top_level_number",
            input: b"42".to_vec(),
            expected_code: "invalid_request",
        },
        Case {
            label: "top_level_bool",
            input: b"true".to_vec(),
            expected_code: "invalid_request",
        },
        Case {
            label: "top_level_null",
            input: b"null".to_vec(),
            expected_code: "invalid_request",
        },
        Case {
            label: "format_wrong_type",
            input: br#"{"format":123}"#.to_vec(),
            expected_code: "invalid_request",
        },
        Case {
            label: "schema_version_wrong_type",
            input: br#"{"format":"text","request":{"schema_version":1,"request_id":"sid"}}"#
                .to_vec(),
            expected_code: "invalid_request",
        },
    ];
    for case in framing_cases {
        let label = case.label;
        let out = run_cli(&["compare"], &case.input);
        assert_eq!(
            exit_code(&out),
            1,
            "compare framing error {label} must exit 1; stderr: {}",
            stderr_text(&out)
        );
        let value = parse_single_json(&out);
        assert_eq!(value["schema_version"], "diff-engine/1", "{label}");
        assert_eq!(value["status"], "failed", "{label}");
        assert_eq!(value["read_only"], true, "{label}");
        assert_eq!(value["applicable"], false, "{label}");
        assert_eq!(value["outcome"]["kind"], "error", "{label}");
        let code = value["outcome"]["error"]["code"].as_str().expect("code");
        assert_eq!(
            code, case.expected_code,
            "{label}: exact framing error code"
        );
        assert!(value["outcome"]["error"]["message"]
            .as_str()
            .map(|m| !m.is_empty())
            .unwrap_or(false));
        if label == "missing_fields"
            || label == "top_level_array"
            || label == "top_level_string"
            || label == "top_level_number"
            || label == "top_level_bool"
            || label == "top_level_null"
            || label == "format_wrong_type"
        {
            assert_eq!(value["request_id"], Value::Null, "{label}");
        }
        if label == "schema_version_wrong_type" {
            // Extractable raw request_id/format are preserved on a decoded
            // top-level object whose SdkRequest deserialization failed.
            assert_eq!(value["request_id"], "sid", "{label}");
            assert_eq!(value["format"], "text", "{label}");
        }
    }

    // Invalid hex is a valid request framing with a request-level invalid_request.
    let mut bad_hex = csv_request("hex-bad", "utf8", REVIEW_LHS, WITHIN_RHS);
    bad_hex["input"]["left"] = json!({"encoding": "hex", "data": "zz"});
    let (out, value) = cli_compare(&bad_hex);
    assert_eq!(
        exit_code(&out),
        0,
        "valid request framing with bad hex must exit 0; stderr: {}",
        stderr_text(&out)
    );
    assert_eq!(value, sdk_compare(&bad_hex));
    assert_eq!(value["request_id"], "hex-bad");
    assert_eq!(value["status"], "failed");
    assert_eq!(value["outcome"]["kind"], "error");
    assert_eq!(value["outcome"]["error"]["code"], "invalid_request");

    // Odd-length hex also fails structurally.
    let mut odd_hex = bytes_request("odd-hex", "0", "00");
    odd_hex["input"]["left"]["data"] = json!("0");
    let (odd_out, odd_value) = cli_compare(&odd_hex);
    assert_eq!(exit_code(&odd_out), 0);
    assert_eq!(odd_value["status"], "failed");
    assert_eq!(odd_value["outcome"]["kind"], "error");
    assert_eq!(odd_value["outcome"]["error"]["code"], "invalid_request");

    // Unknown encoding is rejected as invalid_request.
    let mut bad_enc = text_request("enc-bad", "a", "b");
    bad_enc["input"]["left"]["encoding"] = json!("base64");
    let (enc_out, enc_value) = cli_compare(&bad_enc);
    assert_eq!(exit_code(&enc_out), 0);
    assert_eq!(enc_value["status"], "failed");
    assert_eq!(enc_value["outcome"]["error"]["code"], "invalid_request");

    // Old schema (draft-1): parsed framing, request-level invalid_request.
    let old = old_schema_request("old-schema");
    let (old_out, old_value) = cli_compare(&old);
    assert_eq!(
        exit_code(&old_out),
        0,
        "old schema is request-level invalid, not framing; stderr: {}",
        stderr_text(&old_out)
    );
    assert_eq!(old_value, sdk_compare(&old));
    assert_eq!(old_value["request_id"], "old-schema");
    assert_eq!(old_value["status"], "failed");
    assert_eq!(old_value["outcome"]["kind"], "error");
    assert_eq!(old_value["outcome"]["error"]["code"], "invalid_request");
}

#[test]
fn jsonl_invalid_inputs_and_blank_lines() {
    // Zero-byte stdin: invalid_json lifecycle, exit 1.
    let empty_out = run_cli(&["jsonl"], b"");
    assert_eq!(exit_code(&empty_out), 1);
    let (_, empty_events) = jsonl_lines(&empty_out);
    assert_eq!(empty_events.len(), 3);
    assert_event_lifecycle(&empty_events, None);
    assert_eq!(empty_events[0]["request_id"], Value::Null);
    assert_eq!(empty_events[2]["framing_ok"], false);
    let code = outcome_error_code(&empty_events[1]["response"]).expect("error code");
    assert_eq!(code, "invalid_json", "zero-byte stdin is invalid_json");

    // Blank lines only: ignored, no events, exit 0.
    let blank_out = run_cli(&["jsonl"], b"\n  \n\n");
    assert_eq!(exit_code(&blank_out), 0);
    assert!(stdout_text(&blank_out).trim().is_empty());

    // Invalid UTF-8 line between valid lines: emits invalid_json lifecycle and
    // still processes later valid lines; exit 1.
    let first = text_request("utf8-first", "alpha\n", "beta\n");
    let last = text_request("utf8-last", "gamma\n", "delta\n");
    let mut input = Vec::new();
    input.extend_from_slice(serde_json::to_string(&first).unwrap().as_bytes());
    input.push(b'\n');
    input.extend_from_slice(&[0xff, 0xfe, 0xfd]);
    input.push(b'\n');
    input.extend_from_slice(serde_json::to_string(&last).unwrap().as_bytes());
    input.push(b'\n');
    let out = run_cli(&["jsonl"], &input);
    assert_eq!(exit_code(&out), 1);
    let (_, events) = jsonl_lines(&out);
    assert_eq!(events.len(), 9);
    assert_event_lifecycle(&events[0..3], Some("utf8-first"));
    assert_eq!(events[2]["framing_ok"], true);
    assert_event_lifecycle(&events[3..6], None);
    assert_eq!(events[3]["request_id"], Value::Null);
    assert_eq!(events[5]["framing_ok"], false);
    let bad_code = outcome_error_code(&events[4]["response"]).expect("error code");
    assert_eq!(
        bad_code, "invalid_json",
        "non-UTF-8 line is a JSON/framing error"
    );
    assert_event_lifecycle(&events[6..9], Some("utf8-last"));
    assert_eq!(events[1]["response"], sdk_compare(&first));
    assert_eq!(events[7]["response"], sdk_compare(&last));
}

#[test]
fn usage_errors_help_and_version() {
    // Unknown subcommand / flags: stderr diagnostic, empty stdout, exit 2.
    let usage_cases: Vec<Vec<&str>> = vec![
        vec![],
        vec!["frobnicate"],
        vec!["compare", "--bogus"],
        vec!["capabilities", "--bogus"],
        vec!["batch", "extra"],
        vec!["jsonl", "--pretty"],
        vec!["--bogus"],
        vec!["compare", "--pretty", "--pretty"],
    ];
    for args in usage_cases {
        let out = run_cli(&args, b"");
        assert_eq!(
            exit_code(&out),
            2,
            "args {args:?} must exit 2; stderr: {}",
            stderr_text(&out)
        );
        assert!(
            out.stdout.is_empty(),
            "usage error {args:?} must leave stdout empty, got: {}",
            stdout_text(&out)
        );
        assert!(
            !stderr_text(&out).trim().is_empty(),
            "usage error {args:?} must write a diagnostic to stderr"
        );
    }

    // Help and version: human text on stdout, exit 0.
    for args in [vec!["--help"], vec!["-h"]] {
        let out = run_cli(&args, b"");
        assert_eq!(exit_code(&out), 0);
        let text = stdout_text(&out);
        assert!(!text.trim().is_empty());
        assert!(
            !text.trim_start().starts_with('{'),
            "help output is human text, not protocol JSON"
        );
        assert!(text.contains("capabilities") && text.contains("compare"));
    }
    for args in [vec!["--version"], vec!["-V"]] {
        let out = run_cli(&args, b"");
        assert_eq!(exit_code(&out), 0);
        let text = stdout_text(&out);
        assert!(
            text.contains(env!("CARGO_PKG_VERSION")),
            "version: {text:?}"
        );
        assert!(!text.trim_start().starts_with('{'));
    }
}

// ---------------------------------------------------------------------------
// 8. Repeat determinism
// ---------------------------------------------------------------------------

#[test]
fn repeated_runs_are_byte_identical() {
    let text = text_request("det-text", "alpha\nbeta\n", "alpha\ngamma\n");
    let csv_samples: [(&str, &str, &str); 3] = [
        ("det-csv-within", WITHIN_RHS, "equivalent"),
        ("det-csv-boundary", BOUNDARY_RHS, "equivalent"),
        ("det-csv-outside", OUTSIDE_RHS, "different"),
    ];
    let mut requests = vec![text.clone()];
    let mut labels: Vec<(&str, Option<&str>)> = vec![("det-text", None)];
    for (id, rhs, verdict) in csv_samples {
        requests.push(csv_request(id, "utf8", REVIEW_LHS, rhs));
        labels.push((id, Some(verdict)));
    }
    requests.push(unsupported_request("det-unsupported"));
    labels.push(("det-unsupported", None));

    // Direct SDK repeated compare and CLI compare/jsonl repeated runs for
    // every fixed request (text, three CSV tolerance samples, unsupported).
    // These run in both feature builds, including --no-default-features.
    for (request, (label, expected_verdict)) in requests.iter().zip(labels.iter()) {
        let sdk_a = sdk_compare(request);
        let sdk_b = sdk_compare(request);
        assert_eq!(sdk_a, sdk_b, "direct SDK compare must be deterministic");
        if let Some(verdict) = expected_verdict {
            assert_eq!(sdk_a["status"], "completed", "{label} must complete");
            assert_eq!(
                sdk_a["outcome"]["result"]["semantic"]["verdict"], *verdict,
                "{label} semantic verdict"
            );
        } else if *label == "det-text" {
            assert_eq!(sdk_a["status"], "completed", "text must complete");
        } else {
            assert_eq!(sdk_a["status"], "failed", "unsupported format fails");
            assert_eq!(
                sdk_a["outcome"]["error"]["code"], "unsupported_format",
                "unsupported format error code"
            );
        }

        let bytes = serde_json::to_vec(request).expect("serialize");
        let first = run_cli(&["compare"], &bytes);
        let second = run_cli(&["compare"], &bytes);
        assert_eq!(exit_code(&first), 0, "{label} compare exit code");
        assert_eq!(
            first.stdout, second.stdout,
            "compare output must be deterministic for {label}"
        );
        assert_eq!(
            parse_single_json(&first),
            sdk_a,
            "compare output must equal SDK for {label}"
        );

        let line = format!("{}\n", serde_json::to_string(request).expect("serialize"));
        let j1 = run_cli(&["jsonl"], line.as_bytes());
        let j2 = run_cli(&["jsonl"], line.as_bytes());
        assert_eq!(exit_code(&j1), 0, "{label} jsonl exit code");
        assert_eq!(
            j1.stdout, j2.stdout,
            "jsonl output must be deterministic for {label}"
        );
        let reassembled = reassemble_jsonl(&stdout_text(&j1)).expect("reassemble jsonl");
        assert_eq!(
            reassembled,
            vec![sdk_a],
            "jsonl must reassemble to SDK response for {label}"
        );
    }

    let batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "det-batch",
        "requests": requests
    });
    let batch_bytes = serde_json::to_vec(&batch).expect("serialize");
    let b1 = run_cli(&["batch"], &batch_bytes);
    let b2 = run_cli(&["batch"], &batch_bytes);
    assert_eq!(exit_code(&b1), 0);
    assert_eq!(b1.stdout, b2.stdout, "batch output must be deterministic");

    let c1 = run_cli(&["capabilities"], b"");
    let c2 = run_cli(&["capabilities"], b"");
    assert_eq!(
        c1.stdout, c2.stdout,
        "capabilities output must be deterministic"
    );

    #[cfg(feature = "directory")]
    {
        let left = TempDir::new("det-dir-left");
        let right = TempDir::new("det-dir-right");
        for (rel, rhs) in [
            ("within.csv", WITHIN_RHS),
            ("boundary.csv", BOUNDARY_RHS),
            ("outside.csv", OUTSIDE_RHS),
        ] {
            left.write(rel, REVIEW_LHS.as_bytes());
            right.write(rel, rhs.as_bytes());
            pin_mtime(&left.path().join(rel));
            pin_mtime(&right.path().join(rel));
        }
        let dir_request = directory_request(
            "det-dir",
            left.path(),
            right.path(),
            Some("local_directory"),
            true,
        );
        let s1 = sdk_compare(&dir_request);
        let s2 = sdk_compare(&dir_request);
        assert_eq!(s1, s2, "direct SDK directory compare must be deterministic");
        // The directory comparison must be a real, successful comparison of
        // the live fixture roots (not a failed/deleted-root response).
        assert_eq!(s1["status"], "completed", "directory compare must complete");
        assert_eq!(s1["outcome"]["kind"], "directory");
        assert_eq!(s1["outcome"]["report"]["state"], "complete");
        assert_eq!(s1["outcome"]["report"]["results_valid"], true);
        let entries = s1["outcome"]["report"]["entries"]
            .as_array()
            .expect("directory report entries");
        assert_eq!(entries.len(), 3, "expected three CSV entries");
        assert!(!entries.is_empty());

        let dir_bytes = serde_json::to_vec(&dir_request).expect("serialize dir request");
        let d1 = run_cli(&["compare"], &dir_bytes);
        let d2 = run_cli(&["compare"], &dir_bytes);
        assert_eq!(exit_code(&d1), 0);
        assert_eq!(
            d1.stdout, d2.stdout,
            "directory compare output must be byte-identical"
        );
        assert_eq!(parse_single_json(&d1), s1);

        let dir_batch = json!({
            "schema_version": "diff-engine/1",
            "requests": [dir_request.clone()]
        });
        let dir_batch_bytes = serde_json::to_vec(&dir_batch).expect("serialize dir batch");
        let db1 = run_cli(&["batch"], &dir_batch_bytes);
        let db2 = run_cli(&["batch"], &dir_batch_bytes);
        assert_eq!(exit_code(&db1), 0);
        assert_eq!(
            db1.stdout, db2.stdout,
            "directory batch output must be byte-identical"
        );
        let db_value = parse_single_json(&db1);
        assert_eq!(db_value["responses"][0]["status"], "completed");
        assert_eq!(
            db_value["responses"][0]["outcome"]["report"]["state"],
            "complete"
        );

        let dir_line = format!(
            "{}\n",
            serde_json::to_string(&dir_request).expect("serialize dir line")
        );
        let dj1 = run_cli(&["jsonl"], dir_line.as_bytes());
        let dj2 = run_cli(&["jsonl"], dir_line.as_bytes());
        assert_eq!(exit_code(&dj1), 0);
        assert_eq!(
            dj1.stdout, dj2.stdout,
            "directory jsonl output must be byte-identical"
        );
        let reassembled =
            reassemble_jsonl(&stdout_text(&dj1)).expect("directory jsonl reassembles");
        assert_eq!(reassembled, vec![s1]);
    }
}

// ---------------------------------------------------------------------------
// 9. Three-entry equality: SDK / CLI JSON / CLI JSONL
// ---------------------------------------------------------------------------

#[test]
fn sdk_cli_json_and_cli_jsonl_agree_for_all_vectors() {
    let temp = TempDir::new("three-entry");
    #[cfg_attr(not(feature = "directory"), allow(unused_mut))]
    let mut vectors: Vec<(&str, Value)> = vec![
        (
            "text",
            text_request("eq-text", "alpha\nbeta\n", "alpha\ngamma\n"),
        ),
        (
            "bytes_exact",
            bytes_request("eq-bytes", "000102ff", "000102fe"),
        ),
        (
            "csv_within",
            csv_request("eq-within", "utf8", REVIEW_LHS, WITHIN_RHS),
        ),
        (
            "csv_boundary",
            csv_request("eq-boundary", "utf8", REVIEW_LHS, BOUNDARY_RHS),
        ),
        (
            "csv_outside",
            csv_request("eq-outside", "hex", REVIEW_LHS, OUTSIDE_RHS),
        ),
        ("same_text", text_request("eq-same", "same\n", "same\n")),
        ("empty_text", text_request("eq-empty", "", "")),
        ("unsupported", unsupported_request("eq-unsupported")),
        ("read_error", missing_file_request("eq-missing", &temp)),
    ];

    #[cfg(feature = "directory")]
    {
        let left = TempDir::new("three-dir-left");
        let right = TempDir::new("three-dir-right");
        left.write("a.csv", REVIEW_LHS.as_bytes());
        right.write("a.csv", OUTSIDE_RHS.as_bytes());
        vectors.push((
            "directory",
            directory_request(
                "eq-dir",
                left.path(),
                right.path(),
                Some("local_directory"),
                true,
            ),
        ));
        // Run all vectors while the real temp directories are still alive.
        run_three_entry_vectors(&vectors);
    }

    #[cfg(not(feature = "directory"))]
    run_three_entry_vectors(&vectors);

    // Mixed success/failure batch: CLI batch == SDK batch == reassembled JSONL.
    let batch_requests = vec![
        text_request("mk-text", "alpha\nbeta\n", "alpha\ngamma\n"),
        bytes_request("mk-bytes", "000102ff", "000102fe"),
        csv_request("mk-csv", "utf8", REVIEW_LHS, WITHIN_RHS),
        unsupported_request("mk-unsupported"),
        missing_file_request("mk-missing", &temp),
    ];
    let batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "mk-batch",
        "requests": batch_requests
    });
    let (batch_out, batch_value) = cli_batch(&batch);
    assert_eq!(
        exit_code(&batch_out),
        0,
        "stderr: {}",
        stderr_text(&batch_out)
    );
    let batch_direct = sdk_batch(&batch_requests);
    assert!(batch_direct.get("batch_id").is_none());
    assert_eq!(batch_value["batch_id"], "mk-batch");
    let mut cli_without_batch_id = batch_value.clone();
    cli_without_batch_id
        .as_object_mut()
        .expect("batch response object")
        .remove("batch_id");
    assert_eq!(cli_without_batch_id, batch_direct);
    assert_eq!(batch_value["total"], 5);
    assert_eq!(batch_value["succeeded"], 3);
    assert_eq!(batch_value["failed"], 2);
    let batch_responses = batch_value["responses"]
        .as_array()
        .expect("responses array")
        .clone();

    let mut jsonl_input = String::new();
    for request in &batch_requests {
        jsonl_input.push_str(&serde_json::to_string(request).expect("serialize"));
        jsonl_input.push('\n');
    }
    let jsonl_out = run_cli(&["jsonl"], jsonl_input.as_bytes());
    assert_eq!(
        exit_code(&jsonl_out),
        0,
        "stderr: {}",
        stderr_text(&jsonl_out)
    );
    let (_, events) = jsonl_lines(&jsonl_out);
    assert_eq!(events.len(), batch_requests.len() * 3);
    let jsonl_responses: Vec<Value> = events
        .chunks(3)
        .map(|group| {
            assert_event_lifecycle(group, None);
            assert_eq!(group[2]["framing_ok"], true);
            group[1]["response"].clone()
        })
        .collect();
    assert_eq!(jsonl_responses, batch_responses);
    let reassembled = reassemble_jsonl(&stdout_text(&jsonl_out)).expect("reassemble batch lines");
    assert_eq!(reassembled, batch_responses);
    for (request, response) in batch_requests.iter().zip(batch_responses.iter()) {
        assert_eq!(response, &sdk_compare(request));
        let (single_out, single_value) = cli_compare(request);
        assert_eq!(exit_code(&single_out), 0);
        assert_eq!(&single_value, response);
    }
}

fn run_three_entry_vectors(vectors: &[(&str, Value)]) {
    for (label, request) in vectors {
        let (out, cli_json) = cli_compare(request);
        assert_eq!(
            exit_code(&out),
            0,
            "vector {label}: valid request framing must exit 0; stderr: {}",
            stderr_text(&out)
        );
        let sdk = sdk_compare(request);
        assert_eq!(cli_json, sdk, "vector {label}: CLI JSON must equal SDK");

        // Pretty form parses to the same value.
        let pretty = run_cli(
            &["compare", "--pretty"],
            &serde_json::to_vec(request).expect("serialize"),
        );
        assert_eq!(exit_code(&pretty), 0);
        assert_eq!(
            parse_single_json(&pretty),
            sdk,
            "vector {label}: pretty JSON"
        );

        // JSONL single-line entry.
        let line = format!(
            "{}\n",
            serde_json::to_string(request).expect("serialize request")
        );
        let jsonl_out = run_cli(&["jsonl"], line.as_bytes());
        assert_eq!(
            exit_code(&jsonl_out),
            0,
            "vector {label}: jsonl framing is valid; stderr: {}",
            stderr_text(&jsonl_out)
        );
        let (_, events) = jsonl_lines(&jsonl_out);
        assert_eq!(events.len(), 3, "vector {label}: 3 events");
        assert_event_lifecycle(&events, None);
        assert_eq!(events[2]["framing_ok"], true, "vector {label}");
        let reassembled = reassemble_jsonl(&stdout_text(&jsonl_out))
            .unwrap_or_else(|err| panic!("vector {label}: reassemble failed: {err:?}"));
        assert_eq!(reassembled.len(), 1, "vector {label}");
        assert_eq!(reassembled[0], sdk, "vector {label}: JSONL reassembled");
        assert_eq!(
            events[1]["response"], sdk,
            "vector {label}: JSONL item.response"
        );
        assert_eq!(
            events[1]["response"], cli_json,
            "vector {label}: JSONL vs CLI JSON"
        );
    }
}

// ---------------------------------------------------------------------------
// 10. Contract-change semantics and parity coverage (G2.1 review round)
// ---------------------------------------------------------------------------

struct ParityOutcome {
    sdk: Value,
    cli_events: Vec<Value>,
}

/// Run one framing-valid request through all four entries (direct SDK,
/// CLI compare, CLI single-item batch, CLI JSONL + reassembly) and assert
/// exact equality between them.
fn four_entry_parity(input: &Value) -> ParityOutcome {
    let sdk = sdk_compare(input);
    let (compare_out, cli_json) = cli_compare(input);
    assert_eq!(
        exit_code(&compare_out),
        0,
        "compare exit; stderr: {}",
        stderr_text(&compare_out)
    );
    assert_eq!(cli_json, sdk, "CLI compare must equal direct SDK");

    let batch_request = json!({
        "schema_version": "diff-engine/1",
        "requests": [input.clone()]
    });
    let batch_out = run_cli(
        &["batch"],
        &serde_json::to_vec(&batch_request).expect("serialize batch"),
    );
    assert_eq!(
        exit_code(&batch_out),
        0,
        "single-item batch exit; stderr: {}",
        stderr_text(&batch_out)
    );
    let batch_value = parse_single_json(&batch_out);
    assert_eq!(
        batch_value,
        sdk_batch(std::slice::from_ref(input)),
        "single-item CLI batch must equal direct SDK batch"
    );
    assert_eq!(batch_value["total"], 1);
    assert_eq!(
        batch_value["responses"][0], sdk,
        "single-item batch response must equal direct SDK compare"
    );

    let line = format!(
        "{}\n",
        serde_json::to_string(input).expect("serialize request line")
    );
    let jsonl_out = run_cli(&["jsonl"], line.as_bytes());
    assert_eq!(
        exit_code(&jsonl_out),
        0,
        "jsonl valid request exit; stderr: {}",
        stderr_text(&jsonl_out)
    );
    let (_, events) = jsonl_lines(&jsonl_out);
    assert_eq!(events.len(), 3, "one request emits started/item/finished");
    assert_event_lifecycle(&events, None);
    assert_eq!(events[2]["framing_ok"], true);
    assert_eq!(events[1]["response"], sdk);
    let reassembled = reassemble_jsonl(&stdout_text(&jsonl_out))
        .expect("single valid request JSONL must reassemble");
    assert_eq!(reassembled.len(), 1);
    assert_eq!(reassembled[0], sdk);
    ParityOutcome {
        sdk,
        cli_events: events,
    }
}

#[test]
fn jsonl_schema_invalid_line_does_not_claim_request_id() {
    // Valid JSON object whose SdkRequest deserialization fails: extractable
    // raw request_id and format are preserved in the framing-false lifecycle,
    // but the line must not claim the id in the session's duplicate set.
    let invalid_line = r#"{"format":"text","request":{"schema_version":"diff-engine/1","request_id":"reuse-id","scope":"s","left":{"locator":"l"},"right":{"locator":"r"},"mode":"semantic","profile":{"id":"text/default","rule_revision":"1"},"rules":{"text":{}},"limits":{"read_bytes":67108864,"decode_item_bytes":4194304,"return_bytes":4194304,"max_changes":10000,"time_ms":60000}}}"#;
    let valid = text_request("reuse-id", "alpha\nbeta\n", "alpha\ngamma\n");
    let input = format!(
        "{}\n{}\n",
        invalid_line,
        serde_json::to_string(&valid).expect("serialize valid")
    );

    let out = run_cli(&["jsonl"], input.as_bytes());
    assert_eq!(exit_code(&out), 1, "framing-invalid line makes exit 1");
    let (raw_lines, events) = jsonl_lines(&out);
    assert_eq!(events.len(), 6, "two nonblank lines emit six events");

    assert_event_lifecycle(&events[0..3], Some("reuse-id"));
    assert_eq!(events[0]["format"], "text");
    assert_eq!(events[2]["framing_ok"], false);
    let invalid_response = &events[1]["response"];
    assert_eq!(invalid_response["request_id"], "reuse-id");
    assert_eq!(invalid_response["format"], "text");
    assert_eq!(invalid_response["status"], "failed");
    assert_eq!(invalid_response["outcome"]["kind"], "error");
    assert_eq!(
        invalid_response["outcome"]["error"]["code"],
        "invalid_request"
    );

    assert_event_lifecycle(&events[3..6], Some("reuse-id"));
    assert_eq!(events[5]["framing_ok"], true);
    let valid_response = &events[4]["response"];
    assert_eq!(valid_response["status"], "completed");
    assert_eq!(valid_response["outcome"]["kind"], "pair");
    assert_eq!(
        valid_response["outcome"]["result"]["request_id"],
        "reuse-id"
    );
    assert_eq!(valid_response, &sdk_compare(&valid));

    // The framing-false invalid_request error lifecycle is still structurally
    // reassemblable (and keeps the invalid response as an error, never a
    // successful compare result).
    let full = reassemble_jsonl(&stdout_text(&out)).expect("error lifecycle reassembles");
    assert_eq!(full.len(), 2);
    assert_eq!(&full[0], invalid_response);
    assert_eq!(&full[1], valid_response);

    // The framing-valid subset reassembles to the single executed response.
    let valid_subset = format!("{}\n", raw_lines[3..6].join("\n"));
    let reassembled = reassemble_jsonl(&valid_subset).expect("valid subset reassembles");
    assert_eq!(reassembled, vec![sdk_compare(&valid)]);

    // CLI compare on the schema-invalid document: framing false, exit 1,
    // invalid_request (deserialization failure), extractable id/format kept.
    let compare_out = run_cli(&["compare"], invalid_line.as_bytes());
    assert_eq!(exit_code(&compare_out), 1);
    let compare_value = parse_single_json(&compare_out);
    assert_eq!(compare_value["request_id"], "reuse-id");
    assert_eq!(compare_value["format"], "text");
    assert_eq!(compare_value["status"], "failed");
    assert_eq!(compare_value["outcome"]["kind"], "error");
    assert_eq!(compare_value["outcome"]["error"]["code"], "invalid_request");
    assert_eq!(&compare_value, invalid_response);
}

#[test]
fn batch_malformed_item_raw_id_collision_leaves_valid_item_executing() {
    let valid_collide = text_request("collide", "alpha\n", "beta\n");
    let malformed_collide = json!({
        "format": "csv",
        "request": {"schema_version": "diff-engine/1", "request_id": "collide"}
    });
    let valid_other = text_request("other", "alpha\n", "alpha\n");
    let malformed_other = json!({
        "format": "text",
        "request": {"schema_version": "diff-engine/1", "request_id": "other"}
    });
    let batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "collide-batch",
        "requests": [
            valid_collide.clone(),
            malformed_collide,
            valid_other.clone(),
            malformed_other
        ]
    });
    let out = run_cli(
        &["batch"],
        &serde_json::to_vec(&batch).expect("serialize batch"),
    );
    assert_eq!(
        exit_code(&out),
        0,
        "framing-valid batch exits 0; stderr: {}",
        stderr_text(&out)
    );
    let value = parse_single_json(&out);
    assert_eq!(value["total"], 4);
    assert_eq!(value["succeeded"], 2);
    assert_eq!(value["failed"], 2);
    let responses = value["responses"].as_array().expect("responses");
    assert_eq!(responses.len(), 4);

    // Valid items sharing a raw id with a malformed item are NOT duplicates.
    assert_eq!(responses[0], sdk_compare(&valid_collide));
    assert_eq!(responses[0]["status"], "completed");
    assert_eq!(responses[0]["outcome"]["kind"], "pair");
    assert_eq!(responses[0]["outcome"]["result"]["request_id"], "collide");
    assert_eq!(responses[2], sdk_compare(&valid_other));
    assert_eq!(responses[2]["status"], "completed");
    assert_eq!(responses[2]["outcome"]["result"]["request_id"], "other");

    let expected_placeholders = [
        (&responses[1], "collide", "csv"),
        (&responses[3], "other", "text"),
    ];
    for (response, expected_id, expected_format) in expected_placeholders {
        assert_eq!(response["request_id"], expected_id);
        assert_eq!(response["format"], expected_format);
        assert_eq!(response["status"], "failed");
        assert_eq!(response["outcome"]["kind"], "error");
        assert_eq!(response["outcome"]["error"]["code"], "invalid_request");
    }
    for response in responses {
        if response["outcome"]["kind"] == "error" {
            assert_ne!(
                response["outcome"]["error"]["code"], "duplicate_request_id",
                "malformed item must not trigger duplicate_request_id"
            );
        }
    }

    // Valid duplicates still reject every valid occurrence; the malformed
    // item sharing the id remains an invalid_request placeholder.
    let valid_dup_a = text_request("dup", "alpha\n", "beta\n");
    let valid_dup_b = csv_request("dup", "utf8", REVIEW_LHS, WITHIN_RHS);
    let malformed_dup = json!({
        "format": "text",
        "request": {"schema_version": "diff-engine/1", "request_id": "dup"}
    });
    let solo = text_request("solo", "gamma\n", "delta\n");
    let batch2 = json!({
        "schema_version": "diff-engine/1",
        "requests": [valid_dup_a, malformed_dup, valid_dup_b, solo]
    });
    let out2 = run_cli(
        &["batch"],
        &serde_json::to_vec(&batch2).expect("serialize batch2"),
    );
    assert_eq!(exit_code(&out2), 0);
    let value2 = parse_single_json(&out2);
    assert_eq!(value2["total"], 4);
    assert_eq!(value2["succeeded"], 1);
    assert_eq!(value2["failed"], 3);
    let responses2 = value2["responses"].as_array().expect("responses2");
    for index in [0usize, 2] {
        assert_eq!(responses2[index]["request_id"], "dup");
        assert_eq!(responses2[index]["outcome"]["kind"], "error");
        assert_eq!(
            responses2[index]["outcome"]["error"]["code"],
            "duplicate_request_id"
        );
        assert_eq!(responses2[index]["outcome"]["error"]["field"], "request_id");
    }
    assert_eq!(responses2[1]["request_id"], "dup");
    assert_eq!(responses2[1]["outcome"]["kind"], "error");
    assert_eq!(responses2[1]["outcome"]["error"]["code"], "invalid_request");
    assert_eq!(responses2[3]["status"], "completed");
}

#[test]
fn batch_id_type_validation_and_null_accepted() {
    let item = text_request("bid-item", "alpha\n", "beta\n");
    for bad in [json!(123), json!(true), json!([]), json!({"id": "x"})] {
        let batch = json!({
            "schema_version": "diff-engine/1",
            "batch_id": bad,
            "requests": [item.clone()]
        });
        let out = run_cli(
            &["batch"],
            &serde_json::to_vec(&batch).expect("serialize bad batch_id"),
        );
        assert_eq!(exit_code(&out), 1, "bad batch_id {bad} must exit 1");
        let value = parse_single_json(&out);
        assert_eq!(value["total"], 0);
        assert_eq!(value["succeeded"], 0);
        assert_eq!(value["failed"], 0);
        assert_eq!(value["responses"], json!([]));
        assert!(value.get("batch_id").map(|id| id.is_null()).unwrap_or(true));
        let errors = value["errors"].as_array().expect("errors array");
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["code"], "invalid_request");
        assert_eq!(errors[0]["field"], "batch_id");
    }

    // null batch_id is accepted just like an absent one.
    let batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": null,
        "requests": [item.clone()]
    });
    let out = run_cli(
        &["batch"],
        &serde_json::to_vec(&batch).expect("serialize null batch_id"),
    );
    assert_eq!(exit_code(&out), 0, "null batch_id is accepted");
    let value = parse_single_json(&out);
    assert!(value.get("batch_id").map(|id| id.is_null()).unwrap_or(true));
    assert_eq!(value["total"], 1);
    assert_eq!(value["succeeded"], 1);
    assert_eq!(value["responses"][0], sdk_compare(&item));
    assert!(value
        .get("errors")
        .map(|errors| errors.as_array().map(|a| a.is_empty()).unwrap_or(true))
        .unwrap_or(true));
}

#[test]
fn empty_string_request_id_is_not_duplicate_in_batch_and_jsonl() {
    let empty_id = text_request("", "alpha\n", "beta\n");
    let direct = sdk_compare(&empty_id);
    assert_eq!(direct["status"], "failed");
    assert_eq!(direct["outcome"]["kind"], "error");
    assert_eq!(direct["outcome"]["error"]["code"], "invalid_request");
    assert!(direct["request_id"].is_null());

    let batch = json!({
        "schema_version": "diff-engine/1",
        "requests": [empty_id.clone(), empty_id.clone()]
    });
    let batch_out = run_cli(
        &["batch"],
        &serde_json::to_vec(&batch).expect("serialize batch"),
    );
    assert_eq!(
        exit_code(&batch_out),
        0,
        "valid framing with request-level errors exits 0"
    );
    let batch_value = parse_single_json(&batch_out);
    assert_eq!(batch_value["total"], 2);
    assert_eq!(batch_value["succeeded"], 0);
    assert_eq!(batch_value["failed"], 2);
    let responses = batch_value["responses"].as_array().expect("responses");
    assert_eq!(responses.len(), 2);
    for response in responses {
        assert_eq!(response, &direct);
        assert_eq!(response["outcome"]["error"]["code"], "invalid_request");
        assert_ne!(response["outcome"]["error"]["code"], "duplicate_request_id");
        assert!(response["request_id"].is_null());
    }

    let line = serde_json::to_string(&empty_id).expect("serialize line");
    let input = format!("{line}\n{line}\n");
    let jsonl_out = run_cli(&["jsonl"], input.as_bytes());
    assert_eq!(
        exit_code(&jsonl_out),
        0,
        "valid framing lines with request-level errors exit 0"
    );
    let (_, events) = jsonl_lines(&jsonl_out);
    assert_eq!(events.len(), 6);
    for group in events.chunks(3) {
        assert_event_lifecycle(group, None);
        assert_eq!(group[0]["request_id"], Value::Null);
        assert_eq!(group[2]["framing_ok"], true);
        assert_eq!(group[2]["status"], "failed");
        assert_eq!(group[2]["error_count"], 1);
        assert_eq!(group[1]["response"], direct);
        assert_eq!(
            group[1]["response"]["outcome"]["error"]["code"],
            "invalid_request"
        );
    }
    let reassembled =
        reassemble_jsonl(&stdout_text(&jsonl_out)).expect("reassemble error responses");
    assert_eq!(reassembled, vec![direct.clone(), direct]);
}

#[test]
fn old_schema_takes_precedence_over_format_errors() {
    let mut request = unsupported_request("old-xml");
    request["request"]["schema_version"] = json!("draft-1");
    let parity = four_entry_parity(&request);
    let response = &parity.sdk;
    assert_eq!(response["request_id"], "old-xml");
    assert_eq!(response["format"], "yaml");
    assert_eq!(response["status"], "failed");
    assert_eq!(response["outcome"]["kind"], "error");
    assert_eq!(
        response["outcome"]["error"]["code"], "invalid_request",
        "old schema must take precedence over the unknown format error"
    );
    assert_eq!(parity.cli_events[2]["framing_ok"], true);
    assert_eq!(parity.cli_events[2]["status"], "failed");
    assert_eq!(parity.cli_events[2]["error_count"], 1);
}

#[test]
fn jsonl_line_endings_and_final_line_edge_cases() {
    // CRLF-separated valid lines.
    let first = text_request("crlf-1", "alpha\n", "beta\n");
    let second = text_request("crlf-2", "gamma\n", "delta\n");
    let crlf_input = format!(
        "{}\r\n{}\r\n",
        serde_json::to_string(&first).unwrap(),
        serde_json::to_string(&second).unwrap()
    );
    let out = run_cli(&["jsonl"], crlf_input.as_bytes());
    assert_eq!(exit_code(&out), 0, "CRLF lines must parse");
    let (_, events) = jsonl_lines(&out);
    assert_eq!(events.len(), 6);
    assert_event_lifecycle(&events[0..3], Some("crlf-1"));
    assert_event_lifecycle(&events[3..6], Some("crlf-2"));
    assert_eq!(events[2]["framing_ok"], true);
    assert_eq!(events[5]["framing_ok"], true);
    let reassembled = reassemble_jsonl(&stdout_text(&out)).expect("CRLF stream reassembles");
    assert_eq!(reassembled, vec![sdk_compare(&first), sdk_compare(&second)]);

    // Mixed CRLF/LF, blank CRLF lines, and a valid final line without newline.
    let third = text_request("mixed-3", "one\n", "two\n");
    let mixed_input = format!(
        "{}\r\n\r\n{}\n   \r\n{}",
        serde_json::to_string(&first).unwrap(),
        serde_json::to_string(&second).unwrap(),
        serde_json::to_string(&third).unwrap()
    );
    let mixed_out = run_cli(&["jsonl"], mixed_input.as_bytes());
    assert_eq!(
        exit_code(&mixed_out),
        0,
        "mixed endings + final line without newline exit 0"
    );
    let (_, mixed_events) = jsonl_lines(&mixed_out);
    assert_eq!(mixed_events.len(), 9, "blank CRLF lines are ignored");
    assert_event_lifecycle(&mixed_events[0..3], Some("crlf-1"));
    assert_event_lifecycle(&mixed_events[3..6], Some("crlf-2"));
    assert_event_lifecycle(&mixed_events[6..9], Some("mixed-3"));
    let mixed_reassembled =
        reassemble_jsonl(&stdout_text(&mixed_out)).expect("mixed stream reassembles");
    assert_eq!(
        mixed_reassembled,
        vec![
            sdk_compare(&first),
            sdk_compare(&second),
            sdk_compare(&third)
        ]
    );

    // Invalid final line without a trailing newline still emits its framing
    // error lifecycle and exits 1; earlier valid lines still succeed.
    let bad_final = format!(
        "{}\n{{broken without newline",
        serde_json::to_string(&first).unwrap()
    );
    let bad_out = run_cli(&["jsonl"], bad_final.as_bytes());
    assert_eq!(exit_code(&bad_out), 1);
    let (_, bad_events) = jsonl_lines(&bad_out);
    assert_eq!(bad_events.len(), 6);
    assert_event_lifecycle(&bad_events[0..3], Some("crlf-1"));
    assert_eq!(bad_events[2]["framing_ok"], true);
    assert_event_lifecycle(&bad_events[3..6], None);
    assert_eq!(bad_events[5]["framing_ok"], false);
    assert_eq!(
        outcome_error_code(&bad_events[4]["response"]),
        Some("invalid_json")
    );

    // Blank-only input without a trailing newline: no events, exit 0.
    for blank in [&b"   "[..], &b"\t \t"[..], &b"\r\n\r\n"[..]] {
        let blank_out = run_cli(&["jsonl"], blank);
        assert_eq!(exit_code(&blank_out), 0);
        assert!(
            stdout_text(&blank_out).trim().is_empty(),
            "blank-only input emits no events"
        );
    }
}

#[test]
fn stdout_write_failure_exits_1_with_stderr_diagnostic() {
    let temp = TempDir::new("stdout-fail");
    temp.write("readonly-out.json", b"");
    let path = temp.path().join("readonly-out.json");
    let readonly = std::fs::OpenOptions::new()
        .read(true)
        .open(&path)
        .expect("open read-only stdout target");
    let input =
        serde_json::to_vec(&text_request("wf-1", "alpha\n", "beta\n")).expect("serialize request");
    let output = run_cli_with_stdout_file(&["compare"], &input, readonly);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout write failure must exit 1; stderr: {}",
        stderr_text(&output)
    );
    let err = stderr_text(&output);
    assert!(
        err.contains("diff-cli:") && err.contains("stdout"),
        "stderr must carry a CLI diagnostic, got: {err:?}"
    );
    assert!(
        !err.to_ascii_lowercase().contains("panic"),
        "write failure must not panic: {err:?}"
    );
    assert_eq!(
        std::fs::metadata(&path).expect("stat target").len(),
        0,
        "read-only file must stay untouched"
    );
}

#[test]
fn stdout_write_failure_all_commands_exit_1_with_stderr_diagnostic() {
    let temp = TempDir::new("stdout-fail-all");
    let request = text_request("wf-all", "alpha\n", "beta\n");
    let compare_input = serde_json::to_vec(&request).expect("serialize request");
    let session_input = json!({
        "protocol_version": "diff-sdk/2",
        "schema_version": "diff-engine/1",
        "op": "job.create",
        "request": request
    });
    let jsonl_input = format!(
        "{}\n",
        serde_json::to_string(&request).expect("serialize request")
    );
    let batch_input = serde_json::to_vec(&json!({
        "schema_version": "diff-engine/1",
        "requests": [request]
    }))
    .expect("serialize batch");
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("compare", compare_input, false),
        ("capabilities", Vec::new(), false),
        ("batch", batch_input, false),
        ("jsonl", jsonl_input.into_bytes(), true),
        ("session", format!("{session_input}\n").into_bytes(), false),
    ];
    for (command, input, allow_flush_diagnostic) in cases {
        let rel = format!("readonly-{command}.out");
        temp.write(&rel, b"");
        let path = temp.path().join(&rel);
        let readonly = std::fs::OpenOptions::new()
            .read(true)
            .open(&path)
            .unwrap_or_else(|err| panic!("open read-only stdout target for {command}: {err}"));
        let output = run_cli_with_stdout_file(&[command], &input, readonly);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{command}: stdout write failure must exit 1; stderr: {}",
            stderr_text(&output)
        );
        let err = stderr_text(&output);
        let diagnostic_ok = err.contains("diff-cli: failed to write stdout:")
            || (allow_flush_diagnostic && err.contains("diff-cli: failed to flush stdout:"));
        assert!(
            diagnostic_ok,
            "{command}: stderr must carry the stdout write diagnostic, got: {err:?}"
        );
        assert!(
            !err.to_ascii_lowercase().contains("panic"),
            "{command}: write failure must not panic: {err:?}"
        );
        assert_eq!(
            std::fs::metadata(&path)
                .unwrap_or_else(|err| panic!("stat {command} target: {err}"))
                .len(),
            0,
            "{command}: read-only file must stay untouched"
        );
    }
}

#[test]
fn batch_two_malformed_items_same_request_id_yield_two_placeholders() {
    let malformed_first = json!({
        "format": "csv",
        "request": {"schema_version": "diff-engine/1", "request_id": "same"}
    });
    let malformed_second = json!({
        "format": "text",
        "request": {"schema_version": "diff-engine/1", "request_id": "same"}
    });
    let valid_same_id = text_request("same", "alpha\n", "beta\n");
    let batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "same-id-batch",
        "requests": [malformed_first, malformed_second, valid_same_id.clone()]
    });
    let out = run_cli(
        &["batch"],
        &serde_json::to_vec(&batch).expect("serialize batch"),
    );
    assert_eq!(
        exit_code(&out),
        0,
        "framing-valid batch exits 0; stderr: {}",
        stderr_text(&out)
    );
    let value = parse_single_json(&out);
    assert_eq!(value["total"], 3);
    assert_eq!(value["succeeded"], 1);
    assert_eq!(value["failed"], 2);
    let responses = value["responses"].as_array().expect("responses");
    assert_eq!(responses.len(), 3);
    let expected_placeholders = [
        (&responses[0], "same", "csv"),
        (&responses[1], "same", "text"),
    ];
    for (response, expected_id, expected_format) in expected_placeholders {
        assert_eq!(response["request_id"], expected_id);
        assert_eq!(response["format"], expected_format);
        assert_eq!(response["status"], "failed");
        assert_eq!(response["outcome"]["kind"], "error");
        assert_eq!(response["outcome"]["error"]["code"], "invalid_request");
    }
    for response in responses {
        if response["outcome"]["kind"] == "error" {
            assert_ne!(
                response["outcome"]["error"]["code"], "duplicate_request_id",
                "malformed items must not trigger duplicate_request_id"
            );
        }
    }
    // Malformed items do not reserve the id: the valid item carrying the same
    // request_id still executes normally.
    assert_eq!(responses[2], sdk_compare(&valid_same_id));
    assert_eq!(responses[2]["status"], "completed");
}

#[test]
fn csv_review_samples_parity_across_all_entries() {
    let cases: [(&str, &str, &str, &str); 3] = [
        ("parity-within", "utf8", WITHIN_RHS, "equivalent"),
        ("parity-boundary", "utf8", BOUNDARY_RHS, "equivalent"),
        ("parity-outside", "hex", OUTSIDE_RHS, "different"),
    ];
    for (id, encoding, rhs, verdict) in cases {
        let request = csv_request(id, encoding, REVIEW_LHS, rhs);
        let parity = four_entry_parity(&request);
        let response = &parity.sdk;
        assert_eq!(response["status"], "completed");
        assert_eq!(
            response["outcome"]["result"]["semantic"]["verdict"],
            verdict
        );
        assert_eq!(response["outcome"]["result"]["changes"][0]["row_key"], "1");
        assert_eq!(parity.cli_events[2]["status"], "completed");
    }
}

fn text_with_limits(id: &str, left: &str, right: &str, limits: Value) -> Value {
    let mut request = text_request(id, left, right);
    request["request"]["limits"] = limits;
    request
}

fn make_limits(read_bytes: u64, return_bytes: u64, max_changes: u64) -> Value {
    json!({
        "read_bytes": read_bytes,
        "decode_item_bytes": 4_194_304u64,
        "return_bytes": return_bytes,
        "max_changes": max_changes,
        "time_ms": 60_000u64
    })
}

#[test]
fn limits_and_truncation_parity_across_four_entries() {
    let left = "a\nkeep\nb\nkeep\nc\n";
    let right = "x\nkeep\ny\nkeep\nz\n";

    // max_changes = 1: one change returned, truncated with has_more and total 3.
    let request = text_with_limits(
        "lim-mc1",
        left,
        right,
        make_limits(67_108_864, 4_194_304, 1),
    );
    let parity = four_entry_parity(&request);
    let result = &parity.sdk["outcome"]["result"];
    assert_eq!(parity.sdk["status"], "completed");
    assert_eq!(result["state"], "completed");
    assert_eq!(result["coverage"]["state"], "complete");
    let changes = result["changes"].as_array().expect("changes");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["left"]["span"]["start"], 0);
    assert_eq!(changes[0]["left"]["span"]["end"], 2);
    assert_eq!(result["changes_truncated"], true);
    assert_eq!(result["has_more"], true);
    assert_eq!(result["total_changes"], 3);
    assert_eq!(result["limits_applied"]["max_changes"], 1);
    assert!(result["errors"].as_array().expect("errors").is_empty());
    assert_eq!(parity.cli_events[2]["error_count"], 0);

    // max_changes = 2: ordered prefix of the three changes.
    let request2 = text_with_limits(
        "lim-mc2",
        left,
        right,
        make_limits(67_108_864, 4_194_304, 2),
    );
    let parity2 = four_entry_parity(&request2);
    let result2 = &parity2.sdk["outcome"]["result"];
    let changes2 = result2["changes"].as_array().expect("changes");
    assert_eq!(changes2.len(), 2);
    assert_eq!(changes2[0]["left"]["span"]["start"], 0);
    assert_eq!(changes2[1]["left"]["span"]["start"], 7);
    assert!(
        changes2[0]["left"]["span"]["start"].as_u64().unwrap()
            < changes2[1]["left"]["span"]["start"].as_u64().unwrap(),
        "change order must be preserved"
    );
    assert_eq!(result2["changes_truncated"], true);
    assert_eq!(result2["has_more"], true);
    assert_eq!(result2["total_changes"], 3);
    assert_eq!(result2["limits_applied"]["max_changes"], 2);

    // max_changes = 0: zero allowance returns no changes, still truncated.
    let request0 = text_with_limits(
        "lim-mc0",
        left,
        right,
        make_limits(67_108_864, 4_194_304, 0),
    );
    let parity0 = four_entry_parity(&request0);
    let result0 = &parity0.sdk["outcome"]["result"];
    assert!(result0["changes"].as_array().expect("changes").is_empty());
    assert_eq!(result0["changes_truncated"], true);
    assert_eq!(result0["has_more"], true);
    assert_eq!(result0["total_changes"], 3);
    assert_eq!(result0["limits_applied"]["max_changes"], 0);
    assert_eq!(parity0.sdk["status"], "completed");

    // Small return_bytes budget truncates spans without losing total count.
    let request_rb = text_with_limits("lim-rb", left, right, make_limits(67_108_864, 1, 10_000));
    let parity_rb = four_entry_parity(&request_rb);
    let result_rb = &parity_rb.sdk["outcome"]["result"];
    assert!(result_rb["changes"].as_array().expect("changes").is_empty());
    assert_eq!(result_rb["changes_truncated"], true);
    assert_eq!(result_rb["has_more"], true);
    assert_eq!(result_rb["total_changes"], 3);
    assert_eq!(result_rb["limits_applied"]["return_bytes"], 1);
    assert_eq!(parity_rb.sdk["status"], "completed");
}

fn decode_fallback_request(id: &str, allow: bool) -> Value {
    let mut request = text_request(id, "placeholder", "placeholder");
    request["input"] = inline_input(("hex", "ff"), ("hex", "fe"));
    request["request"]["fallbacks"] = json!({"allow_byte_fallback_on_decode_error": allow});
    request
}

#[test]
fn decode_fallback_partial_and_disabled_parity() {
    let allowed = decode_fallback_request("dec-allow", true);
    let parity = four_entry_parity(&allowed);
    let response = &parity.sdk;
    assert_eq!(response["status"], "partial");
    assert_eq!(response["outcome"]["kind"], "pair");
    assert_eq!(response["read_only"], true);
    assert_eq!(response["applicable"], false);
    let result = &response["outcome"]["result"];
    assert_eq!(result["state"], "completed");
    assert_eq!(result["bytes"]["verdict"], "different");
    assert_eq!(result["bytes"]["basis"], "bytewise");
    assert_eq!(result["bytes"]["coverage"], "complete");
    assert_eq!(result["semantic"]["verdict"], "unknown");
    assert_eq!(result["semantic"]["basis"], "none");
    assert_eq!(result["semantic"]["coverage"], "none");
    assert_eq!(result["coverage"]["state"], "partial");
    assert_eq!(result["coverage"]["reason"], "decode_error");
    assert_eq!(result["fallback_reason"], "decode_error");
    let errors = result["errors"].as_array().expect("errors");
    assert!(!errors.is_empty(), "decode errors must be reported");
    assert_eq!(errors[0]["code"], "decode_error");
    // Partial status is not Failed and outcome is Pair, so error_count is 0
    // even though result.errors is non-empty.
    assert_eq!(parity.cli_events[2]["status"], "partial");
    assert_eq!(parity.cli_events[2]["error_count"], 0);
    assert_eq!(parity.cli_events[2]["framing_ok"], true);

    let disabled = decode_fallback_request("dec-deny", false);
    let parity_denied = four_entry_parity(&disabled);
    let response_denied = &parity_denied.sdk;
    assert_eq!(response_denied["status"], "failed");
    assert_eq!(response_denied["outcome"]["kind"], "pair");
    let result_denied = &response_denied["outcome"]["result"];
    assert_eq!(result_denied["state"], "failed");
    assert_eq!(result_denied["bytes"]["verdict"], "different");
    assert_eq!(result_denied["semantic"]["verdict"], "unknown");
    assert_eq!(result_denied["coverage"]["state"], "partial");
    assert_eq!(result_denied["coverage"]["reason"], "decode_error");
    assert!(result_denied
        .get("fallback_reason")
        .map(|v| v.is_null())
        .unwrap_or(true));
    let errors_denied = result_denied["errors"].as_array().expect("errors");
    assert!(!errors_denied.is_empty());
    assert_eq!(errors_denied[0]["code"], "decode_error");
    assert_eq!(parity_denied.cli_events[2]["status"], "failed");
    assert_eq!(parity_denied.cli_events[2]["error_count"], 1);
    assert_eq!(parity_denied.cli_events[2]["framing_ok"], true);
}

#[test]
fn kernel_failure_parity_invalid_rule_ambiguous_key_limit_exceeded() {
    // invalid_rule: regex compilation fails inside the text adapter.
    let mut invalid_rule = text_request("kf-rule", "a", "b");
    invalid_rule["request"]["rules"]["text"] = json!({
        "replacements": [{"pattern": "(", "replacement": "x"}]
    });
    let parity_rule = four_entry_parity(&invalid_rule);
    let result_rule = &parity_rule.sdk["outcome"]["result"];
    assert_eq!(parity_rule.sdk["status"], "failed");
    assert_eq!(parity_rule.sdk["outcome"]["kind"], "pair");
    assert_eq!(result_rule["state"], "failed");
    assert_eq!(result_rule["errors"][0]["code"], "invalid_rule");
    assert_eq!(result_rule["coverage"]["state"], "partial");
    assert_eq!(result_rule["coverage"]["reason"], "invalid_rule");
    assert_eq!(result_rule["semantic"]["verdict"], "unknown");
    assert!(result_rule["changes"]
        .as_array()
        .expect("changes")
        .is_empty());
    assert_eq!(parity_rule.cli_events[2]["error_count"], 1);
    assert_eq!(parity_rule.cli_events[2]["status"], "failed");
    assert_eq!(parity_rule.cli_events[2]["framing_ok"], true);

    // ambiguous_key: duplicate CSV key fails without first-first pairing.
    let ambiguous = csv_request(
        "kf-ambiguous",
        "utf8",
        "id,score\n1,10.00\n1,11.00\n",
        "id,score\n1,10.00\n",
    );
    let parity_ambiguous = four_entry_parity(&ambiguous);
    let result_ambiguous = &parity_ambiguous.sdk["outcome"]["result"];
    assert_eq!(parity_ambiguous.sdk["status"], "failed");
    assert_eq!(parity_ambiguous.sdk["outcome"]["kind"], "pair");
    assert_eq!(result_ambiguous["state"], "failed");
    assert_eq!(result_ambiguous["errors"][0]["code"], "ambiguous_key");
    assert_eq!(result_ambiguous["coverage"]["state"], "partial");
    assert_eq!(result_ambiguous["coverage"]["reason"], "ambiguous_key");
    assert_eq!(result_ambiguous["semantic"]["verdict"], "unknown");
    assert_eq!(parity_ambiguous.cli_events[2]["error_count"], 1);

    // limit_exceeded: read_bytes = 0 is a zero allowance, not unlimited.
    let limited = text_with_limits(
        "kf-limit",
        "alpha\n",
        "beta\n",
        make_limits(0, 4_194_304, 10_000),
    );
    let parity_limited = four_entry_parity(&limited);
    let result_limited = &parity_limited.sdk["outcome"]["result"];
    assert_eq!(parity_limited.sdk["status"], "failed");
    assert_eq!(parity_limited.sdk["outcome"]["kind"], "pair");
    assert_eq!(result_limited["state"], "failed");
    assert_eq!(result_limited["errors"][0]["code"], "limit_exceeded");
    assert_eq!(result_limited["errors"][0]["limit"], "read_bytes");
    assert_eq!(result_limited["coverage"]["state"], "none");
    assert_eq!(result_limited["coverage"]["reason"], "limit_exceeded");
    assert_eq!(result_limited["bytes"]["verdict"], "unknown");
    assert_eq!(result_limited["limits_applied"]["read_bytes"], 0);
    assert_eq!(parity_limited.cli_events[2]["error_count"], 1);
    assert_eq!(parity_limited.cli_events[2]["status"], "failed");
}

#[cfg(feature = "directory")]
#[test]
fn directory_parity_compare_batch_jsonl_and_preflight() {
    let left = TempDir::new("parity-dir-left");
    let right = TempDir::new("parity-dir-right");
    for (name, rhs) in [
        ("boundary.csv", BOUNDARY_RHS),
        ("outside.csv", OUTSIDE_RHS),
        ("within.csv", WITHIN_RHS),
    ] {
        left.write(name, REVIEW_LHS.as_bytes());
        right.write(name, rhs.as_bytes());
        pin_mtime(&left.path().join(name));
        pin_mtime(&right.path().join(name));
    }
    let complete = directory_request(
        "pdir-complete",
        left.path(),
        right.path(),
        Some("local_directory"),
        true,
    );
    let parity_complete = four_entry_parity(&complete);
    assert_eq!(parity_complete.sdk["status"], "completed");
    assert_eq!(parity_complete.sdk["outcome"]["kind"], "directory");
    assert_eq!(
        parity_complete.sdk["outcome"]["report"]["state"],
        "complete"
    );
    assert_eq!(parity_complete.sdk["read_only"], true);
    assert_eq!(parity_complete.sdk["applicable"], false);

    let oleft = TempDir::new("parity-orphan-left");
    let oright = TempDir::new("parity-orphan-right");
    oleft.write("a.txt", b"hello\n");
    oleft.write("orphan.txt", b"only left\n");
    oright.write("a.txt", b"hello world\n");
    // AUD-031: clean one-sided file is Complete; add a type conflict to also exercise Partial.
    let clean_orphan = directory_request("pdir-orphan", oleft.path(), oright.path(), None, false);
    let parity_orphan = four_entry_parity(&clean_orphan);
    assert_eq!(parity_orphan.sdk["status"], "completed");
    assert_eq!(parity_orphan.sdk["outcome"]["kind"], "directory");
    assert_eq!(parity_orphan.sdk["outcome"]["report"]["state"], "complete");
    assert_eq!(
        parity_orphan.sdk["outcome"]["report"]["results_valid"],
        true
    );

    oleft.write("conflict", b"file\n");
    std::fs::create_dir_all(oright.path().join("conflict")).expect("conflict dir");
    let partial = directory_request("pdir-partial", oleft.path(), oright.path(), None, false);
    let parity_partial = four_entry_parity(&partial);
    assert_eq!(parity_partial.sdk["status"], "partial");
    assert_eq!(parity_partial.sdk["outcome"]["kind"], "directory");
    assert_eq!(parity_partial.sdk["outcome"]["report"]["state"], "partial");
    assert_eq!(
        parity_partial.sdk["outcome"]["report"]["results_valid"],
        true
    );

    // Multi-item batch containing both directory requests and a text request.
    let text = text_request("pdir-text", "alpha\n", "beta\n");
    let batch_requests = vec![complete.clone(), partial.clone(), text.clone()];
    let batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "pdir-batch",
        "requests": batch_requests
    });
    let batch_out = run_cli(
        &["batch"],
        &serde_json::to_vec(&batch).expect("serialize directory batch"),
    );
    assert_eq!(
        exit_code(&batch_out),
        0,
        "stderr: {}",
        stderr_text(&batch_out)
    );
    let batch_value = parse_single_json(&batch_out);
    let direct_batch = sdk_batch(&batch_requests);
    let mut cli_without_batch_id = batch_value.clone();
    cli_without_batch_id
        .as_object_mut()
        .expect("batch object")
        .remove("batch_id");
    assert_eq!(cli_without_batch_id, direct_batch);
    assert_eq!(batch_value["total"], 3);
    assert_eq!(batch_value["succeeded"], 3);
    assert_eq!(batch_value["failed"], 0);
    assert_eq!(
        batch_value["responses"],
        json!([parity_complete.sdk, parity_partial.sdk, sdk_compare(&text)])
    );
    // JSONL reassembly of the same three requests equals the batch responses.
    let mut jsonl_input = String::new();
    for request in &batch_requests {
        jsonl_input.push_str(&serde_json::to_string(request).unwrap());
        jsonl_input.push('\n');
    }
    let jsonl_out = run_cli(&["jsonl"], jsonl_input.as_bytes());
    assert_eq!(exit_code(&jsonl_out), 0);
    let reassembled =
        reassemble_jsonl(&stdout_text(&jsonl_out)).expect("directory JSONL reassembles");
    assert_eq!(
        reassembled,
        vec![
            parity_complete.sdk.clone(),
            parity_partial.sdk.clone(),
            sdk_compare(&text)
        ]
    );

    // Preflight: limits.read_bytes=1 skips snapshot content hashing, so the
    // directory report cannot claim read_only=true even though the SDK
    // operation itself stays read_only=true.
    let pre_left = TempDir::new("preflight-left");
    let pre_right = TempDir::new("preflight-right");
    pre_left.write("a.txt", b"hello\n");
    pre_right.write("a.txt", b"hello world\n");
    let mut preflight = directory_request(
        "pdir-preflight",
        pre_left.path(),
        pre_right.path(),
        None,
        false,
    );
    preflight["request"]["limits"] = make_limits(1, 4_194_304, 10_000);
    let parity_preflight = four_entry_parity(&preflight);
    let response = &parity_preflight.sdk;
    assert_eq!(response["read_only"], true);
    assert_eq!(response["applicable"], false);
    assert_eq!(response["status"], "partial");
    assert_eq!(response["outcome"]["kind"], "directory");
    let report = &response["outcome"]["report"];
    assert_eq!(report["state"], "partial");
    assert_eq!(report["results_valid"], true);
    assert_eq!(report["read_only"], false);
    for snapshot_key in ["left_before", "right_before", "left_after", "right_after"] {
        let entries = report[snapshot_key]["entries"]
            .as_array()
            .expect("snapshot entries");
        assert!(
            entries
                .iter()
                .any(|entry| entry["content_hash_skipped"] == true),
            "{snapshot_key} must record content_hash_skipped=true"
        );
    }
}

#[test]
fn legacy_requests_missing_optional_fields_parity() {
    // Legacy diff-engine/1 text request: omit options/fallbacks and optional
    // text rule fields.
    let full_text = text_request("legacy-text", "alpha\nbeta\n", "alpha\ngamma\n");
    let mut legacy_text = full_text.clone();
    legacy_text["request"]
        .as_object_mut()
        .expect("request object")
        .remove("options");
    legacy_text["request"]
        .as_object_mut()
        .expect("request object")
        .remove("fallbacks");
    legacy_text["request"]["rules"]["text"] = json!({"ignore_case": false});
    let parity_text = four_entry_parity(&legacy_text);
    assert_eq!(parity_text.sdk, sdk_compare(&full_text));
    assert_eq!(parity_text.sdk["status"], "completed");
    assert_eq!(
        parity_text.sdk["outcome"]["result"]["semantic"]["verdict"],
        "different"
    );

    // Legacy CSV request: omit options/fallbacks, text rules and the optional
    // csv rule fields (key_type/order/type/duplicate_keys/delimiter).
    let full_csv = csv_request("legacy-csv", "utf8", REVIEW_LHS, WITHIN_RHS);
    let mut legacy_csv = full_csv.clone();
    legacy_csv["request"]
        .as_object_mut()
        .expect("request object")
        .remove("options");
    legacy_csv["request"]
        .as_object_mut()
        .expect("request object")
        .remove("fallbacks");
    legacy_csv["request"]["rules"] = json!({
        "csv": {
            "key": "id",
            "column": "score",
            "absolute_tolerance": "0.05"
        }
    });
    let parity_csv = four_entry_parity(&legacy_csv);
    assert_eq!(parity_csv.sdk, sdk_compare(&full_csv));
    assert_eq!(parity_csv.sdk["status"], "completed");
    assert_eq!(
        parity_csv.sdk["outcome"]["result"]["semantic"]["verdict"],
        "equivalent"
    );
    assert_eq!(
        parity_csv.sdk["outcome"]["result"]["changes"][0]["importance"],
        "minor"
    );
}

#[test]
fn old_compare_result_json_missing_optional_fields_deserializes_and_validates() {
    // CSV value falls back to text comparison, so type_fallbacks is present,
    // and semantic mode sets semantic_adapter_invoked=true.
    let request = csv_request(
        "legacy-result",
        "utf8",
        "id,score\n1,10.00\n",
        "id,score\n1,ten\n",
    );
    let response = sdk_compare(&request);
    let result_value = response["outcome"]["result"].clone();
    assert!(
        result_value["type_fallbacks"]
            .as_array()
            .map(|items| !items.is_empty())
            .unwrap_or(false),
        "fixture must produce type_fallbacks: {result_value}"
    );
    assert_eq!(result_value["semantic_adapter_invoked"], true);

    let mut legacy_result = result_value.clone();
    let result_object = legacy_result.as_object_mut().expect("result object");
    result_object.remove("type_fallbacks");
    result_object.remove("semantic_adapter_invoked");
    assert!(legacy_result.get("type_fallbacks").is_none());
    assert!(legacy_result.get("semantic_adapter_invoked").is_none());

    let parsed: diff_sdk::CompareResult =
        serde_json::from_value(legacy_result.clone()).expect("legacy CompareResult parses");
    assert_eq!(
        parsed.validate(),
        Ok(()),
        "legacy CompareResult without new optional fields must validate"
    );
    assert_eq!(
        parsed.semantic.verdict,
        diff_sdk::SemanticVerdict::Different
    );
    let reserialized = serde_json::to_value(&parsed).expect("serialize legacy result");
    assert!(
        reserialized.get("type_fallbacks").is_none(),
        "empty type_fallbacks is omitted when reserialized"
    );
    assert!(
        reserialized.get("semantic_adapter_invoked").is_none(),
        "false semantic_adapter_invoked is omitted when reserialized"
    );

    // The whole CompareResponse JSON without those optional result fields also
    // deserializes and validates.
    let mut legacy_response_value = response.clone();
    legacy_response_value["outcome"]["result"] = legacy_result;
    let parsed_response: diff_sdk::CompareResponse =
        serde_json::from_value(legacy_response_value).expect("legacy CompareResponse parses");
    assert_eq!(parsed_response.request_id.as_deref(), Some("legacy-result"));
    match &parsed_response.outcome {
        diff_sdk::CompareOutcome::Pair { result } => {
            assert_eq!(result.validate(), Ok(()));
            assert_eq!(
                result.semantic.verdict,
                diff_sdk::SemanticVerdict::Different
            );
        }
        other => panic!("expected pair outcome, got {other:?}"),
    }
}
