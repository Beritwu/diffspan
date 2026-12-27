//! Structured-consumer wire tests for `diff-cli` (JSON/XML adapters).
//!
//! Every test spawns the real compiled `diff-cli` binary via
//! `CARGO_BIN_EXE_diff-cli` (and, where parity is required, the real
//! `diff-sdk` library in-process) and asserts verdicts, coverage, formats,
//! positions and actual payload bytes. No mocks, no ignored tests, no
//! faked output: a zero exit code is never treated as protocol success —
//! every assertion inspects the protocol payload itself.
//!
//! Coverage map for this file:
//!
//! * `cli_matches_sdk_for_json_and_xml` — `diff-cli compare` output equals
//!   the in-process `diff_sdk::compare` response byte-for-byte for both
//!   formats, and an unsupported format is never answered as success.
//! * `json_pointer_and_value_type_survive_transport` — RFC 6901 pointer with
//!   `~0`/`~1` escapes, `left_type`/`right_type`, and span slices against the
//!   exact input bytes survive stdin → engine → stdout.
//! * `xml_namespace_and_attribute_span_survive_transport` — an attribute
//!   change under an equivalent namespace (different prefix, same URI) keeps
//!   the resolved namespace URI, path, values and exact byte spans on the wire.
//! * `malformed_input_never_becomes_equal` — malformed JSON/XML documents fail
//!   with `decode_error`, partial coverage and an unknown semantic verdict;
//!   they never degrade to bytes/text and never claim equality.
//! * `structural_verdict_preserves_byte_verdict` — semantic normalization
//!   (key order) never erases the byte-layer verdict or the byte coverage.
//! * `paging_reassembles_typed_changes` — a multi-page `diff-cli session`
//!   reassembly preserves typed change payloads and total counts.
//! * `cancellation_or_limit_keeps_coverage_gap` — cancelled and
//!   budget-truncated runs never claim complete coverage or an equivalent
//!   verdict.
//!
//! Cross-target contract items owned elsewhere (not implemented here):
//! `diff-sdk/structured_consumer/*` and `diff-sdk/structured_directory/*`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Process helpers (real binary, real pipes)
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

/// Parse the whole stdout as exactly one JSON protocol document.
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

/// Parse stdout as one JSON object per line, rejecting blank lines.
fn jsonl_replies(output: &Output) -> Vec<Value> {
    let text = stdout_text(output);
    let mut replies = Vec::new();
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
        replies.push(value);
    }
    replies
}

/// Protocol stdout purity: exactly one trailing newline, nothing else.
fn assert_single_document_protocol(output: &Output) -> Value {
    let text = stdout_text(output);
    assert!(
        text.ends_with("}\n") && !text.ends_with("}\n\n"),
        "stdout must be exactly one JSON line plus one newline: {text:?}"
    );
    parse_single_json(output)
}

// ---------------------------------------------------------------------------
// Temp directory guard (unique per test; removed on drop)
// ---------------------------------------------------------------------------

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = format!(
            "diff-cli-structured-{}-{}-{label}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, name: &str, content: &[u8]) {
        std::fs::write(self.path.join(name), content).expect("write fixture");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Synthetic fixtures (small, deterministic)
// ---------------------------------------------------------------------------

/// JSON pair: number `1` vs string `"1"` under a nested object key that
/// contains both RFC 6901 escape characters (`~` and `/`), so the pointer
/// must be `/obj/a~1b~0c` on the wire, plus a second changed value without
/// escapes. Key order also differs on purpose.
const JSON_LEFT: &str = r#"{"b":2,"obj":{"a/b~c":1},"keep":"x"}"#;
const JSON_RIGHT: &str = r#"{"obj":{"a/b~c":"1"},"keep":"y","b":2}"#;
const JSON_POINTER: &str = "/obj/a~1b~0c";

/// XML pair: the `v` attribute of `p:item` changes from `1a` to `2b` under
/// equivalent namespaces (left prefix `a`, right prefix `b`, same URI).
const XML_LEFT: &str = r#"<r xmlns:a="urn:t"><p xmlns:a="urn:t"><a:item a:v="1a"/></p></r>"#;
const XML_RIGHT: &str = r#"<r xmlns:b="urn:t"><p xmlns:b="urn:t"><b:item b:v="2b"/></p></r>"#;
const XML_NS: &str = "urn:t";
const XML_PATH: &str = "/r/p[0]/item[0]/@v";

fn limits_json() -> Value {
    json!({
        "read_bytes": 1_048_576u64,
        "decode_item_bytes": 1_048_576u64,
        "return_bytes": 1_048_576u64,
        "max_changes": 10_000u64,
        "time_ms": 60_000u64
    })
}

/// A fully valid JSON semantic `SdkRequest` as a wire JSON value.
fn json_request(request_id: &str) -> Value {
    json!({
        "format": "json",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": request_id,
            "scope": "doc.json",
            "left": {"locator": "left.json"},
            "right": {"locator": "right.json"},
            "mode": "semantic",
            "profile": {"id": "json/default", "rule_revision": "1"},
            "rules": {},
            "options": {"include_changes": true},
            "limits": limits_json(),
            "fallbacks": {"allow_byte_fallback_on_decode_error": true}
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": JSON_LEFT},
            "right": {"encoding": "utf8", "data": JSON_RIGHT}
        }
    })
}

/// A fully valid XML semantic `SdkRequest` as a wire JSON value.
fn xml_request(request_id: &str) -> Value {
    json!({
        "format": "xml",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": request_id,
            "scope": "doc.xml",
            "left": {"locator": "left.xml"},
            "right": {"locator": "right.xml"},
            "mode": "semantic",
            "profile": {"id": "xml/default", "rule_revision": "1"},
            "rules": {},
            "options": {"include_changes": true},
            "limits": limits_json(),
            "fallbacks": {"allow_byte_fallback_on_decode_error": true}
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": XML_LEFT},
            "right": {"encoding": "utf8", "data": XML_RIGHT}
        }
    })
}

/// A valid semantic text request (byte layer differs; content is identical
/// modulo line endings) used for the coverage-gap session scenarios.
fn text_request(request_id: &str, left: &str, right: &str) -> Value {
    json!({
        "format": "text",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": request_id,
            "scope": "doc.txt",
            "left": {"locator": "left.txt"},
            "right": {"locator": "right.txt"},
            "mode": "semantic",
            "profile": {"id": "text/default", "rule_revision": "1"},
            "rules": {"text": {"ignore_case": false, "ignore_line_endings": true}},
            "options": {"include_changes": true},
            "limits": limits_json(),
            "fallbacks": {"allow_byte_fallback_on_decode_error": true}
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": left},
            "right": {"encoding": "utf8", "data": right}
        }
    })
}

fn compare_request(request: &Value) -> String {
    serde_json::to_string(request).expect("serialize request")
}

/// Extract `outcome.result` from a completed pair response, asserting the
/// envelope invariants on the way.
fn pair_result(response: &Value, context: &str) -> Value {
    assert_eq!(
        response["schema_version"], "diff-engine/1",
        "{context}: {response}"
    );
    assert_eq!(response["status"], "completed", "{context}: {response}");
    assert_eq!(response["read_only"], true, "{context}: {response}");
    assert_eq!(response["applicable"], false, "{context}: {response}");
    assert_eq!(response["outcome"]["kind"], "pair", "{context}: {response}");
    let result = &response["outcome"]["result"];
    assert!(result.is_object(), "{context}: result must be an object");
    result.clone()
}

// ---------------------------------------------------------------------------
// 1. CLI ↔ SDK parity for JSON and XML (contract: cli)
// ---------------------------------------------------------------------------

#[test]
fn cli_matches_sdk_for_json_and_xml() {
    // Positive: for both formats the CLI's compare stdout deserializes to the
    // exact same protocol value as the in-process SDK call on the same input.
    for (label, request) in [
        ("json", json_request("parity-json")),
        ("xml", xml_request("parity-xml")),
    ] {
        let cli_out = run_cli(&["compare"], compare_request(&request).as_bytes());
        assert_eq!(
            exit_code(&cli_out),
            0,
            "valid {label} request must exit 0; stderr: {}",
            stderr_text(&cli_out)
        );
        let cli_value = assert_single_document_protocol(&cli_out);

        let sdk_request: diff_sdk::SdkRequest =
            serde_json::from_value(request.clone()).expect("request must decode");
        let sdk_value =
            serde_json::to_value(diff_sdk::compare(&sdk_request)).expect("serialize sdk response");

        assert_eq!(
            cli_value, sdk_value,
            "CLI and SDK responses must be identical for {label}"
        );
        // And the response really is the structured pair outcome.
        let result = pair_result(&cli_value, &format!("parity {label}"));
        assert_eq!(result["semantic"]["verdict"], "different", "{label}");
        assert_eq!(result["semantic"]["basis"], "structured", "{label}");
        assert_eq!(result["mode"], "semantic", "{label}");
    }

    // Capabilities advertisement matches the SDK build facts this file
    // exercises: json/xml formats available, json-tree/1 + xml-tree/1
    // adapters present, no unavailable reasons in this (default-features)
    // build.
    let caps_out = run_cli(&["capabilities"], b"");
    assert_eq!(
        exit_code(&caps_out),
        0,
        "capabilities must exit 0; stderr: {}",
        stderr_text(&caps_out)
    );
    let caps_text = stdout_text(&caps_out);
    assert!(caps_text.ends_with("}\n"), "capabilities: {caps_text:?}");
    let caps: Value = serde_json::from_str(caps_text.trim())
        .unwrap_or_else(|err| panic!("capabilities must parse: {err}"));
    assert_eq!(
        caps,
        serde_json::to_value(diff_sdk::capabilities()).expect("caps")
    );
    let formats = caps["formats"].as_array().expect("formats array");
    for id in ["json", "xml"] {
        let format = formats
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap_or_else(|| panic!("capabilities must advertise {id}"));
        assert_eq!(format["available"], true, "{id} capability");
        let adapters = format["adapters"].as_array().expect("adapters");
        let expected = if id == "json" {
            "json-tree/1"
        } else {
            "xml-tree/1"
        };
        assert!(
            adapters.iter().any(|a| a == expected),
            "{id} must advertise adapter {expected}: {format}"
        );
    }
    #[cfg(feature = "directory")]
    assert_eq!(caps["unavailable_reasons"], json!({}), "capabilities");
    #[cfg(not(feature = "directory"))]
    assert!(
        caps["unavailable_reasons"]["local_directory"]
            .as_str()
            .is_some_and(|s| s.contains("directory")),
        "capabilities: {caps}"
    );

    // Negative: an unsupported explicit format must never be answered as
    // success. It is a structured `unsupported_format` error, and the process
    // exit code alone (0 — framing is valid) is explicitly NOT proof of
    // success: the payload carries the failure.
    let mut yaml = json_request("parity-yaml");
    yaml["format"] = json!("yaml");
    let out = run_cli(&["compare"], compare_request(&yaml).as_bytes());
    let response = parse_single_json(&out);
    assert_eq!(response["status"], "failed", "yaml: {response}");
    assert_eq!(response["format"], "yaml", "yaml: {response}");
    assert_eq!(response["outcome"]["kind"], "error", "yaml: {response}");
    assert_eq!(
        response["outcome"]["error"]["code"], "unsupported_format",
        "yaml: {response}"
    );
    assert!(
        !response["outcome"]
            .get("result")
            .is_some_and(Value::is_object),
        "an unsupported format must never produce a pair result: {response}"
    );
}

// ---------------------------------------------------------------------------
// 2. JSON pointer and value types survive transport (contract: format_json)
// ---------------------------------------------------------------------------

#[test]
fn json_pointer_and_value_type_survive_transport() {
    let request = json_request("json-wire");
    let out = run_cli(&["compare"], compare_request(&request).as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "valid json request must exit 0; stderr: {}",
        stderr_text(&out)
    );
    let response = assert_single_document_protocol(&out);
    assert_eq!(response["request_id"], "json-wire");
    assert_eq!(response["format"], "json", "{response}");
    let result = pair_result(&response, "json-wire");

    assert_eq!(result["mode"], "semantic");
    assert_eq!(result["adapter_version"], "json-tree/1", "{result}");
    assert_eq!(result["semantic_adapter_invoked"], true, "{result}");
    assert_eq!(result["semantic"]["verdict"], "different", "{result}");
    assert_eq!(result["semantic"]["basis"], "structured", "{result}");
    assert_eq!(result["semantic"]["coverage"], "complete", "{result}");
    assert_eq!(result["total_changes"], 2, "{result}");
    assert_eq!(result["changes_truncated"], false, "{result}");
    assert_eq!(result["has_more"], false, "{result}");

    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(changes.len(), 2, "{result}");

    // Change 1: number 1 -> string "1" under the escaped pointer /obj/a~1b~0c
    // (the key `a/b~c` carries both `~` -> `~0` and `/` -> `~1` escapes).
    let change = &changes[0];
    assert_eq!(change["kind"], "changed", "{change}");
    assert_eq!(change["importance"], "major", "{change}");
    assert_eq!(change["pointer"], JSON_POINTER, "escaped pointer: {change}");
    assert_eq!(change["left_type"], "number", "{change}");
    assert_eq!(change["right_type"], "string", "{change}");
    assert_eq!(change["left_value"], "1", "{change}");
    assert_eq!(change["right_value"], "\"1\"", "{change}");

    // The transport spans slice back to exactly the source bytes.
    let left_span = &change["left"]["span"];
    let right_span = &change["right"]["span"];
    let start = left_span["start"].as_u64().expect("left span start");
    let end = left_span["end"].as_u64().expect("left span end");
    assert_eq!(
        &JSON_LEFT[start as usize..end as usize],
        "1",
        "left span must cover the raw number token"
    );
    let r_start = right_span["start"].as_u64().expect("right span start");
    let r_end = right_span["end"].as_u64().expect("right span end");
    assert_eq!(
        &JSON_RIGHT[r_start as usize..r_end as usize],
        "\"1\"",
        "right span must cover the quoted string token, escapes and all"
    );
    assert_eq!(change["left"]["line"], 1, "single-line input: {change}");
    assert_eq!(change["right"]["line"], 1, "single-line input: {change}");

    // Change 2: string "x" -> "y" at /keep.
    let change = &changes[1];
    assert_eq!(change["pointer"], "/keep", "{change}");
    assert_eq!(change["left_type"], "string", "{change}");
    assert_eq!(change["right_type"], "string", "{change}");
    assert_eq!(change["left_value"], "\"x\"", "{change}");
    assert_eq!(change["right_value"], "\"y\"", "{change}");

    // Byte coverage of the semantic run: the whole input was examined.
    let coverage = &result["coverage"];
    assert_eq!(coverage["state"], "complete", "{result}");
    assert_eq!(coverage["semantic"], "complete", "{result}");
    assert_eq!(coverage["reason"], Value::Null, "{result}");

    // No silent bytes/text fallback: the semantic verdict is structured.
    assert_eq!(result["fallback_reason"], Value::Null, "{result}");
    assert_eq!(result["errors"], json!([]), "{result}");
}

// ---------------------------------------------------------------------------
// 3. XML namespace and attribute span survive transport (contract:
//    format_xml)
// ---------------------------------------------------------------------------

#[test]
fn xml_namespace_and_attribute_span_survive_transport() {
    let request = xml_request("xml-wire");
    let out = run_cli(&["compare"], compare_request(&request).as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "valid xml request must exit 0; stderr: {}",
        stderr_text(&out)
    );
    let response = assert_single_document_protocol(&out);
    assert_eq!(response["request_id"], "xml-wire");
    assert_eq!(response["format"], "xml", "{response}");
    let result = pair_result(&response, "xml-wire");

    assert_eq!(result["mode"], "semantic");
    assert_eq!(result["adapter_version"], "xml-tree/1", "{result}");
    assert_eq!(result["semantic_adapter_invoked"], true, "{result}");
    assert_eq!(result["semantic"]["verdict"], "different", "{result}");
    assert_eq!(result["semantic"]["basis"], "structured", "{result}");
    assert_eq!(result["total_changes"], 1, "{result}");

    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(changes.len(), 1, "{result}");
    let change = &changes[0];
    assert_eq!(change["kind"], "changed", "{change}");
    assert_eq!(change["pointer"], XML_PATH, "attribute path: {change}");
    assert_eq!(
        change["namespace_uri"], XML_NS,
        "the resolved namespace URI (not the prefix) must survive transport: {change}"
    );
    assert_eq!(change["left_value"], "1a", "{change}");
    assert_eq!(change["right_value"], "2b", "{change}");

    // Attribute value spans slice back to exactly the attribute value bytes
    // (the adapter's value_span excludes the surrounding quotes).
    let left_span = &change["left"]["span"];
    let right_span = &change["right"]["span"];
    let start = left_span["start"].as_u64().expect("left span start");
    let end = left_span["end"].as_u64().expect("left span end");
    assert_eq!(
        &XML_LEFT[start as usize..end as usize],
        "1a",
        "left span must cover the attribute value bytes"
    );
    let r_start = right_span["start"].as_u64().expect("right span start");
    let r_end = right_span["end"].as_u64().expect("right span end");
    assert_eq!(
        &XML_RIGHT[r_start as usize..r_end as usize],
        "2b",
        "right span must cover the attribute value bytes"
    );
    assert_eq!(change["left"]["line"], 1, "{change}");
    assert_eq!(change["right"]["line"], 1, "{change}");

    // No silent text/bytes fallback on a structured XML comparison.
    assert_eq!(result["fallback_reason"], Value::Null, "{result}");
    assert_eq!(result["errors"], json!([]), "{result}");
    assert_eq!(result["coverage"]["state"], "complete", "{result}");
}

// ---------------------------------------------------------------------------
// 4. Malformed documents never become equal (contract: failure)
// ---------------------------------------------------------------------------

#[test]
fn malformed_input_never_becomes_equal() {
    // 4a. Malformed JSON on the left of an otherwise valid request.
    let mut broken_json = json_request("json-broken");
    broken_json["input"]["left"]["data"] = json!(r#"{"a": }"#);
    let out = run_cli(&["compare"], compare_request(&broken_json).as_bytes());
    let response = parse_single_json(&out);
    assert_eq!(
        exit_code(&out),
        0,
        "framing is valid; per-request failure stays in the payload"
    );
    assert_eq!(response["request_id"], "json-broken", "{response}");
    assert_eq!(response["format"], "json", "{response}");
    assert_eq!(
        response["status"], "failed",
        "malformed JSON must fail: {response}"
    );
    assert_eq!(response["outcome"]["kind"], "pair", "{response}");
    let result = &response["outcome"]["result"];
    assert_eq!(result["state"], "failed", "{result}");
    assert_eq!(
        result["errors"].as_array().expect("errors")[0]["code"],
        "decode_error",
        "{result}"
    );
    assert!(
        result["errors"][0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("malformed JSON"),
        "{result}"
    );
    // Coverage gap is explicit; semantic never concludes.
    assert_eq!(result["coverage"]["state"], "partial", "{result}");
    assert_eq!(result["coverage"]["semantic"], "none", "{result}");
    assert_eq!(result["semantic"]["verdict"], "unknown", "{result}");
    assert_eq!(result["semantic"]["basis"], "none", "{result}");
    assert_eq!(result["semantic"]["coverage"], "none", "{result}");
    // No changes, no total, no equality claim anywhere.
    assert_eq!(result["changes"], json!([]), "{result}");
    assert_eq!(result["total_changes"], Value::Null, "{result}");
    assert_eq!(result["changes_truncated"], false, "{result}");
    assert_eq!(result["has_more"], false, "{result}");
    assert_ne!(
        result["semantic"]["verdict"], "equivalent",
        "a malformed document must never be claimed equivalent: {result}"
    );
    // Structured adapter was invoked, reported decode_error, and refused any semantic verdict.
    assert_eq!(result["adapter_version"], "json-tree/1", "{result}");
    assert_eq!(result["semantic_adapter_invoked"], true, "{result}");
    assert_eq!(result["fallback_reason"], Value::Null, "{result}");

    // 4b. Malformed XML on the left.
    let mut broken_xml = xml_request("xml-broken");
    broken_xml["input"]["left"]["data"] = json!("<r><item>");
    let out = run_cli(&["compare"], compare_request(&broken_xml).as_bytes());
    let response = parse_single_json(&out);
    assert_eq!(response["request_id"], "xml-broken", "{response}");
    assert_eq!(response["format"], "xml", "{response}");
    assert_eq!(
        response["status"], "failed",
        "malformed XML must fail: {response}"
    );
    let result = &response["outcome"]["result"];
    assert_eq!(result["state"], "failed", "{result}");
    assert_eq!(
        result["errors"].as_array().expect("errors")[0]["code"],
        "decode_error",
        "{result}"
    );
    assert!(
        result["errors"][0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("malformed XML"),
        "{result}"
    );
    assert_eq!(result["coverage"]["state"], "partial", "{result}");
    assert_eq!(result["semantic"]["verdict"], "unknown", "{result}");
    assert_eq!(result["changes"], json!([]), "{result}");
    assert_ne!(result["semantic"]["verdict"], "equivalent", "{result}");
    assert_eq!(result["adapter_version"], "xml-tree/1", "{result}");
    assert_eq!(result["semantic_adapter_invoked"], true, "{result}");
    assert_eq!(result["fallback_reason"], Value::Null, "{result}");

    // 4c. The same malformed inputs through `diff-cli jsonl` must yield the
    // same failed protocol outcome (framing_ok = true: the line itself is
    // valid JSON; the document inside is not) — again never an equality claim.
    let lines = [compare_request(&broken_json), compare_request(&broken_xml)].join("\n");
    let out = run_cli(&["jsonl"], format!("{lines}\n").as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "valid JSONL framing with failed items exits 0; stderr: {}",
        stderr_text(&out)
    );
    let events: Vec<Value> = stdout_text(&out)
        .lines()
        .map(|line| serde_json::from_str(line).expect("event line must parse"))
        .collect();
    assert_eq!(
        events.len(),
        6,
        "three lifecycle events per item: {events:?}"
    );
    for pair in events.chunks(3) {
        assert_eq!(pair[0]["event"], "started", "{pair:?}");
        assert_eq!(pair[1]["event"], "item", "{pair:?}");
        assert_eq!(pair[2]["event"], "finished", "{pair:?}");
        assert_eq!(pair[2]["framing_ok"], true, "{pair:?}");
        assert_eq!(pair[2]["status"], "failed", "{pair:?}");
        assert_eq!(pair[2]["error_count"], 1, "{pair:?}");
        let response = &pair[1]["response"];
        assert_eq!(response["status"], "failed", "{response}");
        let result = &response["outcome"]["result"];
        assert_eq!(result["semantic"]["verdict"], "unknown", "{response}");
        assert_eq!(result["coverage"]["state"], "partial", "{response}");
        assert_ne!(result["semantic"]["verdict"], "equivalent", "{response}");
    }
}

// ---------------------------------------------------------------------------
// 5. Structural verdict preserves the byte verdict (contract: sdk)
// ---------------------------------------------------------------------------

#[test]
fn structural_verdict_preserves_byte_verdict() {
    // The documents below are structurally identical (same members, different
    // key order). Semantic normalization ignores key order; the byte layer
    // must still report the raw difference and full byte coverage.
    let left = r#"{"a":1,"b":2}"#;
    let right = r#"{"b":2,"a":1}"#;

    // 5a. Exact mode over the same pair: the byte verdict is `different`.
    let mut exact = json_request("json-exact");
    exact["request"]["mode"] = json!("exact");
    exact["input"]["left"]["data"] = json!(left);
    exact["input"]["right"]["data"] = json!(right);
    let out = run_cli(&["compare"], compare_request(&exact).as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "valid exact request must exit 0; stderr: {}",
        stderr_text(&out)
    );
    let response = parse_single_json(&out);
    let result = pair_result(&response, "json-exact");
    assert_eq!(result["bytes"]["verdict"], "different", "{result}");
    assert_eq!(result["bytes"]["basis"], "bytewise", "{result}");
    assert_eq!(result["semantic"]["verdict"], "unknown", "{result}");
    assert_eq!(result["coverage"]["state"], "complete", "{result}");
    assert_eq!(result["changes_truncated"], false, "{result}");
    let changes = result["changes"].as_array().expect("exact changes");
    assert!(
        !changes.is_empty(),
        "exact mode must locate the byte diff: {result}"
    );

    // 5b. Semantic mode over the same pair: the byte verdict is preserved
    // while the semantic layer concludes `equivalent`.
    let mut semantic = json_request("json-semantic");
    semantic["input"]["left"]["data"] = json!(left);
    semantic["input"]["right"]["data"] = json!(right);
    let out = run_cli(&["compare"], compare_request(&semantic).as_bytes());
    let response = parse_single_json(&out);
    let result = pair_result(&response, "json-semantic");
    assert_eq!(
        result["bytes"]["verdict"], "different",
        "semantic normalization must not erase the byte verdict: {result}"
    );
    assert_eq!(result["bytes"]["basis"], "bytewise", "{result}");
    assert_eq!(result["semantic"]["verdict"], "equivalent", "{result}");
    assert_eq!(result["semantic"]["basis"], "structured", "{result}");
    assert_eq!(result["changes"], json!([]), "{result}");
    assert_eq!(result["total_changes"], json!(0), "{result}");
    // Byte coverage stays complete even though semantic equality was found
    // through normalization.
    assert_eq!(result["coverage"]["state"], "complete", "{result}");
    assert_eq!(result["coverage"]["bytes"], "complete", "{result}");
    assert_eq!(result["coverage"]["semantic"], "complete", "{result}");
    let checked_left = result["coverage"]["checked_left"]
        .as_array()
        .expect("checked_left");
    assert_eq!(checked_left.len(), 1, "{result}");
    assert_eq!(checked_left[0]["start"], 0, "{result}");
    assert_eq!(checked_left[0]["end"], left.len() as u64, "{result}");

    // 5c. Same preservation for an XML attribute change: the structural
    // verdict is `different`, and the byte layer independently agrees the
    // bytes differ, with byte changes still located.
    let response_json = run_cli(
        &["compare"],
        compare_request(&xml_request("xml-byte")).as_bytes(),
    );
    let response = parse_single_json(&response_json);
    let result = pair_result(&response, "xml-byte");
    assert_eq!(result["semantic"]["verdict"], "different", "{result}");
    assert_eq!(result["bytes"]["verdict"], "different", "{result}");
    let changes = result["changes"].as_array().expect("xml changes");
    assert_eq!(changes.len(), 1, "{result}");
    assert_eq!(changes[0]["pointer"], XML_PATH, "{result}");

    // 5d. In-process SDK parity for the key-order case: the typed
    // CompareResponse keeps the byte verdict `Different` while the semantic
    // verdict is `Equivalent` — identical to what the wire above carried.
    let sdk_request: diff_sdk::SdkRequest =
        serde_json::from_value(semantic.clone()).expect("semantic request must decode");
    let sdk_response = diff_sdk::compare(&sdk_request);
    match &sdk_response.outcome {
        diff_sdk::CompareOutcome::Pair { result } => {
            assert_eq!(
                result.bytes.verdict,
                diff_sdk::BytesVerdict::Different,
                "SDK must preserve the byte verdict: {result:?}"
            );
            assert_eq!(
                result.semantic.verdict,
                diff_sdk::SemanticVerdict::Equivalent,
                "SDK semantic verdict: {result:?}"
            );
        }
        other => panic!("unexpected outcome {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 6. Paging reassembles typed changes (contract: composition)
// ---------------------------------------------------------------------------

/// A JSON request whose changed keys produce ≥ 3 typed changes (for paging).
fn paging_json_request(request_id: &str) -> Value {
    let mut left = String::from("{");
    let mut right = String::from("{");
    for index in 0..4 {
        if index > 0 {
            left.push(',');
            right.push(',');
        }
        let key = format!("k{index}");
        left.push_str(&format!("\"{key}\":{index}"));
        right.push_str(&format!("\"{key}\":\"{index}\""));
    }
    left.push('}');
    right.push('}');

    json!({
        "format": "json",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": request_id,
            "scope": "paged.json",
            "left": {"locator": "left.json"},
            "right": {"locator": "right.json"},
            "mode": "semantic",
            "profile": {"id": "json/default", "rule_revision": "1"},
            "rules": {},
            "options": {"include_changes": true},
            "limits": limits_json(),
            "fallbacks": {"allow_byte_fallback_on_decode_error": true}
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": left},
            "right": {"encoding": "utf8", "data": right}
        }
    })
}

fn session_envelope(op: &str, command_id: &str, extra: Value) -> Value {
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

#[test]
fn paging_reassembles_typed_changes() {
    // One session: create a job over a 4-change JSON pair, page it with
    // max_items = 2, then page a SECOND job with the same limit. Paging is
    // stateless per request (a `next_page` without a cursor always starts at
    // ordinal 0), so the continuation token from page one must be fed back
    // explicitly to reach the remaining items. Reassembling both pages must
    // reproduce every typed change exactly.
    let create = session_envelope(
        "job.create",
        "create-1",
        json!({"request": paging_json_request("session-json-page")}),
    );
    let page_one = session_envelope(
        "next_page",
        "page-1",
        json!({
            "job_id": "job-1",
            "wait_ms": 30_000,
            "limit": {"max_items": 2, "max_bytes": 1_048_576}
        }),
    );
    let status = session_envelope("job.status", "status-1", json!({"job_id": "job-1"}));

    let mut input = String::new();
    for line in [&create, &page_one, &status] {
        input.push_str(&serde_json::to_string(line).expect("serialize command"));
        input.push('\n');
    }

    let out = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "a fully valid session must exit 0; stderr: {}",
        stderr_text(&out)
    );
    let replies = jsonl_replies(&out);
    assert_eq!(replies.len(), 3, "one reply per command: {replies:#?}");

    // 1. job.create succeeded.
    assert_eq!(replies[0]["ok"], true, "{replies:?}");
    assert_eq!(replies[0]["framing_ok"], true, "{replies:?}");
    assert_eq!(replies[0]["job_id"], "job-1", "{replies:?}");
    assert_eq!(replies[0]["op"], "job.create", "{replies:?}");

    // 2. First page: exactly 2 typed items, cursor continues.
    assert_eq!(replies[1]["ok"], true, "{replies:?}");
    assert_eq!(replies[1]["op"], "next_page", "{replies:?}");
    let first = &replies[1]["data"];
    assert_eq!(first["status"], "completed", "{first}");
    assert_eq!(first["total_changes"], 4, "{first}");
    assert_eq!(first["available_changes"], 4, "{first}");
    assert_eq!(first["cursor_provided"], false, "{first}");
    assert_eq!(
        first["page"]["order_version"], "path-then-ordinal-v1",
        "{first}"
    );
    assert_eq!(first["page"]["start_ordinal"], 0, "{first}");
    assert_eq!(first["page"]["end_ordinal_exclusive"], 2, "{first}");
    assert_eq!(first["page"]["has_more"], true, "{first}");
    let cursor = first["page"]["next_cursor"]
        .as_str()
        .unwrap_or_else(|| panic!("first page must carry a cursor: {first}"))
        .to_string();
    let items = first["page"]["items"].as_array().expect("page items");
    assert_eq!(items.len(), 2, "{first}");
    assert_eq!(items[0]["ordinal"], 0, "{items:?}");
    assert_eq!(items[1]["ordinal"], 1, "{items:?}");
    for item in items {
        assert_eq!(item["path"], "paged.json", "{item}");
        assert!(item["change_index"].is_u64(), "{item}");
        // Typed JSON change payload survives paging.
        assert_eq!(item["change"]["kind"], "changed", "{item}");
        assert_eq!(item["change"]["importance"], "major", "{item}");
        assert!(
            item["change"]["pointer"]
                .as_str()
                .unwrap_or("")
                .starts_with("/k"),
            "typed pointer must survive paging: {item}"
        );
        assert_eq!(item["change"]["left_type"], "number", "{item}");
        assert_eq!(item["change"]["right_type"], "string", "{item}");
        assert!(item["change"]["left"]["span"]["start"].is_u64(), "{item}");
        assert!(item["change"]["right"]["span"]["start"].is_u64(), "{item}");
    }

    // 3. Second page: the continuation cursor reaches the remaining 2 typed
    // items and drains the result.
    let page_two = session_envelope(
        "next_page",
        "page-2",
        json!({
            "job_id": "job-1",
            "cursor": cursor,
            "wait_ms": 30_000,
            "limit": {"max_items": 2, "max_bytes": 1_048_576}
        }),
    );
    let release = session_envelope("release", "release-1", json!({"job_id": "job-1"}));
    let mut input = String::new();
    for line in [&create, &page_one, &page_two, &release] {
        input.push_str(&serde_json::to_string(line).expect("serialize command"));
        input.push('\n');
    }
    let out = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "paged session must exit 0; stderr: {}",
        stderr_text(&out)
    );
    let replies = jsonl_replies(&out);
    assert_eq!(replies.len(), 4, "one reply per command: {replies:#?}");
    assert_eq!(replies[0]["ok"], true, "{replies:?}");
    assert_eq!(replies[1]["ok"], true, "{replies:?}");
    assert_eq!(replies[2]["ok"], true, "{replies:?}");
    assert_eq!(replies[2]["op"], "next_page", "{replies:?}");
    let second = &replies[2]["data"];
    assert_eq!(second["status"], "completed", "{second}");
    assert_eq!(second["cursor_provided"], true, "{second}");
    assert_eq!(second["page"]["start_ordinal"], 2, "{second}");
    assert_eq!(second["page"]["end_ordinal_exclusive"], 4, "{second}");
    assert_eq!(second["page"]["has_more"], false, "{second}");
    assert_eq!(second["page"]["next_cursor"], Value::Null, "{second}");
    let items = second["page"]["items"].as_array().expect("page items");
    assert_eq!(items.len(), 2, "{second}");
    assert_eq!(items[0]["ordinal"], 2, "{items:?}");
    assert_eq!(items[1]["ordinal"], 3, "{items:?}");

    // 4. Reassembly: 4 distinct typed changes, ascending ordinals, pointers
    // /k0../k3, and every page item's change equals the un-paged `compare`
    // output for the same request.
    let mut reassembled: Vec<u64> = Vec::new();
    let mut pointers: Vec<String> = Vec::new();
    for reply in [&replies[1], &replies[2]] {
        for item in reply["data"]["page"]["items"].as_array().expect("items") {
            reassembled.push(item["ordinal"].as_u64().expect("ordinal"));
            pointers.push(
                item["change"]["pointer"]
                    .as_str()
                    .expect("pointer")
                    .to_string(),
            );
        }
    }
    reassembled.sort();
    assert_eq!(reassembled, vec![0, 1, 2, 3], "reassembled ordinals");
    pointers.sort();
    assert_eq!(
        pointers,
        vec!["/k0", "/k1", "/k2", "/k3"],
        "reassembled typed pointers"
    );

    // Ground truth from the synchronous compare surface for the same request.
    let cli_out = run_cli(
        &["compare"],
        compare_request(&paging_json_request("session-json-page")).as_bytes(),
    );
    let response = parse_single_json(&cli_out);
    let result = pair_result(&response, "paged ground truth");
    assert_eq!(result["total_changes"], 4, "{result}");
    let ground = result["changes"].as_array().expect("ground changes");
    assert_eq!(ground.len(), 4, "{result}");
    let mut ground_pointers: Vec<String> = ground
        .iter()
        .map(|change| change["pointer"].as_str().expect("pointer").to_string())
        .collect();
    ground_pointers.sort();
    assert_eq!(
        ground_pointers, pointers,
        "pages must match un-paged changes"
    );

    // Every page item's change equals the un-paged change at the same
    // change_index (ground changes are in traversal order).
    for reply in [&replies[1], &replies[2]] {
        for item in reply["data"]["page"]["items"].as_array().expect("items") {
            let index = item["change_index"].as_u64().expect("change_index") as usize;
            assert!(
                index < ground.len(),
                "change_index {index} must exist in ground truth: {item}"
            );
            assert_eq!(
                item["change"], ground[index],
                "paged change must equal the un-paged change at the same index"
            );
        }
    }

    // 5. Release closes the job.
    assert_eq!(replies[3]["ok"], true, "{replies:?}");
    assert_eq!(replies[3]["op"], "release", "{replies:?}");
    assert_eq!(replies[3]["data"]["released"], true, "{replies:?}");
}

// ---------------------------------------------------------------------------
// 7. Cancellation or limit keeps a coverage gap (contract: coverage)
// ---------------------------------------------------------------------------

#[test]
fn cancellation_or_limit_keeps_coverage_gap() {
    // 7a. Deterministic limit: max_changes = 1 truncates a 2-change result.
    // The gap must stay visible (changes_truncated / has_more) and the
    // semantic verdict must not flip to equivalent.
    let mut limited = json_request("json-limited");
    limited["request"]["limits"]["max_changes"] = json!(1u64);
    let out = run_cli(&["compare"], compare_request(&limited).as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "a truncated result is a valid protocol response; stderr: {}",
        stderr_text(&out)
    );
    let response = parse_single_json(&out);
    let result = pair_result(&response, "json-limited");
    let changes = result["changes"].as_array().expect("changes");
    assert_eq!(changes.len(), 1, "max_changes=1 must truncate: {result}");
    assert_eq!(result["total_changes"], 2, "{result}");
    assert_eq!(
        result["changes_truncated"], true,
        "truncation must be explicit: {result}"
    );
    assert_eq!(result["has_more"], true, "{result}");
    assert_eq!(
        result["semantic"]["verdict"], "different",
        "a truncated change list must not claim equivalence: {result}"
    );

    // 7b. Cancellation on the synchronous path (Files input, zero wall-clock
    // budget): the result is an explicit failure with a limit_exceeded error,
    // no coverage at all (nothing was checked), semantic never equivalent.
    let dir = TempDir::new("cancelled");
    dir.write("left.json", JSON_LEFT.as_bytes());
    dir.write("right.json", JSON_RIGHT.as_bytes());
    let mut cancelled = json_request("json-cancelled");
    cancelled["request"]["limits"]["time_ms"] = json!(0u64);
    cancelled["input"] = json!({
        "kind": "files",
        "left_path": dir.path().join("left.json").to_string_lossy(),
        "right_path": dir.path().join("right.json").to_string_lossy()
    });
    let out = run_cli(&["compare"], compare_request(&cancelled).as_bytes());
    let response = parse_single_json(&out);
    assert_eq!(response["request_id"], "json-cancelled", "{response}");
    assert_eq!(
        response["status"], "failed",
        "a zero time budget must not produce a completed verdict: {response}"
    );
    let result = &response["outcome"]["result"];
    assert_eq!(result["state"], "failed", "{result}");
    assert_eq!(result["errors"][0]["code"], "limit_exceeded", "{result}");
    assert_eq!(
        result["errors"][0]["limit"], "time",
        "the zero time budget must be named: {result}"
    );
    assert_eq!(result["coverage"]["state"], "none", "{result}");
    assert!(
        result["coverage"]["checked_left"]
            .as_array()
            .expect("checked_left")
            .is_empty(),
        "a refused run must check nothing: {result}"
    );
    assert_eq!(result["coverage"]["reason"], "limit_exceeded", "{result}");
    assert_eq!(result["semantic"]["verdict"], "unknown", "{result}");
    assert_eq!(result["changes"], json!([]), "{result}");
    assert_ne!(
        result["semantic"]["verdict"], "equivalent",
        "a cancelled/failed run must not claim equality: {result}"
    );

    // 7c. Cooperative cancellation through the session surface: a cancelled
    // job is never served as a completed page. The cancel command runs while
    // the single worker may still be mid-comparison, so the status observed
    // afterwards is either `cancelled` (page refused with job_cancelled and
    // no result) or already `completed` (page carries the real result). Both
    // are legitimate terminal outcomes; what must never happen is a claimed
    // complete coverage / equivalent verdict on a cancelled run.
    let create = session_envelope(
        "job.create",
        "cancel-create",
        json!({"request": text_request("session-cancel", "alpha\n", "alpha\r\n")}),
    );
    let cancel = session_envelope(
        "cancel",
        "cancel-1",
        json!({"job_id": "job-1", "wait_ms": 0}),
    );
    let page = session_envelope(
        "next_page",
        "cancel-page",
        json!({"job_id": "job-1", "wait_ms": 30_000}),
    );
    let mut input = String::new();
    for line in [&create, &cancel, &page] {
        input.push_str(&serde_json::to_string(line).expect("serialize command"));
        input.push('\n');
    }
    let out = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&out),
        0,
        "session domain errors exit 0; stderr: {}",
        stderr_text(&out)
    );
    let replies = jsonl_replies(&out);
    assert_eq!(replies.len(), 3, "{replies:#?}");
    assert_eq!(replies[0]["ok"], true, "{replies:?}");
    assert_eq!(replies[0]["job_id"], "job-1", "{replies:?}");
    assert_eq!(replies[1]["op"], "cancel", "{replies:?}");
    assert_eq!(replies[1]["ok"], true, "cancel command framed: {replies:?}");
    assert_eq!(replies[2]["op"], "next_page", "{replies:?}");
    assert_eq!(replies[2]["framing_ok"], true, "{replies:?}");
    let page_reply = &replies[2];
    if page_reply["ok"] == true {
        // Job finished before the cancel landed: the served page must carry a
        // real result — never an invented claim. The fixture differs only at
        // the byte layer (line endings), and the text semantic adapter runs
        // over decoded UTF-8, so a completed page must report the semantic
        // verdict honestly: either `equivalent` with explicit evidence, or
        // `different`/`unknown`. What must never appear is a verdict without
        // a real coverage state.
        let data = &page_reply["data"];
        assert_eq!(data["status"], "completed", "{data}");
        let coverage = data["coverage_state"]
            .as_str()
            .unwrap_or_else(|| panic!("page must carry a coverage_state: {data}"));
        assert!(
            matches!(coverage, "complete" | "partial"),
            "served page coverage must be a real state: {data}"
        );
    } else {
        // Cancel landed first: the page is explicitly refused.
        assert_eq!(
            page_reply["error"]["code"], "job_cancelled",
            "cancelled jobs must refuse paging: {page_reply}"
        );
        assert_eq!(page_reply["error"]["field"], "job_id", "{page_reply}");
        assert!(
            page_reply.get("data").is_none(),
            "no page data on refusal: {page_reply}"
        );
    }

    // 7d. The synchronous semantic path with a byte-differing pair keeps an
    // explicit coverage structure: whatever the verdict, the coverage object
    // must state complete/partial with checked ranges — never a silent gap.
    let coverage_request = text_request("text-coverage", "alpha\n", "alpha\r\n");
    let response_json = run_cli(&["compare"], compare_request(&coverage_request).as_bytes());
    let response = parse_single_json(&response_json);
    let result = pair_result(&response, "coverage structure");
    let coverage = &result["coverage"];
    assert!(
        matches!(
            coverage["state"].as_str(),
            Some("complete") | Some("partial")
        ),
        "coverage state must be explicit: {result}"
    );
    assert!(
        coverage["reason"].is_null() || coverage["reason"].is_string(),
        "{result}"
    );
    // The checked ranges are byte spans into the original inputs.
    for entry in [
        coverage["checked_left"].as_array().expect("checked_left"),
        coverage["checked_right"].as_array().expect("checked_right"),
    ] {
        for span in entry {
            let start = span["start"].as_u64().expect("span start");
            let end = span["end"].as_u64().expect("span end");
            assert!(start <= end, "half-open span invariant: {result}");
        }
    }
}
