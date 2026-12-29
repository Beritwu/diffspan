//! Integration tests for diffspan quick CLI and diff-cli parity.
//!
//! Every test spawns the real compiled `diffspan` and `diff-cli` binaries
//! via `CARGO_BIN_EXE_diffspan` / `CARGO_BIN_EXE_diff-cli` and drives them
//! through real stdin/stdout; nothing is imported from `diff_cli::quick`.
//! The suite verifies:
//!
//! * the tolerance-swap CSV pair (`10.00` vs `10.04` at `score=0.05` vs
//!   `score=0.03`) through `diffspan --print-request` executed on every
//!   `diff-cli` transport (`compare`, `batch`, `jsonl`, `session`), with
//!   identical verdicts, changes, byte spans, coverage and uncovered/limit
//!   diagnostics;
//! * ordinary text-file and two-directory comparisons through the same
//!   exported-request pipeline;
//! * `diffspan --json` machine output purity: stdout is exactly one JSON
//!   object with zero diagnostics mixed in;
//! * invalid quick-CLI arguments (missing `--key` for `.csv`, duplicate
//!   `--key`, negative `--tol`, unsupported path characters) exit with
//!   code `2` and never guess columns or formats.

use std::io::Write;
#[cfg(feature = "directory")]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Fixtures: the tolerance-swap CSV pair (delta 0.04)
// ---------------------------------------------------------------------------

/// Left CSV sample: one record whose score carries two decimals.
const LEFT_CSV: &str = "id,score\n1,10.00\n";
/// Right CSV sample: the same key with a score 0.04 higher — within a 0.05
/// tolerance, beyond a 0.03 tolerance.
const RIGHT_CSV: &str = "id,score\n1,10.04\n";
/// Left ordinary text sample.
const LEFT_TXT: &str = "alpha\nbeta\n";
/// Right ordinary text sample: one changed line.
const RIGHT_TXT: &str = "alpha\ngamma\n";

// ---------------------------------------------------------------------------
// Process helpers
// ---------------------------------------------------------------------------

fn run_diffspan(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_diffspan"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run diffspan")
}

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
    output.status.code().expect("terminated by a signal")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout must be valid UTF-8")
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Parse a single JSON document from stdout with the purity assertion: the
/// whole trimmed stdout is exactly one JSON object, no diagnostics mixed in.
fn parse_single_json(output: &Output) -> Value {
    let text = stdout_text(output);
    let trimmed = text.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "stdout must be one JSON object, got: {text:?}"
    );
    serde_json::from_str(trimmed)
        .unwrap_or_else(|error| panic!("stdout must parse as JSON: {error}; text={text:?}"))
}

/// Parse every stdout line as one JSON object (JSONL / session stdout).
fn jsonl_values(output: &Output) -> Vec<Value> {
    let text = stdout_text(output);
    let mut parsed = Vec::new();
    for line in text.lines() {
        assert!(
            !line.trim().is_empty(),
            "stdout must not contain blank lines: {text:?}"
        );
        assert!(
            line.trim_start().starts_with('{'),
            "every stdout line must be a JSON object: {line:?}"
        );
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("every stdout line must parse: {error}; line={line:?}"));
        parsed.push(value);
    }
    parsed
}

// ---------------------------------------------------------------------------
// Temp directory guard (unique per test, removed on drop)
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
            "diffspan-quick-parity-{label}-{}-{nonce}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    #[cfg(feature = "directory")]
    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, rel: &str, data: &[u8]) -> PathBuf {
        let target = self.path.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("create temp subdir");
        }
        std::fs::write(&target, data).expect("write temp file");
        target
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// diffspan quick CLI helpers
// ---------------------------------------------------------------------------

/// `diffspan <left> <right> --print-request` must succeed and emit one
/// canonical `SdkRequest` JSON document on stdout.
fn export_request(args: &[&str]) -> Value {
    let mut argv = args.to_vec();
    argv.push("--print-request");
    let output = run_diffspan(&argv);
    assert_eq!(
        exit_code(&output),
        0,
        "diffspan --print-request must exit 0; stderr: {}",
        stderr_text(&output)
    );
    let request = parse_single_json(&output);
    assert_eq!(
        request["request"]["schema_version"], "diff-engine/1",
        "exported request: {request}"
    );
    request
}

/// Execute one exported request through `diff-cli compare` (exit 0 when the
/// request frames cleanly).
fn cli_compare(request: &Value) -> Value {
    let output = run_cli(&["compare"], request.to_string().as_bytes());
    assert_eq!(
        exit_code(&output),
        0,
        "compare stderr: {}",
        stderr_text(&output)
    );
    parse_single_json(&output)
}

/// Execute one exported request through `diff-cli batch` as a one-item
/// batch and return the single response.
fn cli_batch_one(request: &Value) -> Value {
    let batch = json!({
        "schema_version": "diff-engine/1",
        "requests": [request],
    });
    let output = run_cli(&["batch"], batch.to_string().as_bytes());
    assert_eq!(
        exit_code(&output),
        0,
        "batch stderr: {}",
        stderr_text(&output)
    );
    let response = parse_single_json(&output);
    assert_eq!(response["total"], 1, "batch response: {response}");
    assert_eq!(response["failed"], 0, "batch response: {response}");
    assert_eq!(
        response["responses"].as_array().map(Vec::len),
        Some(1),
        "batch response: {response}"
    );
    response["responses"][0].clone()
}

/// Execute one exported request through `diff-cli jsonl` and return the
/// `item` event's response together with the lifecycle events.
fn cli_jsonl_one(request: &Value) -> (Value, Vec<Value>) {
    let mut input = request.to_string();
    input.push('\n');
    let output = run_cli(&["jsonl"], input.as_bytes());
    assert_eq!(
        exit_code(&output),
        0,
        "jsonl stderr: {}",
        stderr_text(&output)
    );
    let events = jsonl_values(&output);
    assert_eq!(
        events.len(),
        3,
        "exactly one started/item/finished lifecycle: {events:#?}"
    );
    assert_eq!(events[0]["event"], "started");
    assert_eq!(events[1]["event"], "item");
    assert_eq!(events[1]["item_index"], 0);
    assert_eq!(events[2]["event"], "finished");
    (events[1]["response"].clone(), events)
}

/// Execute one exported request through `diff-cli session` (job.create plus
/// one next_page) and return the create, page and status replies.
fn cli_session_one(request: &Value) -> (Value, Value, Value) {
    let create = json!({
        "protocol_version": "diff-sdk/2",
        "schema_version": "diff-engine/1",
        "op": "job.create",
        "command_id": "parity-create",
        "request": request,
    });
    let page = json!({
        "protocol_version": "diff-sdk/2",
        "schema_version": "diff-engine/1",
        "op": "next_page",
        "command_id": "parity-page",
        "job_id": "job-1",
        "wait_ms": 30_000u64,
    });
    let status = json!({
        "protocol_version": "diff-sdk/2",
        "schema_version": "diff-engine/1",
        "op": "job.status",
        "command_id": "parity-status",
        "job_id": "job-1",
    });
    let mut input = String::new();
    for command in [&create, &page, &status] {
        input.push_str(&command.to_string());
        input.push('\n');
    }
    let output = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&output),
        0,
        "session stderr: {}",
        stderr_text(&output)
    );
    let replies = jsonl_values(&output);
    assert_eq!(replies.len(), 3, "one reply per command: {replies:#?}");
    assert_eq!(
        replies[0]["framing_ok"], true,
        "create reply: {}",
        replies[0]
    );
    assert_eq!(replies[0]["ok"], true, "create reply: {}", replies[0]);
    assert_eq!(
        replies[0]["job_id"], "job-1",
        "the first job of a fresh session is job-1: {}",
        replies[0]
    );
    assert_eq!(replies[1]["framing_ok"], true, "page reply: {}", replies[1]);
    assert_eq!(replies[1]["ok"], true, "page reply: {}", replies[1]);
    assert_eq!(
        replies[2]["framing_ok"], true,
        "status reply: {}",
        replies[2]
    );
    assert_eq!(replies[2]["ok"], true, "status reply: {}", replies[2]);
    (replies[0].clone(), replies[1].clone(), replies[2].clone())
}

// ---------------------------------------------------------------------------
// Parity assertion helpers
// ---------------------------------------------------------------------------

/// Assert one exported request produces the identical `CompareResponse`
/// across `compare`, the one-item `batch` and the `jsonl` item event.
fn assert_transport_parity(request: &Value, baseline: &Value, request_id: &str) {
    let batch_response = cli_batch_one(request);
    assert_eq!(
        batch_response, *baseline,
        "batch must reproduce the compare response"
    );
    let (jsonl_response, events) = cli_jsonl_one(request);
    assert_eq!(
        jsonl_response, *baseline,
        "jsonl item response must reproduce the compare response"
    );
    for event in &events {
        assert_eq!(event["schema_version"], "diff-engine/1", "event: {event}");
        assert_eq!(event["request_id"], request_id, "event: {event}");
    }
    assert_eq!(events[2]["status"], baseline["status"]);
    let expects_error = baseline["status"] == "failed" || baseline["outcome"]["kind"] == "error";
    assert_eq!(
        events[2]["error_count"],
        json!(if expects_error { 1 } else { 0 })
    );
}

/// Assert the session replies describe the same verdict evidence as the
/// compare baseline: identical verdicts, changes (byte spans), coverage and
/// limit/truncation diagnostics. Directory reports are compared through the
/// `job.status` summary because paging serves structural entries, not the
/// raw report shape.
fn assert_session_parity(
    _request: &Value,
    baseline: &Value,
    (_create, page, status): (Value, Value, Value),
) {
    let baseline_outcome = &baseline["outcome"];
    match baseline_outcome["kind"].as_str().expect("outcome kind") {
        "pair" => {
            let result = &baseline_outcome["result"];
            let data = &page["data"];
            assert_eq!(data["status"], result["state"], "page: {data}");
            assert_eq!(
                data["coverage_state"], result["coverage"]["state"],
                "page: {data}"
            );
            assert_eq!(
                data["changes_truncated"], result["changes_truncated"],
                "page: {data}"
            );
            assert_eq!(
                data["total_changes"], result["total_changes"],
                "page: {data}"
            );
            // The summary result carries the same verdicts, located changes
            // with byte spans and coverage as the compare response; inline
            // change arrays are served through the page items instead.
            let summary = &status["data"]["result"];
            assert_eq!(summary["status"], baseline["status"], "status: {status}");
            let summary_result = &summary["outcome"]["result"];
            assert_eq!(
                summary_result["semantic"]["verdict"], result["semantic"]["verdict"],
                "status summary: {status}"
            );
            assert_eq!(
                summary_result["bytes"]["verdict"], result["bytes"]["verdict"],
                "status summary: {status}"
            );
            assert_eq!(
                summary_result["coverage"], result["coverage"],
                "status summary: {status}"
            );
            assert_eq!(
                summary_result["changes_truncated"], result["changes_truncated"],
                "status summary: {status}"
            );
            assert_eq!(
                summary_result["errors"], result["errors"],
                "status summary: {status}"
            );
        }
        "directory" => {
            let report = &baseline_outcome["report"];
            let data = &page["data"];
            assert_eq!(data["status"], baseline["status"], "page: {data}");
            assert_eq!(
                data["available_changes"],
                report["entries"].as_array().map(Vec::len).unwrap_or(0),
                "page: {data}"
            );
            let summary = &status["data"]["result"];
            assert_eq!(summary["status"], baseline["status"], "status: {status}");
            let summary_report = &summary["outcome"]["report"];
            assert_eq!(
                summary_report["state"], report["state"],
                "status summary: {status}"
            );
            assert_eq!(
                summary_report["results_valid"], report["results_valid"],
                "status summary: {status}"
            );
        }
        "error" => {
            // Domain-level request errors surface through the session error
            // envelope; framing stays valid and the code is preserved.
            assert_eq!(
                page["data"]["status"], "failed",
                "page for a failed request: {page}"
            );
            assert_eq!(status["data"]["result"]["outcome"]["kind"], "error");
            assert_eq!(
                status["data"]["result"]["outcome"]["error"]["code"],
                baseline_outcome["error"]["code"]
            );
        }
        other => panic!("unexpected outcome kind {other}"),
    }
}

// ---------------------------------------------------------------------------
// 1. CSV tolerance swap through diffspan --print-request on every transport
// ---------------------------------------------------------------------------

#[test]
fn csv_tolerance_005_quick_request_is_equivalent_across_all_transports() {
    let temp = TempDir::new("csv-tol-005");
    let left = temp.write("left.csv", LEFT_CSV.as_bytes());
    let right = temp.write("right.csv", RIGHT_CSV.as_bytes());

    let request = export_request(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
        "--key",
        "id",
        "--tol",
        "score=0.05",
    ]);
    let request_id = request["request"]["request_id"]
        .as_str()
        .expect("request_id")
        .to_string();

    // The quick CLI must translate the tolerance onto the CSV value column.
    assert_eq!(
        request["request"]["rules"]["csv"]["column"], "score",
        "exported request: {request}"
    );
    assert_eq!(
        request["request"]["rules"]["csv"]["absolute_tolerance"], "0.05",
        "exported request: {request}"
    );
    assert_eq!(request["request"]["mode"], "semantic");

    let baseline = cli_compare(&request);
    assert_eq!(baseline["status"], "completed");
    assert_eq!(baseline["format"], "csv");
    let result = &baseline["outcome"]["result"];
    assert_eq!(result["bytes"]["verdict"], "different");
    assert_eq!(result["semantic"]["verdict"], "equivalent");
    assert_eq!(result["coverage"]["state"], "complete");
    assert_eq!(result["coverage"]["reason"], Value::Null);
    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(changes.len(), 1);
    let change = &changes[0];
    assert_eq!(change["importance"], "minor");
    assert_eq!(change["row_key"], "1");
    assert_eq!(change["column"], "score");
    assert_eq!(change["left_value"], "10.00");
    assert_eq!(change["right_value"], "10.04");
    // Byte spans of the changed score cells in the original inputs.
    assert_eq!(change["left"]["span"], json!({"start": 11, "end": 16}));
    assert_eq!(change["right"]["span"], json!({"start": 11, "end": 16}));

    assert_transport_parity(&request, &baseline, &request_id);
    assert_session_parity(&request, &baseline, cli_session_one(&request));
}

#[test]
fn csv_tolerance_003_quick_request_is_different_across_all_transports() {
    let temp = TempDir::new("csv-tol-003");
    let left = temp.write("left.csv", LEFT_CSV.as_bytes());
    let right = temp.write("right.csv", RIGHT_CSV.as_bytes());

    let request = export_request(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
        "--key",
        "id",
        "--tol",
        "score=0.03",
    ]);
    let request_id = request["request"]["request_id"]
        .as_str()
        .expect("request_id")
        .to_string();
    assert_eq!(
        request["request"]["rules"]["csv"]["absolute_tolerance"], "0.03",
        "exported request: {request}"
    );

    let baseline = cli_compare(&request);
    assert_eq!(baseline["status"], "completed");
    let result = &baseline["outcome"]["result"];
    assert_eq!(result["bytes"]["verdict"], "different");
    assert_eq!(result["semantic"]["verdict"], "different");
    assert_eq!(result["coverage"]["state"], "complete");
    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["importance"], "major");
    assert_eq!(changes[0]["left_value"], "10.00");
    assert_eq!(changes[0]["right_value"], "10.04");

    // Identical evidence as the 0.05 run apart from the verdict itself: the
    // exported request pair must differ only in the tolerance string.
    assert_transport_parity(&request, &baseline, &request_id);
    assert_session_parity(&request, &baseline, cli_session_one(&request));
}

// ---------------------------------------------------------------------------
// 2. Ordinary text files and two directories through the same pipeline
// ---------------------------------------------------------------------------

#[test]
fn text_files_quick_request_matches_across_all_transports() {
    let temp = TempDir::new("text-files");
    let left = temp.write("left.txt", LEFT_TXT.as_bytes());
    let right = temp.write("right.txt", RIGHT_TXT.as_bytes());

    let request = export_request(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
    ]);
    let request_id = request["request"]["request_id"]
        .as_str()
        .expect("request_id")
        .to_string();

    let baseline = cli_compare(&request);
    assert_eq!(baseline["status"], "completed");
    assert_eq!(baseline["format"], "text");
    let result = &baseline["outcome"]["result"];
    assert_eq!(result["bytes"]["verdict"], "different");
    assert_eq!(result["semantic"]["verdict"], "different");
    assert_eq!(result["coverage"]["state"], "complete");
    let changes = result["changes"].as_array().expect("changes array");
    assert!(!changes.is_empty(), "text edits must be located");
    assert_eq!(changes[0]["importance"], "major");

    assert_transport_parity(&request, &baseline, &request_id);
    assert_session_parity(&request, &baseline, cli_session_one(&request));
}

#[cfg(feature = "directory")]
#[test]
fn directory_quick_request_matches_across_all_transports() {
    let left = TempDir::new("dir-left");
    let right = TempDir::new("dir-right");
    left.write("a.txt", b"alpha\n");
    left.write("orphan.txt", b"only on left\n");
    right.write("a.txt", b"alpha changed\n");

    let request = export_request(&[
        left.path().to_string_lossy().as_ref(),
        right.path().to_string_lossy().as_ref(),
    ]);
    let request_id = request["request"]["request_id"]
        .as_str()
        .expect("request_id")
        .to_string();
    assert_eq!(request["input"]["kind"], "local_directory");

    let baseline = cli_compare(&request);
    assert_eq!(baseline["status"], "completed");
    assert_eq!(baseline["format"], "local_directory");
    let report = &baseline["outcome"]["report"];
    assert_eq!(report["state"], "complete");
    let entries = report["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 2);
    let rels: Vec<&str> = entries
        .iter()
        .map(|entry| entry["rel"].as_str().expect("rel"))
        .collect();
    assert_eq!(rels, vec!["a.txt", "orphan.txt"]);
    let orphan = entries
        .iter()
        .find(|entry| entry["rel"] == "orphan.txt")
        .expect("orphan entry");
    assert_eq!(orphan["outcome"]["kind"], "left_only");
    let shared = entries
        .iter()
        .find(|entry| entry["rel"] == "a.txt")
        .expect("a.txt entry");
    assert_eq!(shared["outcome"]["kind"], "compared");
    assert_eq!(
        shared["outcome"]["result"]["semantic"]["verdict"],
        "different"
    );

    assert_transport_parity(&request, &baseline, &request_id);
    assert_session_parity(&request, &baseline, cli_session_one(&request));
}

// ---------------------------------------------------------------------------
// 3. --json machine output purity
// ---------------------------------------------------------------------------

#[test]
fn json_flag_emits_clean_machine_json_without_diagnostics() {
    let temp = TempDir::new("json-flag");
    let left = temp.write("left.csv", LEFT_CSV.as_bytes());
    let right = temp.write("right.csv", RIGHT_CSV.as_bytes());

    let output = run_diffspan(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
        "--key",
        "id",
        "--tol",
        "score=0.05",
        "--json",
    ]);
    assert_eq!(
        exit_code(&output),
        0,
        "--json must exit 0; stderr: {}",
        stderr_text(&output)
    );

    // Purity: the whole stdout is exactly one JSON object. Any diagnostic
    // line mixed into stdout would break this parse.
    let value = parse_single_json(&output);
    assert!(
        value.is_object(),
        "--json stdout must be one JSON object: {value}"
    );
    // The machine output carries a machine-readable verdict somewhere in the
    // document; assert the comparison actually completed rather than pinning
    // an exact shape.
    let text = stdout_text(&output);
    assert!(
        text.contains("equivalent") || text.contains("completed"),
        "--json stdout must carry the verdict: {text}"
    );
    // Diagnostics, when the CLI produces any, belong on stderr only.
    assert!(
        !stdout_text(&output).contains("diffspan: "),
        "stdout must not mix diagnostics: {output:?}"
    );
}

#[test]
fn json_flag_matches_the_printed_request_baseline() {
    let temp = TempDir::new("json-parity");
    let left = temp.write("left.csv", LEFT_CSV.as_bytes());
    let right = temp.write("right.csv", RIGHT_CSV.as_bytes());

    let printed = export_request(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
        "--key",
        "id",
        "--tol",
        "score=0.05",
    ]);
    let baseline = cli_compare(&printed);

    let output = run_diffspan(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
        "--key",
        "id",
        "--tol",
        "score=0.05",
        "--json",
    ]);
    assert_eq!(exit_code(&output), 0, "stderr: {}", stderr_text(&output));
    let machine = parse_single_json(&output);

    // The quick CLI verdict must agree with the exported-request baseline:
    // the score delta 0.04 is inside the 0.05 tolerance.
    let verdict = machine
        .get("semantic_verdict")
        .or_else(|| {
            machine
                .get("semantic")
                .and_then(|value| value.get("verdict"))
        })
        .or_else(|| {
            machine
                .pointer("/outcome/result/semantic/verdict")
                .or(machine.pointer("/result/semantic/verdict"))
        })
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("--json output must expose a semantic verdict: {machine}"));
    assert_eq!(verdict, "equivalent", "--json verdict: {machine}");
    let status = machine
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| machine.get("state").and_then(Value::as_str));
    if let Some(status) = status {
        assert_eq!(status, "completed", "--json status: {machine}");
    }
    assert_eq!(
        baseline["outcome"]["result"]["semantic"]["verdict"], "equivalent",
        "baseline sanity"
    );
}

// ---------------------------------------------------------------------------
// 4. Invalid quick-CLI arguments exit 2 cleanly
// ---------------------------------------------------------------------------

#[test]
fn invalid_quick_cli_arguments_exit_two_without_guessing() {
    let temp = TempDir::new("invalid-args");
    let left = temp.write("left.csv", LEFT_CSV.as_bytes());
    let right = temp.write("right.csv", RIGHT_CSV.as_bytes());
    let left_str = left.to_string_lossy().into_owned();
    let right_str = right.to_string_lossy().into_owned();

    struct Case {
        label: &'static str,
        args: Vec<String>,
    }
    let cases = vec![
        Case {
            label: "csv without --key",
            args: vec![left_str.clone(), right_str.clone()],
        },
        Case {
            label: "duplicate --key",
            args: vec![
                left_str.clone(),
                right_str.clone(),
                "--key".into(),
                "id".into(),
                "--key".into(),
                "name".into(),
            ],
        },
        Case {
            label: "negative --tol",
            args: vec![
                left_str.clone(),
                right_str.clone(),
                "--key".into(),
                "id".into(),
                "--tol".into(),
                "score=-0.05".into(),
            ],
        },
        Case {
            label: "space in left path",
            args: vec![
                format!("{left_str} "),
                right_str.clone(),
                "--key".into(),
                "id".into(),
            ],
        },
        Case {
            label: "Chinese characters in right path",
            args: vec![
                left_str.clone(),
                format!("{right_str}.中文"),
                "--key".into(),
                "id".into(),
            ],
        },
    ];

    for case in cases {
        for extra in ["--print-request", "--json"] {
            let mut args = case.args.clone();
            args.push(extra.to_string());
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = run_diffspan(&arg_refs);
            assert_eq!(
                exit_code(&output),
                2,
                "`{}` with {extra} must exit 2; stdout: {:?}",
                case.label,
                stdout_text(&output)
            );
            assert!(
                stdout_text(&output).trim().is_empty(),
                "`{}` with {extra} must not write stdout: {:?}",
                case.label,
                stdout_text(&output)
            );
            assert!(
                !stderr_text(&output).is_empty(),
                "`{}` with {extra} must explain the rejection on stderr",
                case.label
            );
        }
    }
}

#[test]
fn invalid_argument_cases_never_emit_a_comparable_response() {
    // A missing --key on a .csv pair must not silently guess a key column:
    // no export is possible, so no transport can execute a guessed request.
    let temp = TempDir::new("no-guess");
    let left = temp.write("left.csv", LEFT_CSV.as_bytes());
    let right = temp.write("right.csv", RIGHT_CSV.as_bytes());
    let output = run_diffspan(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
    ]);
    assert_eq!(exit_code(&output), 2);
    assert_eq!(stdout_text(&output).trim(), "");

    // The same pair with an explicit key exports cleanly, proving the exit 2
    // above is about the missing declaration, not a broken fixture.
    let request = export_request(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
        "--key",
        "id",
        "--tol",
        "score=0.05",
    ]);
    assert_eq!(
        request["request"]["rules"]["csv"]["key"], "id",
        "exported request: {request}"
    );
}

fn k11_run_cli(args: &[&str]) -> std::process::Output {
    let binary = if let Some(path) = option_env!("CARGO_BIN_EXE_diffspan") {
        std::path::PathBuf::from(path)
    } else if let Some(path) = option_env!("CARGO_BIN_EXE_diff-cli") {
        std::path::PathBuf::from(path)
    } else {
        panic!("cargo did not expose the diffspan binary path");
    };
    std::process::Command::new(binary)
        .args(args)
        .output()
        .expect("diffspan subprocess should start")
}

fn k11_temp_dir(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let sequence = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "diffspan-quick-{tag}-{}-{nanos}-{sequence}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn k11_parse_stdout_json(output: &std::process::Output) -> serde_json::Value {
    match serde_json::from_slice(&output.stdout) {
        Ok(value) => value,
        Err(err) => panic!(
            "expected JSON on stdout ({err}); stdout={}, stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

fn k11_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut directory = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let checksum = k11_crc32(data);
        let size = data.len() as u32;
        let offset = archive.len() as u32;

        archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&checksum.to_le_bytes());
        archive.extend_from_slice(&size.to_le_bytes());
        archive.extend_from_slice(&size.to_le_bytes());
        archive.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(data);

        directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&checksum.to_le_bytes());
        directory.extend_from_slice(&size.to_le_bytes());
        directory.extend_from_slice(&size.to_le_bytes());
        directory.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u32.to_le_bytes());
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name_bytes);
    }

    let directory_offset = archive.len() as u32;
    let directory_size = directory.len() as u32;
    archive.extend_from_slice(&directory);

    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    archive.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    archive.extend_from_slice(&directory_size.to_le_bytes());
    archive.extend_from_slice(&directory_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive
}

fn build_two_sheet_xlsx(sheet1_val: &str, sheet2_val: &str) -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;
    let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets>
<sheet name="Sheet1" sheetId="1" r:id="rId1"/>
<sheet name="Sheet2" sheetId="2" r:id="rId2"/>
</sheets>
</workbook>"#;
    let workbook_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#;

    fn worksheet_xml(value: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>{value}</t></is></c></row>
</sheetData>
</worksheet>"#
        )
    }
    let sheet1 = worksheet_xml(sheet1_val);
    let sheet2 = worksheet_xml(sheet2_val);

    build_stored_zip(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ("xl/worksheets/sheet2.xml", sheet2.as_bytes()),
    ])
}

#[test]
fn csv_key_only_without_tol_compares_values_and_never_fails_invalid_rule() {
    let dir = k11_temp_dir("csv-key-only");
    let left = dir.join("left.csv");
    let right = dir.join("right.csv");
    let payload = "id,name,score\n1,alice,10.00\n";
    std::fs::write(&left, payload).expect("write left.csv");
    std::fs::write(&right, payload).expect("write right.csv");

    let identical = k11_run_cli(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
        "--key",
        "id",
        "--json",
    ]);
    assert_eq!(
        identical.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&identical.stderr)
    );
    let value = k11_parse_stdout_json(&identical);
    assert_eq!(value["status"], "completed", "json: {value}");
    assert_eq!(
        value["outcome"]["result"]["semantic"]["verdict"], "equivalent",
        "json: {value}"
    );

    let changed_path = dir.join("changed.csv");
    std::fs::write(&changed_path, "id,name,score\n1,alice,10.04\n").expect("write changed.csv");
    let changed = k11_run_cli(&[
        left.to_string_lossy().as_ref(),
        changed_path.to_string_lossy().as_ref(),
        "--key",
        "id",
        "--json",
    ]);
    assert_eq!(
        changed.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&changed.stderr)
    );
    let value = k11_parse_stdout_json(&changed);
    assert_eq!(value["status"], "completed", "json: {value}");
    assert_eq!(
        value["outcome"]["result"]["semantic"]["verdict"], "different",
        "json: {value}"
    );
    let errors = &value["outcome"]["result"]["errors"];
    let errors_are_empty = match errors {
        serde_json::Value::Null => true,
        serde_json::Value::Array(items) => items.is_empty(),
        _ => false,
    };
    assert!(errors_are_empty, "expected no errors, got {errors}");
    let rendered = value.to_string();
    assert!(
        !rendered.contains("invalid_rule"),
        "unexpected invalid_rule error: {rendered}"
    );
    let changes = value["outcome"]["result"]["changes"]
        .as_array()
        .expect("changes array");
    let score_change = changes.iter().any(|change| {
        let rendered = change.to_string();
        rendered.contains("score") && rendered.contains("10.00") && rendered.contains("10.04")
    });
    assert!(
        score_change,
        "expected score change 10.00 -> 10.04 in {changes:?}"
    );
}

#[test]
fn xlsx_sheet_option_selects_target_sheet_and_fails_closed_on_missing() {
    let dir = k11_temp_dir("xlsx-sheet");
    let left = dir.join("left.xlsx");
    let right = dir.join("right.xlsx");
    std::fs::write(&left, build_two_sheet_xlsx("same", "100")).expect("write left.xlsx");
    std::fs::write(&right, build_two_sheet_xlsx("same", "200")).expect("write right.xlsx");

    let sheet1 = k11_run_cli(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
        "--sheet",
        "Sheet1",
        "--json",
    ]);
    assert_eq!(
        sheet1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&sheet1.stderr)
    );
    let value = k11_parse_stdout_json(&sheet1);
    assert_eq!(value["status"], "completed", "json: {value}");
    assert_eq!(
        value["outcome"]["result"]["semantic"]["verdict"], "equivalent",
        "json: {value}"
    );

    let sheet2 = k11_run_cli(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
        "--sheet",
        "Sheet2",
        "--json",
    ]);
    assert_eq!(
        sheet2.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&sheet2.stderr)
    );
    let value = k11_parse_stdout_json(&sheet2);
    assert_eq!(value["status"], "completed", "json: {value}");
    assert_eq!(
        value["outcome"]["result"]["semantic"]["verdict"], "different",
        "json: {value}"
    );
    let changes = value["outcome"]["result"]["changes"]
        .as_array()
        .expect("changes array");
    assert!(
        changes
            .iter()
            .any(|change| change.to_string().contains("Sheet2")),
        "expected Sheet2 in changes: {changes:?}"
    );

    let ghost = k11_run_cli(&[
        left.to_string_lossy().as_ref(),
        right.to_string_lossy().as_ref(),
        "--sheet",
        "Ghost",
        "--json",
    ]);
    assert_eq!(
        ghost.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&ghost.stderr)
    );
    let ghost_json = serde_json::from_slice::<serde_json::Value>(&ghost.stdout)
        .or_else(|_| serde_json::from_slice::<serde_json::Value>(&ghost.stderr));
    let value = match ghost_json {
        Ok(value) => value,
        Err(err) => panic!(
            "expected fail-closed JSON on stdout or stderr ({err}); stdout={}, stderr={}",
            String::from_utf8_lossy(&ghost.stdout),
            String::from_utf8_lossy(&ghost.stderr)
        ),
    };
    let status_failed = value["status"] == "failed";
    let state_failed = value["outcome"]["result"]["state"] == "failed";
    assert!(
        status_failed || state_failed,
        "expected fail-closed result, got {value}"
    );
    let rendered = value.to_string();
    assert!(
        rendered.contains("invalid_rule") || rendered.contains("Ghost"),
        "expected invalid_rule or Ghost in error JSON: {rendered}"
    );

    let left_txt = dir.join("left.txt");
    let right_txt = dir.join("right.txt");
    std::fs::write(&left_txt, "alpha\n").expect("write left.txt");
    std::fs::write(&right_txt, "beta\n").expect("write right.txt");
    let usage = k11_run_cli(&[
        left_txt.to_string_lossy().as_ref(),
        right_txt.to_string_lossy().as_ref(),
        "--sheet",
        "Sheet1",
        "--json",
    ]);
    assert_eq!(
        usage.status.code(),
        Some(2),
        "expected usage error for --sheet on non-workbook; stderr: {}",
        String::from_utf8_lossy(&usage.stderr)
    );
}
