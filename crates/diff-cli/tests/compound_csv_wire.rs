//! CLI wire integration test for compound-key CSV (`compound-csv/1`).
//!
//! One test spawns the real compiled `diff-cli` binary via
//! `CARGO_BIN_EXE_diff-cli` and verifies the full wire contract:
//!
//! 1. `capabilities` advertises `compound_csv` (`adapters: ["compound-csv/1"]`)
//!    alongside `csv` (`adapters: ["csv-table/1"]`) and lists `compound_csv`
//!    in `rule_contract.supported_rule_ids`;
//! 2. a compound-key request (2-column key, `Decimal` column with absolute
//!    tolerance `"0.05"`, `Set` semantics) over reordered rows whose `val`
//!    differs by exactly the closed boundary 0.05 completes as `equivalent`;
//! 3. the same rules over a 0.06 gap complete as `different` with located
//!    compound-key evidence (`row_key`, `column`, record numbers);
//! 4. a conflicting legacy `csv` format + `rules.compound_csv` request and a
//!    unit-mismatch request fail closed and never claim equality;
//! 5. a legacy `csv` (`CsvRules::decimal_score`) request still runs
//!    `csv-table/1` and completes with the expected verdict, and a
//!    negotiated `diff-rules/1` declaration for `compound_csv` wires the same
//!    rules through the capability-advertised contract without breaking
//!    legacy csv requests.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// Compound CSV pair for the reordered, exactly-on-boundary case: the rows
/// are reordered between sides (proving `Set` key alignment) and `us,a1`'s
/// `val` differs by exactly the 0.05 absolute tolerance (closed boundary
/// `|L - R| <= limit` => passes).
const COMPOUND_LEFT: &str = "region,acct,val\nus,a1,10.00\neu,b2,2.00\n";
const COMPOUND_RIGHT: &str = "region,acct,val\neu,b2,2.00\nus,a1,10.05\n";

/// Single-row compound pair one cent past the 0.05 tolerance (0.06 gap).
const COMPOUND_DIFF_LEFT: &str = "region,acct,val\nus,a1,10.00\n";
const COMPOUND_DIFF_RIGHT: &str = "region,acct,val\nus,a1,10.06\n";

/// Unit-mismatch pair: `1 kg` (mass) vs `1 m` (length) on a Decimal column.
const UNIT_MISMATCH_LEFT: &str = "region,acct,val\nus,a1,1 kg\n";
const UNIT_MISMATCH_RIGHT: &str = "region,acct,val\nus,a1,1 m\n";

/// Legacy `csv-table/1` pair: bytes differ, numerically equal within 0.05.
const LEGACY_LEFT: &str = "id,score\n1,10.00\n";
const LEGACY_RIGHT: &str = "id,score\n1,10.05\n";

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

/// Protocol stdout purity: the whole trimmed stdout is exactly one JSON
/// object with no diagnostics mixed in.
fn parse_single_json(output: &Output) -> Value {
    let text = String::from_utf8(output.stdout.clone()).expect("stdout must be UTF-8");
    let trimmed = text.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "stdout must be one JSON object, got: {text:?}"
    );
    serde_json::from_str::<Value>(trimmed)
        .unwrap_or_else(|error| panic!("stdout must parse as one JSON document: {error}"))
}

/// Run `diff-cli compare` with the request JSON on stdin and return
/// `(exit_code, response)`. `expected_exit` is 0 for framing-valid requests
/// (the protocol status may still be `failed`) and 1 for framing errors.
fn compare_with_exit(request: &Value, expected_exit: i32) -> (i32, Value) {
    let output = run_cli(&["compare"], request.to_string().as_bytes());
    let code = exit_code(&output);
    assert_eq!(
        code,
        expected_exit,
        "compare exit code (stderr: {})",
        String::from_utf8_lossy(&output.stderr)
    );
    let response = parse_single_json(&output);
    (code, response)
}

// ---------------------------------------------------------------------------
// Request builders
// ---------------------------------------------------------------------------

/// Structurally complete `SdkRequest` JSON envelope. `format` is the explicit
/// top-level format (`null` when omitted) and `rules` is the `request.rules`
/// object.
fn sdk_request(id: &str, format: Option<&str>, rules: Value, left: &str, right: &str) -> Value {
    let mut request = json!({
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": id,
            "scope": format!("{id}.csv"),
            "left": { "locator": format!("left/{id}.csv") },
            "right": { "locator": format!("right/{id}.csv") },
            "mode": "semantic",
            "profile": { "id": "compound-profile", "rule_revision": "1" },
            "rules": rules,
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
            "left": { "encoding": "utf8", "data": left },
            "right": { "encoding": "utf8", "data": right }
        }
    });
    match format {
        Some(name) => {
            request["format"] = json!(name);
        }
        None => {
            // `format` stays absent; serde defaults to None.
        }
    }
    request
}

/// `rules.compound_csv`: two-column compound key `["region", "acct"]`,
/// `Decimal` policy with absolute tolerance `"0.05"`, `Set` semantics.
/// Wire spelling follows the un-renamed serde enums in
/// `diff_core::compound_csv` (`"Text"`, `"Decimal"`, `"Set"`,
/// `{"Absolute": "0.05"}`).
fn compound_rules() -> Value {
    json!({
        "compound_csv": {
            "key_columns": ["region", "acct"],
            "policies": [
                { "name": "region", "col_type": "Text", "is_key": true,
                  "tolerance": null, "unit": null },
                { "name": "acct", "col_type": "Text", "is_key": true,
                  "tolerance": null, "unit": null },
                { "name": "val", "col_type": "Decimal", "is_key": false,
                  "tolerance": { "Absolute": "0.05" }, "unit": null }
            ],
            "semantics": "Set"
        }
    })
}

/// `rules.compound_csv` variant without tolerance or unit policies: used for
/// the unit-mismatch fixture where the two sides declare different inline
/// dimensions (`kg` mass vs `m` length).
fn compound_rules_plain_decimal() -> Value {
    json!({
        "compound_csv": {
            "key_columns": ["region", "acct"],
            "policies": [
                { "name": "region", "col_type": "Text", "is_key": true,
                  "tolerance": null, "unit": null },
                { "name": "acct", "col_type": "Text", "is_key": true,
                  "tolerance": null, "unit": null },
                { "name": "val", "col_type": "Decimal", "is_key": false,
                  "tolerance": null, "unit": null }
            ],
            "semantics": "Set"
        }
    })
}

/// Legacy `rules.csv` equivalent of `CsvRules::decimal_score("id", "score",
/// "0.05")`: decimal value column with exact decimal absolute tolerance.
fn legacy_decimal_rules() -> Value {
    json!({
        "csv": {
            "key": "id",
            "key_type": "text",
            "order": "unordered",
            "column": "score",
            "type": "decimal",
            "absolute_tolerance": "0.05",
            "duplicate_keys": "ambiguous"
        }
    })
}

/// Negotiated-rule envelope: `rule_schema_version: "diff-rules/1"` plus one
/// declared `compound_csv` rule whose params carry the same
/// key/policy/semantics payload as [`compound_rules`]. The runner must
/// negotiate the declaration against the advertised rule contract and install
/// `rules.compound_csv` before format resolution.
fn negotiated_compound_rules() -> Value {
    let compound = compound_rules()["compound_csv"].clone();
    json!({
        "rule_schema_version": "diff-rules/1",
        "declared_rules": [
            {
                "id": "compound_csv",
                "version": "diff-rules/1",
                "required": true,
                "scope": "table",
                "params": compound
            }
        ]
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

/// Assert the compound key label mentions every key column value (the wire
/// `row_key` is the human-readable label `region=us,acct=a1`, not the
/// separator-proof encoded key).
fn assert_row_key_mentions(row_key: &Value, values: &[&str]) {
    let label = row_key
        .as_str()
        .unwrap_or_else(|| panic!("row_key must be a string, got {row_key}"));
    assert!(
        !label.is_empty(),
        "row_key must not be empty on the wire: {label:?}"
    );
    for value in values {
        assert!(
            label.contains(value),
            "row_key must mention `{value}`, got: {label:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------

#[test]
fn cli_executes_compound_csv_and_preserves_legacy_csv() {
    // 1. capabilities: compound_csv is advertised alongside csv, and the
    //    negotiable rule contract lists the compound_csv rule id.
    let caps_output = run_cli(&["capabilities"], b"");
    assert_eq!(
        exit_code(&caps_output),
        0,
        "capabilities exit code: {}",
        String::from_utf8_lossy(&caps_output.stderr)
    );
    let capabilities = parse_single_json(&caps_output);

    let formats = capabilities["formats"]
        .as_array()
        .expect("capabilities.formats must be an array");
    let compound_format = formats
        .iter()
        .find(|entry| entry["id"] == "compound_csv")
        .unwrap_or_else(|| panic!("capabilities must advertise compound_csv: {capabilities}"));
    assert_eq!(
        compound_format["available"], true,
        "compound_csv must be available: {compound_format}"
    );
    assert_eq!(
        compound_format["adapters"],
        json!(["compound-csv/1"]),
        "compound_csv adapter advertisement: {compound_format}"
    );
    let csv_format = formats
        .iter()
        .find(|entry| entry["id"] == "csv")
        .unwrap_or_else(|| panic!("capabilities must advertise csv: {capabilities}"));
    assert_eq!(
        csv_format["adapters"],
        json!(["csv-table/1"]),
        "legacy csv adapter advertisement must be preserved: {csv_format}"
    );
    let supported_rule_ids = capabilities["rule_contract"]["supported_rule_ids"]
        .as_array()
        .expect("rule_contract.supported_rule_ids must be an array");
    assert!(
        supported_rule_ids.iter().any(|id| id == "compound_csv"),
        "rule_contract must support the compound_csv rule id: {supported_rule_ids:?}"
    );

    // 2. Compound CSV over reordered rows with an exactly-on-boundary
    //    tolerance gap: completed, compound-csv/1, equivalent.
    let request = sdk_request(
        "compound-equivalent",
        Some("compound_csv"),
        compound_rules(),
        COMPOUND_LEFT,
        COMPOUND_RIGHT,
    );
    let (_, response) = compare_with_exit(&request, 0);
    assert_eq!(
        response["format"], "compound_csv",
        "response format must be compound_csv: {response}"
    );
    let result = assert_completed_pair(&response, "compound-equivalent");
    assert_eq!(
        result["adapter_version"], "compound-csv/1",
        "the semantic adapter version must be compound-csv/1: {result}"
    );
    assert_eq!(
        result["semantic_adapter_invoked"], true,
        "the semantic adapter must have run: {result}"
    );
    assert_eq!(
        result["semantic"]["verdict"], "equivalent",
        "|10.05 - 10.00| == 0.05 is the closed tolerance boundary: {result}"
    );
    assert_eq!(
        result["semantic"]["coverage"], "complete",
        "rule-driven coverage must be complete: {result}"
    );
    // The within-tolerance cell is still located evidence: one minor change
    // on `val` for key `us,a1` (left data record 1, right data record 2
    // after reordering).
    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(
        changes.len(),
        1,
        "exactly one within-tolerance change expected: {changes:?}"
    );
    assert_eq!(
        changes[0]["importance"], "minor",
        "within-tolerance changes are minor: {changes:?}"
    );
    assert_eq!(changes[0]["column"], "val", "changed column: {changes:?}");
    assert_row_key_mentions(&changes[0]["row_key"], &["us", "a1"]);
    assert_eq!(
        changes[0]["left_record"], 1,
        "1-based left data record: {changes:?}"
    );
    assert_eq!(
        changes[0]["right_record"], 2,
        "1-based right data record after reordering: {changes:?}"
    );
    assert_eq!(changes[0]["left_value"], "10.00", "left cell: {changes:?}");
    assert_eq!(
        changes[0]["right_value"], "10.05",
        "right cell: {changes:?}"
    );

    // 3. One cent past the tolerance: completed, different, with the
    //    compound key and column located on the wire.
    let request = sdk_request(
        "compound-different",
        Some("compound_csv"),
        compound_rules(),
        COMPOUND_DIFF_LEFT,
        COMPOUND_DIFF_RIGHT,
    );
    let (_, response) = compare_with_exit(&request, 0);
    let result = assert_completed_pair(&response, "compound-different");
    assert_eq!(
        result["adapter_version"], "compound-csv/1",
        "adapter version must survive on the differing path: {result}"
    );
    assert_eq!(
        result["semantic"]["verdict"], "different",
        "|10.06 - 10.00| == 0.06 exceeds the 0.05 tolerance: {result}"
    );
    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(
        changes.len(),
        1,
        "exactly one located change expected: {changes:?}"
    );
    assert_eq!(
        changes[0]["importance"], "major",
        "a tolerance-breaking change is major: {changes:?}"
    );
    assert_row_key_mentions(&changes[0]["row_key"], &["us", "a1"]);
    assert_eq!(
        changes[0]["column"], "val",
        "the differing column must be reported: {changes:?}"
    );
    assert_eq!(
        changes[0]["left_value"], "10.00",
        "raw left cell: {changes:?}"
    );
    assert_eq!(
        changes[0]["right_value"], "10.06",
        "raw right cell: {changes:?}"
    );

    // 4a. Conflicting legacy format + compound rules fails closed with a
    //     structured invalid_request error and never claims equality.
    let request = sdk_request(
        "compound-format-conflict",
        Some("csv"),
        compound_rules(),
        COMPOUND_DIFF_LEFT,
        COMPOUND_DIFF_RIGHT,
    );
    let (_, response) = compare_with_exit(&request, 0);
    assert_eq!(
        response["status"], "failed",
        "format/rules.compound_csv conflict must fail: {response}"
    );
    let error = &response["outcome"]["error"];
    assert_eq!(
        error["code"], "invalid_request",
        "the conflict is a structured invalid_request: {response}"
    );
    let message = error["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("compound_csv"),
        "the error must name the conflicting rules: {message}"
    );
    assert!(
        response["outcome"]["result"].is_null(),
        "a failed envelope never carries a result with a verdict: {response}"
    );

    // 4b. Unit mismatch (mass vs length) aborts the compound comparison:
    //     failed status, unknown verdict, never equality.
    let request = sdk_request(
        "compound-unit-mismatch",
        Some("compound_csv"),
        compound_rules_plain_decimal(),
        UNIT_MISMATCH_LEFT,
        UNIT_MISMATCH_RIGHT,
    );
    let (_, response) = compare_with_exit(&request, 0);
    assert_eq!(
        response["status"], "failed",
        "a unit mismatch must fail the response: {response}"
    );
    let result = &response["outcome"]["result"];
    assert!(
        result.is_object(),
        "the adapter failure is reported inside outcome.result: {response}"
    );
    assert_eq!(
        result["semantic"]["verdict"], "unknown",
        "a failed compound comparison must never claim a verdict: {result}"
    );
    let errors = result["errors"].as_array().expect("result.errors array");
    assert!(
        !errors.is_empty(),
        "the unit mismatch must produce a structured error: {result}"
    );
    let message = errors[0]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("unit mismatch"),
        "the error must explain the dimension mismatch: {message}"
    );

    // 5. Legacy csv with decimal_score rules still runs csv-table/1 and
    //    completes with the expected verdict: the compound_csv wiring must
    //    not disturb the legacy path.
    let request = sdk_request(
        "legacy-decimal",
        Some("csv"),
        legacy_decimal_rules(),
        LEGACY_LEFT,
        LEGACY_RIGHT,
    );
    let (_, response) = compare_with_exit(&request, 0);
    assert_eq!(
        response["format"], "csv",
        "legacy csv format must be preserved: {response}"
    );
    let result = assert_completed_pair(&response, "legacy-decimal");
    assert_eq!(
        result["adapter_version"], "csv-table/1",
        "the legacy csv adapter must still run: {result}"
    );
    assert_eq!(
        result["semantic"]["verdict"], "equivalent",
        "|10.05 - 10.00| == 0.05 passes the legacy decimal tolerance: {result}"
    );
    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(
        changes.len(),
        1,
        "exactly one within-tolerance change expected: {changes:?}"
    );
    assert_eq!(
        changes[0]["importance"], "minor",
        "legacy within-tolerance change is minor: {changes:?}"
    );
    assert_eq!(changes[0]["row_key"], "1", "legacy key echoed: {changes:?}");
    assert_eq!(
        changes[0]["column"], "score",
        "legacy column echoed: {changes:?}"
    );

    // 6. Negotiated rule contract: a `diff-rules/1` declaration for
    //    `compound_csv` (no explicit format, no direct `rules.compound_csv`)
    //    must be negotiated against the advertised `rule_contract` and
    //    dispatched through the same compound-csv path, without breaking the
    //    legacy request above.
    let request = sdk_request(
        "compound-negotiated",
        None,
        negotiated_compound_rules(),
        COMPOUND_LEFT,
        COMPOUND_RIGHT,
    );
    let (_, response) = compare_with_exit(&request, 0);
    assert_eq!(
        response["format"], "compound_csv",
        "the negotiated declaration must resolve the compound_csv format: {response}"
    );
    let result = assert_completed_pair(&response, "compound-negotiated");
    assert_eq!(
        result["adapter_version"], "compound-csv/1",
        "the negotiated rule must run the compound-csv adapter: {result}"
    );
    assert_eq!(
        result["semantic"]["verdict"], "equivalent",
        "the negotiated boundary case must stay equivalent: {result}"
    );
    let receipt = &result["effective_rules"];
    assert!(
        receipt.is_object(),
        "a negotiated request must carry the effective-rule receipt: {result}"
    );
    assert_eq!(
        receipt["can_claim_equivalent"], true,
        "the negotiated compound_csv rule must execute for the equivalence claim: {receipt}"
    );
    let receipt_rules = receipt["rules"].as_array().expect("receipt rules");
    let compound_receipt = receipt_rules
        .iter()
        .find(|item| item["id"] == "compound_csv")
        .unwrap_or_else(|| panic!("receipt must include the compound_csv rule: {receipt_rules:?}"));
    assert_eq!(
        compound_receipt["status"], "executed",
        "the within-tolerance cell is located evidence, so the rule executed: {compound_receipt}"
    );
    assert_eq!(
        compound_receipt["matched_count"], 1,
        "the executed rule matched the one located within-tolerance cell: {compound_receipt}"
    );

    // A legacy csv request after the negotiated one is untouched: the
    // negotiation is per-request stateless.
    let request = sdk_request(
        "legacy-after-negotiated",
        Some("csv"),
        legacy_decimal_rules(),
        LEGACY_LEFT,
        LEGACY_RIGHT,
    );
    let (_, response) = compare_with_exit(&request, 0);
    assert_eq!(
        response["format"], "csv",
        "legacy csv must keep working after a negotiated compound request: {response}"
    );
    let result = assert_completed_pair(&response, "legacy-after-negotiated");
    assert_eq!(
        result["adapter_version"], "csv-table/1",
        "legacy adapter must still run: {result}"
    );
    assert_eq!(
        result["semantic"]["verdict"], "equivalent",
        "legacy verdict must be preserved: {result}"
    );
}
