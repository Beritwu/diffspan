//! CLI wire coverage for versioned rule negotiation (upstream contract:
//! capabilities rule_contract -> pre-comparison negotiation -> deterministic
//! effective-rule receipt across the CLI wire).
//!
//! Every test spawns the real compiled `diff-cli` binary via
//! `env!("CARGO_BIN_EXE_diff-cli")` and drives it through stdin, so the
//! assertions exercise the actual wire contract:
//!
//! 1. `diff-cli capabilities` advertises the negotiable rule schema:
//!    `rule_contract.supported_versions` contains `diff-rules/1`,
//!    `legacy_compatible` is `true`, and `supported_rule_ids` covers
//!    `text_exact`, `ignore_whitespace`, `ignore_case`, `csv_decimal`,
//!    `csv_text` and `ignore_columns`.
//! 2. `diff-cli compare` with a `diff-rules/1` CSV request whose required
//!    `csv_decimal` rule covers a 10.00-vs-10.02 value pair completes with
//!    `semantic.verdict == equivalent`, an attached
//!    `effective_rules` receipt whose `can_claim_equivalent` is `true` and
//!    whose `effective_digest` is a `blake3:`-prefixed digest.
//! 3. `diff-cli compare` with a conflicting `text_exact` +
//!    `ignore_whitespace` declaration on the same scope fails as
//!    `invalid_request` before any comparison work runs.
//! 4. A legacy request without `rule_schema_version`/`declared_rules` still
//!    completes and carries no `effective_rules` receipt.
//!
//! Requests are built with the real `diff_sdk` types (typed `SdkRequest`,
//! `CompareRequest`, `DeclaredRule`) and serialized with `serde_json`, so
//! the wire payloads are produced by the same contract types the CLI parses.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use diff_sdk::{
    CompareInput, CompareMode, CompareRequest, CompareResponse, DeclaredRule, ResponseStatus,
    SdkErrorCode, SdkRequest, SemanticVerdict, SourceInput,
};
use serde_json::Value;

/// Left CSV sample: one record whose value is written with two decimals.
const LEFT_CSV: &str = "id,val\nr1,10.00\n";
/// Right CSV sample: the same key with a value 0.02 away. The byte layers
/// differ; only the decimal-tolerant `csv_decimal` rule makes these
/// equivalent (closed-interval tolerance 0.05).
const RIGHT_CSV: &str = "id,val\nr1,10.02\n";

/// The rule schema version under test.
const RULE_SCHEMA: &str = "diff-rules/1";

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
/// document with no diagnostics mixed in.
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

// ---------------------------------------------------------------------------
// Typed request builders (real diff_sdk contract types, serialized to JSON)
// ---------------------------------------------------------------------------

/// Structurally complete `SdkRequest` for the fixed CSV pair used by the
/// negotiated cases. Everything the request contract requires
/// (`schema_version`, ids, scope, profile, locators, limits) comes from
/// `CompareRequest::new`, so rule-level behavior is what the tests exercise.
fn base_request() -> SdkRequest {
    let request = CompareRequest::new(
        "rule-wire-1",
        "rule-wire-1.csv",
        CompareMode::Semantic,
        SourceInput::new("left/rule-wire-1.csv"),
        SourceInput::new("right/rule-wire-1.csv"),
    );
    SdkRequest {
        format: Some("csv".to_string()),
        request,
        input: CompareInput::Inline {
            left: diff_sdk::ByteInput::utf8(LEFT_CSV),
            right: diff_sdk::ByteInput::utf8(RIGHT_CSV),
        },
    }
}

/// One `diff-rules/1` declaration for `id`, optionally required.
fn declaration(id: &str, scope: &str, params: Value, required: bool) -> DeclaredRule {
    DeclaredRule {
        id: id.to_string(),
        version: RULE_SCHEMA.to_string(),
        required,
        scope: scope.to_string(),
        params: to_param_value(params),
    }
}

/// Convert a `serde_json::Value` into the core `RuleParamValue` payload type.
fn to_param_value(value: Value) -> diff_sdk::RuleParamValue {
    match value {
        Value::Null => diff_sdk::RuleParamValue::Null,
        Value::Bool(flag) => diff_sdk::RuleParamValue::Bool(flag),
        Value::Number(number) => {
            if let Some(signed) = number.as_i64() {
                diff_sdk::RuleParamValue::Integer(signed)
            } else if let Some(unsigned) = number.as_u64() {
                diff_sdk::RuleParamValue::Unsigned(unsigned)
            } else {
                let bits = number.as_f64().expect("finite JSON number").to_bits();
                diff_sdk::RuleParamValue::FloatBits(bits)
            }
        }
        Value::String(text) => diff_sdk::RuleParamValue::String(text),
        Value::Array(items) => {
            diff_sdk::RuleParamValue::Array(items.into_iter().map(to_param_value).collect())
        }
        Value::Object(map) => diff_sdk::RuleParamValue::Object(
            map.into_iter()
                .map(|(key, value)| (key, to_param_value(value)))
                .collect(),
        ),
    }
}

/// Legacy `SdkRequest` carrying no `rule_schema_version` and no
/// `declared_rules`: the unchanged `diff-sdk/1` path. Format is omitted and
/// the mode is `exact`, so no csv/text adapter is required and the request
/// completes on the legacy default path.
fn legacy_request() -> SdkRequest {
    let request = CompareRequest::new(
        "rule-wire-legacy",
        "rule-wire-legacy.txt",
        CompareMode::Exact,
        SourceInput::new("left/rule-wire-legacy.txt"),
        SourceInput::new("right/rule-wire-legacy.txt"),
    );
    SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: diff_sdk::ByteInput::utf8("alpha\nbeta\n"),
            right: diff_sdk::ByteInput::utf8("alpha\nbeta\n"),
        },
    }
}

/// Serialize a typed request into the JSON document fed to `diff-cli compare`.
fn request_payload(request: &SdkRequest) -> String {
    serde_json::to_string(request).expect("typed SdkRequest serializes")
}

/// Run `diff-cli compare` with one typed request on stdin and return the
/// parsed response alongside the raw exit code.
fn compare_via_cli(request: &SdkRequest) -> (i32, Value) {
    let payload = request_payload(request);
    let output = run_cli(&["compare"], payload.as_bytes());
    (exit_code(&output), parse_single_json(&output))
}

/// Round-trip the CLI's stdout `CompareResponse` through the real typed
/// `diff_sdk::CompareResponse` deserializer so assertions use the actual
/// wire types (`ResponseStatus`, `SemanticVerdict`, `SdkErrorCode`).
fn typed_response(response: &Value) -> CompareResponse {
    serde_json::from_value::<CompareResponse>(response.clone())
        .expect("CLI stdout parses as typed diff_sdk::CompareResponse")
}

// ---------------------------------------------------------------------------
// Capabilities: the negotiable rule contract is advertised on the wire
// ---------------------------------------------------------------------------

fn assert_rule_contract_advertised(caps: &Value) {
    let rule_contract = &caps["rule_contract"];
    assert!(
        rule_contract.is_object(),
        "capabilities must carry rule_contract: {caps}"
    );

    let versions = rule_contract["supported_versions"]
        .as_array()
        .unwrap_or_else(|| panic!("supported_versions must be an array: {rule_contract}"));
    assert!(
        versions.iter().any(|v| v == RULE_SCHEMA),
        "supported_versions must contain {RULE_SCHEMA}: {versions:?}"
    );

    assert_eq!(
        rule_contract["legacy_compatible"], true,
        "legacy diff-sdk/1 compatibility must stay enabled: {rule_contract}"
    );

    let ids = rule_contract["supported_rule_ids"]
        .as_array()
        .unwrap_or_else(|| panic!("supported_rule_ids must be an array: {rule_contract}"));
    for expected in [
        "text_exact",
        "ignore_whitespace",
        "ignore_case",
        "csv_decimal",
        "csv_text",
        "ignore_columns",
    ] {
        assert!(
            ids.iter().any(|id| id == expected),
            "supported_rule_ids must include `{expected}`: {ids:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// The single end-to-end wire test
// ---------------------------------------------------------------------------

#[test]
fn cli_wire_negotiates_rules_and_emits_effective_receipt() {
    // -- capabilities: the negotiable rule schema is advertised. ------------
    let caps_output = run_cli(&["capabilities"], b"");
    assert_eq!(
        exit_code(&caps_output),
        0,
        "capabilities must exit 0: {}",
        stderr_text(&caps_output)
    );
    let caps = parse_single_json(&caps_output);
    assert_rule_contract_advertised(&caps);

    // -- Case A: accepted diff-rules/1 CSV rule with an effective receipt. --
    let mut accepted = base_request();
    accepted.request = accepted.request.with_declared_rules(
        RULE_SCHEMA,
        vec![declaration(
            "csv_decimal",
            "val",
            serde_json::json!({ "key": "id", "column": "val", "tolerance": "0.05" }),
            true,
        )],
    );
    let (exit_a, response_a) = compare_via_cli(&accepted);
    assert_eq!(
        exit_a, 0,
        "an accepted negotiation is a framing-valid response: {response_a}"
    );
    assert_eq!(
        response_a["status"], "completed",
        "case A must complete: {response_a}"
    );
    assert_eq!(
        response_a["format"], "csv",
        "the declared csv_decimal rule runs the csv adapter: {response_a}"
    );
    let typed_a = typed_response(&response_a);
    assert_eq!(typed_a.status, ResponseStatus::Completed);
    let pair = match &typed_a.outcome {
        diff_sdk::CompareOutcome::Pair { result } => result,
        other => panic!("case A must carry a pair outcome: {other:?}"),
    };
    assert_eq!(
        pair.semantic.verdict,
        SemanticVerdict::Equivalent,
        "10.00 vs 10.02 is within the 0.05 tolerance: {response_a}"
    );
    let receipt = pair
        .effective_rules
        .as_ref()
        .expect("case A must attach an effective_rules receipt");
    assert!(
        receipt.can_claim_equivalent,
        "every required rule executed under complete coverage: {receipt:?}"
    );
    assert!(
        receipt.effective_digest.starts_with("blake3:"),
        "effective_digest must be a blake3 digest: {}",
        receipt.effective_digest
    );
    assert!(
        receipt.rules.iter().any(|rule| rule.id == "csv_decimal"),
        "the receipt must evidence the declared rule: {receipt:?}"
    );

    // -- Case B: conflicting diff-rules/1 declarations are rejected. --------
    let mut rejected = base_request();
    rejected.request = rejected.request.with_declared_rules(
        RULE_SCHEMA,
        vec![
            declaration("text_exact", "document", serde_json::json!({}), true),
            declaration("ignore_whitespace", "document", serde_json::json!({}), true),
        ],
    );
    let (exit_b, response_b) = compare_via_cli(&rejected);
    assert_eq!(
        exit_b, 0,
        "a structured protocol rejection keeps the framing valid: {response_b}"
    );
    let typed_b = typed_response(&response_b);
    assert_eq!(
        typed_b.status,
        ResponseStatus::Failed,
        "a conflicting rule set must fail before comparison: {response_b}"
    );
    match &typed_b.outcome {
        diff_sdk::CompareOutcome::Error { error } => {
            assert_eq!(
                error.code,
                SdkErrorCode::InvalidRequest,
                "negotiation rejections are invalid_request: {error:?}"
            );
            assert!(
                error.message.contains("mutually exclusive"),
                "the rejection must name the conflicting rules: {}",
                error.message
            );
        }
        other => panic!("case B must carry a structured error: {other:?}"),
    }

    // -- Case C: legacy request without rule fields stays unchanged. --------
    let legacy = legacy_request();
    let (exit_c, response_c) = compare_via_cli(&legacy);
    assert_eq!(
        exit_c, 0,
        "legacy requests keep working on the unchanged path: {response_c}"
    );
    let typed_c = typed_response(&response_c);
    assert_eq!(
        typed_c.status,
        ResponseStatus::Completed,
        "the legacy pair must complete: {response_c}"
    );
    match &typed_c.outcome {
        diff_sdk::CompareOutcome::Pair { result } => {
            assert!(
                result.effective_rules.is_none(),
                "legacy requests never carry an effective_rules receipt: {result:?}"
            );
        }
        other => panic!("case C must carry a pair outcome: {other:?}"),
    }
}
