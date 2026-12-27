//! Cross-process wire test for the change-facts pipeline.
//!
//! One scenario drives the real compiled `diff-cli` binary through real
//! stdin/stdout pipes and the real `diff_sdk` types:
//!
//! 1. `diff-cli facts` turns an inline semantic `SdkRequest` into a canonical
//!    `ChangeFactsEnvelope` (full coverage, no missing pages, located changes);
//! 2. `diff-cli verify-facts` replays that envelope with the original sources
//!    and rules and must return `verified_full_recomputation`;
//! 3. a single-byte source change is caught as `tamper_detected` on
//!    `left_revision`;
//! 4. mutating the envelope's coverage fields without recomputing its digest
//!    is caught as `tamper_detected` on `output_digest`, an unmutated envelope
//!    in `summary_only` mode is confirmed as `summary_valid_only`, and an
//!    envelope that blocks full coverage (`missing_pages > 0`,
//!    `covered_full == false`) is cleanly downgraded to
//!    `cannot_claim_full_recomputation` with the machine reason `missing_pages`
//!    even when every source and rule material is supplied.
//!
//! A zero exit code is never treated as success on its own: every assertion
//! inspects the protocol payload itself.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use diff_sdk::change_facts::ChangeFactsEnvelope;
use diff_sdk::{ByteInput, CompareInput, CompareMode, CompareRequest, SdkRequest, SourceInput};

const LEFT_TXT: &str = "alpha\nbeta\n";
const RIGHT_TXT: &str = "alpha\ngamma\n";

fn run_cli(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-cli"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diff-cli");
    let mut handle = child.stdin.take().expect("stdin pipe");
    let payload = stdin.to_string();
    let writer = std::thread::spawn(move || {
        let _ = handle.write_all(payload.as_bytes());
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

fn stdout_json(output: &Output) -> serde_json::Value {
    let text = String::from_utf8(output.stdout.clone()).expect("stdout must be valid UTF-8");
    serde_json::from_str(text.trim())
        .unwrap_or_else(|error| panic!("stdout is not one JSON document ({error}): {text}"))
}

fn sample_request() -> SdkRequest {
    SdkRequest {
        format: None,
        request: CompareRequest::new(
            "facts-wire-1",
            "demo.txt",
            CompareMode::Semantic,
            SourceInput::new("left/demo.txt"),
            SourceInput::new("right/demo.txt"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8(LEFT_TXT),
            right: ByteInput::utf8(RIGHT_TXT),
        },
    }
}

#[test]
fn cli_facts_and_verify_facts_roundtrip_and_detect_tamper() {
    // 1. `diff-cli facts` produces a canonical envelope for full coverage.
    let sdk_req = sample_request();
    let facts_output = run_cli(
        &["facts"],
        &serde_json::to_string(&sdk_req).expect("serialize request"),
    );
    assert_eq!(
        exit_code(&facts_output),
        0,
        "facts must exit 0; stderr: {}",
        String::from_utf8_lossy(&facts_output.stderr)
    );
    let env: ChangeFactsEnvelope =
        serde_json::from_value(stdout_json(&facts_output)).expect("parse ChangeFactsEnvelope");
    assert!(
        env.covered_full,
        "a complete inline compare must cover fully"
    );
    assert_eq!(env.missing_pages, 0);
    assert!(!env.locators.is_empty(), "the changed line must be located");
    assert_eq!(
        env.schema_version,
        diff_sdk::change_facts::FACTS_SCHEMA_VERSION
    );

    // The rule bytes the CLI hashes into `rule_digest` must be reproducible
    // from the request on this side of the process boundary.
    let rule_bytes = serde_json::to_vec(&sdk_req.request.rules).expect("serialize rules");
    let rule_str = String::from_utf8(rule_bytes.clone()).expect("rule JSON must be UTF-8");

    let verify_payload =
        |envelope: &ChangeFactsEnvelope, mode: &str, left: &str, right: &str| -> String {
            serde_json::json!({
                "envelope": envelope,
                "mode": mode,
                "left_utf8": left,
                "right_utf8": right,
                "rule_utf8": rule_str,
            })
            .to_string()
        };

    // 2. Independent replay with the original material verifies fully.
    let verified = run_cli(
        &["verify-facts"],
        &verify_payload(&env, "with_sources_and_rules", LEFT_TXT, RIGHT_TXT),
    );
    assert_eq!(
        exit_code(&verified),
        0,
        "verify-facts must exit 0; stderr: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(
        stdout_json(&verified),
        serde_json::json!({ "verdict": "verified_full_recomputation" }),
        "unmutated sources and rules must verify as a full recomputation"
    );

    // 3. A single-byte change in the left source is tamper on `left_revision`.
    let tampered = run_cli(
        &["verify-facts"],
        &verify_payload(&env, "with_sources_and_rules", "alpha\nBETA\n", RIGHT_TXT),
    );
    assert_eq!(exit_code(&tampered), 0);
    assert_eq!(
        stdout_json(&tampered),
        serde_json::json!({ "verdict": "tamper_detected", "field": "left_revision" }),
        "one changed byte must fail the left revision recomputation"
    );

    // 4a. Mutating covered envelope fields without recomputing the digest is
    //     caught by the self-consistency check on `output_digest`.
    let mut coverage_mutated = env.clone();
    coverage_mutated.missing_pages = 2;
    coverage_mutated.covered_full = false;
    let digest_tamper = run_cli(
        &["verify-facts"],
        &verify_payload(
            &coverage_mutated,
            "with_sources_and_rules",
            LEFT_TXT,
            RIGHT_TXT,
        ),
    );
    assert_eq!(exit_code(&digest_tamper), 0);
    assert_eq!(
        stdout_json(&digest_tamper),
        serde_json::json!({ "verdict": "tamper_detected", "field": "output_digest" }),
        "coverage fields are digest-covered; mutating them is tamper"
    );

    // 4b. Summary-only replay of the unmutated envelope confirms self-
    //     consistency without any recomputation claim.
    let summary = run_cli(
        &["verify-facts"],
        &verify_payload(&env, "summary_only", LEFT_TXT, RIGHT_TXT),
    );
    assert_eq!(exit_code(&summary), 0);
    assert_eq!(
        stdout_json(&summary),
        serde_json::json!({ "verdict": "summary_valid_only" }),
        "summary-only replay must never claim a full recomputation"
    );

    // 4c. An envelope that genuinely blocks full coverage (missing pages) is
    //     downgraded with the machine reason, even with every material
    //     supplied. The envelope is rebuilt through the SDK so its digest is
    //     self-consistent; only the coverage claim is partial.
    let partial_input = diff_sdk::change_facts::FactsInput {
        algorithm_version: "diff-core/1".to_string(),
        left_bytes: LEFT_TXT.as_bytes().to_vec(),
        right_bytes: RIGHT_TXT.as_bytes().to_vec(),
        rule_bytes: rule_bytes.clone(),
        covered_full: false,
        missing_pages: 2,
        cancelled: false,
        known_rule_version: true,
        locators: env.locators.clone(),
        diagnostics: env.relative_diagnostics.clone(),
        error_codes: env.error_codes.clone(),
    };
    let partial_env = diff_sdk::change_facts::build_facts_envelope(&partial_input)
        .expect("build partial envelope");
    let blocked = run_cli(
        &["verify-facts"],
        &verify_payload(&partial_env, "with_sources_and_rules", LEFT_TXT, RIGHT_TXT),
    );
    assert_eq!(exit_code(&blocked), 0);
    assert_eq!(
        stdout_json(&blocked),
        serde_json::json!({
            "verdict": "cannot_claim_full_recomputation",
            "reason": "missing_pages",
        }),
        "missing pages must block a full-recomputation claim by reason"
    );
}
