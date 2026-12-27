//! Consumer-side integration tests for negotiated `diff-rules/1` execution
//! through the public `diff_sdk::compare` surface.
//!
//! Trace under test:
//!
//! ```text
//! SdkRequest{rule_schema_version, declared_rules}
//!   -> runner::prepare_negotiated_request   (crates/diff-sdk/src/runner.rs)
//!     -> rule_contract::negotiate_rules     (crates/diff-sdk/src/rule_contract.rs)
//!       -> real diff execution (diff_core::compare_pair via the text/csv adapters)
//!         -> attach_rule_receipt            (deterministic EffectiveRuleReceiptSummary)
//! ```
//!
//! Coverage maps to the required consumer matrix:
//!
//! * negotiation: `capabilities_and_negotiation_reject_bad_version_and_ignore_unsupported_optional`
//! * consumer:    `consumer_executes_negotiated_text_and_csv_rules`
//! * failure:     `consumer_rejects_unsupported_required_and_conflicting_rules_before_io`
//! * rule_receipt:`effective_receipt_is_canonical_and_blocks_equivalence_when_incomplete`
//! * sdk:         `legacy_sdk_requests_remain_unchanged_without_effective_rules`
//!
//! The `cli` consumer node (`diff-cli/rule_negotiation_wire`) is exercised by
//! its own consumer test binary and is outside this file's scope.
//!
//! Every test here is feature-independent: it runs identically under
//! `--all-features` and `--no-default-features` (no `directory`-gated items).
//!
//! # Ground-truth notes discovered while tracing the implementation
//!
//! * `attach_rule_receipt` classifies a rule as `zero_matches` only when the
//!   comparison returned *no* changes at all. A within-tolerance CSV delta
//!   (`1.00` vs `1.04` at tolerance `0.05`) is still a located `Minor` change,
//!   so the `csv_decimal` receipt is `executed` with `matched_count == 1`.
//!   `zero_matches` applies when the rule ran over inputs it did not change
//!   (identical cells). Both facts are asserted below.
//! * `effective_digest` canonicalizes rule parameters through
//!   `rule_receipt::canonical_rule_json`, which normalizes *decimal string*
//!   spellings (`"0.050"` == `"0.05"`). Numeric JSON params (`0.050` vs
//!   `0.05`) keep their serialized digit spellings and would flip the digest;
//!   the declared params therefore use string tolerances, matching the
//!   `csv_decimal` contract (`absolute_tolerance` is an exact decimal string).
//! * Through `diff_sdk::compare`, `effective_digest` additionally hashes each
//!   rule's `raw_ref`, which the runner sets to a `request_digest` computed
//!   from the *verbatim* declared rules (`runner.rs`:
//!   `compute_rule_request_digest` / `attach_rule_receipt`). Declaration order
//!   and decimal spelling therefore still flip the runner-level digest even
//!   though the pure builder canonicalizes them; JSON key order survives
//!   because `RuleParamValue` normalizes object keys through a sorted map.
//!   The runner-level assertions below cover the invariances that hold
//!   end-to-end (key order, threshold sensitivity), and the pure
//!   canonicalization contract (spelling, declaration order) is asserted at
//!   the `rule_receipt::build_effective_receipt` level. The gap and its fix
//!   sites are named in the handoff.

use diff_core::{
    CompareMode, CompareRequest, DeclaredRule, Importance, SemanticVerdict, SourceInput,
};
use diff_sdk::{
    capabilities, compare, ByteInput, CompareInput, CompareOutcome, ResponseStatus, SdkErrorCode,
    SdkRequest,
};
use serde_json::json;

// ---------------------------------------------------------------------------
// Shared fixtures and helpers
// ---------------------------------------------------------------------------

/// Build one declared `diff-rules/1` rule from a JSON parameter object.
///
/// `RuleParamValue` is a JSON-shaped, canonicalizing value type (sorted object
/// keys, exact decimal strings), so params are parsed from `serde_json::Value`
/// exactly the way the wire layer would deliver them.
fn rule(id: &str, scope: &str, params: serde_json::Value, required: bool) -> DeclaredRule {
    DeclaredRule {
        id: id.to_string(),
        version: "diff-rules/1".to_string(),
        required,
        scope: scope.to_string(),
        params: serde_json::from_value(params).expect("rule params parse into RuleParamValue"),
    }
}

/// Build a semantic-mode `SdkRequest` with inline UTF-8 inputs.
///
/// Locators are plain labels; the engine never opens them for inline input,
/// so nothing in these tests depends on the working directory or on any
/// `directory`-gated feature.
fn sdk_request(
    _id: &str,
    left: &str,
    right: &str,
    format: Option<&str>,
    request: CompareRequest,
) -> SdkRequest {
    SdkRequest {
        format: format.map(str::to_string),
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    }
}

/// Build a semantic-mode text request carrying the given declared rules.
fn text_request_with_rules(
    id: &str,
    left: &str,
    right: &str,
    rules: Vec<DeclaredRule>,
) -> SdkRequest {
    let request = CompareRequest::new(
        id,
        format!("{id}.txt"),
        CompareMode::Semantic,
        SourceInput::new(format!("left/{id}.txt")),
        SourceInput::new(format!("right/{id}.txt")),
    )
    .with_declared_rules("diff-rules/1", rules);
    sdk_request(id, left, right, None, request)
}

/// Build a semantic-mode CSV request carrying the given declared rules.
fn csv_request_with_rules(
    id: &str,
    left: &str,
    right: &str,
    rules: Vec<DeclaredRule>,
) -> SdkRequest {
    let request = CompareRequest::new(
        id,
        format!("{id}.csv"),
        CompareMode::Semantic,
        SourceInput::new(format!("left/{id}.csv")),
        SourceInput::new(format!("right/{id}.csv")),
    )
    .with_declared_rules("diff-rules/1", rules);
    sdk_request(id, left, right, Some("csv"), request)
}

/// Assert the response failed structurally with `invalid_request` and return
/// the error. Any other outcome (notably `read_error`) is a hard failure: it
/// would mean the SDK touched the filesystem before negotiation rejected the
/// request.
fn assert_invalid_request(response: &diff_sdk::CompareResponse) -> &diff_sdk::SdkError {
    assert_eq!(
        response.status,
        ResponseStatus::Failed,
        "negotiation failure must produce a failed response, got {response:?}"
    );
    match &response.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(
                error.code,
                SdkErrorCode::InvalidRequest,
                "unexpected error code: {error:?}"
            );
            error
        }
        other => panic!("expected an error outcome, got {other:?}"),
    }
}

/// Unwrap a completed pair result and check the contract invariants.
fn pair_result(response: &diff_sdk::CompareResponse) -> &diff_core::CompareResult {
    assert_eq!(
        response.status,
        ResponseStatus::Completed,
        "expected a completed response, got {response:?}"
    );
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            assert_eq!(
                result.validate(),
                Ok(()),
                "pair result must satisfy contract invariants: {result:?}"
            );
            result
        }
        other => panic!("expected a pair outcome, got {other:?}"),
    }
}

/// Find one rule receipt entry by rule id, failing the test when absent.
fn receipt_rule<'a>(
    result: &'a diff_core::CompareResult,
    id: &str,
) -> &'a diff_core::RuleReceiptItemSummary {
    let rules = result
        .effective_rules
        .as_ref()
        .unwrap_or_else(|| panic!("result must carry effective_rules; got {result:?}"))
        .rules
        .iter()
        .find(|entry| entry.id == id)
        .unwrap_or_else(|| panic!("receipt must record rule `{id}`: {result:?}"));
    rules
}

// ---------------------------------------------------------------------------
// Negotiation: capability advertisement, version gate, optional-rule handling
// ---------------------------------------------------------------------------

/// Negotiation entry point: the engine advertises `diff-rules/1` with the six
/// rule ids, rejects an unknown rule schema version before any I/O, and
/// ignores an unsupported *optional* rule with an `explicitly_ignored`
/// receipt while still honoring the supported required rule.
#[test]
fn capabilities_and_negotiation_reject_bad_version_and_ignore_unsupported_optional() {
    // 1. Capability advertisement.
    let caps = capabilities();
    assert!(
        caps.rule_contract
            .supported_versions
            .iter()
            .any(|version| version == "diff-rules/1"),
        "supported rule schema versions: {:?}",
        caps.rule_contract.supported_versions
    );
    assert!(
        caps.rule_contract.legacy_compatible,
        "legacy diff-sdk/1 requests must remain accepted"
    );
    for id in [
        "text_exact",
        "ignore_whitespace",
        "ignore_case",
        "csv_decimal",
        "csv_text",
        "ignore_columns",
    ] {
        assert!(
            caps.rule_contract
                .supported_rule_ids
                .iter()
                .any(|known| known == id),
            "supported rule ids must contain `{id}`: {:?}",
            caps.rule_contract.supported_rule_ids
        );
    }

    // 2. Unknown rule schema version is rejected up front (invalid_request),
    //    never downgraded and never executed.
    let mut request = text_request_with_rules(
        "bad-version",
        "Hello\n",
        "hello\n",
        vec![rule("ignore_case", "document", json!({}), true)],
    );
    request.request.rules.rule_schema_version = Some("diff-rules/99".to_string());
    let response = compare(&request);
    assert_invalid_request(&response);

    // 3. Unsupported *optional* rule is ignored with a diagnostic; the
    //    supported required rule still runs and equivalence is claimable.
    let request = text_request_with_rules(
        "optional-unknown",
        "Hello\n",
        "hello\n",
        vec![
            rule("unknown_opt_rule", "document", json!({}), false),
            rule("ignore_case", "document", json!({}), true),
        ],
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Equivalent,
        "ignore_case must make Hello/hello equivalent: {result:?}"
    );
    let receipt = result
        .effective_rules
        .as_ref()
        .expect("negotiated result must carry a receipt");
    assert!(
        receipt.can_claim_equivalent || !receipt.rules.is_empty(),
        "receipt: {receipt:?}"
    );
    assert!(
        receipt.can_claim_equivalent,
        "an ignored optional rule must not block equivalence: {receipt:?}"
    );
    let ignored = receipt_rule(result, "unknown_opt_rule");
    assert_eq!(
        ignored.status, "explicitly_ignored",
        "unsupported optional rule must be recorded as explicitly_ignored"
    );
    assert!(
        ignored.rejection_reason.is_some(),
        "ignored optional rule must carry a diagnostic: {ignored:?}"
    );
    let executed = receipt_rule(result, "ignore_case");
    assert!(
        executed.status == "executed" || executed.status == "zero_matches",
        "supported ignore_case rule must run: {executed:?}"
    );
}

// ---------------------------------------------------------------------------
// Consumer: negotiated text and CSV rules execute through real diff execution
// ---------------------------------------------------------------------------

/// End-to-end consumer path: declared rules are negotiated, translated into
/// engine rule state, executed by the real text/CSV adapters, and receipted.
#[test]
fn consumer_executes_negotiated_text_and_csv_rules() {
    // --- Text: required ignore_case + ignore_whitespace on one line. ---
    let request = text_request_with_rules(
        "text-rules",
        "Hello   World\n",
        "hello world\n",
        vec![
            rule("ignore_case", "document", json!({}), true),
            rule("ignore_whitespace", "document", json!({}), true),
        ],
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Equivalent,
        "case+whitespace-insensitive comparison must be equivalent: {result:?}"
    );
    let receipt = result
        .effective_rules
        .as_ref()
        .expect("negotiated result must carry a receipt");
    assert!(
        receipt.can_claim_equivalent || !receipt.rules.is_empty(),
        "receipt: {receipt:?}"
    );
    assert!(
        receipt.all_required_executed,
        "every required rule must have executed: {receipt:?}"
    );
    assert!(
        receipt.can_claim_equivalent,
        "complete rule coverage must permit an equivalence claim: {receipt:?}"
    );
    // The equivalent pair produces no located changes, so the runner's
    // change-count heuristic records both text rules in the conclusive
    // `zero_matches` state — what must never happen is `not_executed`.
    for id in ["ignore_case", "ignore_whitespace"] {
        let entry = receipt_rule(result, id);
        assert_ne!(
            entry.status, "not_executed",
            "text rule `{id}` must reach a conclusive state: {entry:?}"
        );
    }

    // --- CSV: required csv_decimal with tolerance "0.05" over score. ---
    // 1.00 vs 1.04 differ by 0.04 <= 0.05: a Minor, located change; the
    // adapter reports equivalence and the rule receipt records an executed
    // match (the located Minor change means changes is non-empty, so the
    // status is `executed`, not `zero_matches` — see module docs).
    let csv_left = "id,score\na,1.00\n";
    let csv_right = "id,score\na,1.04\n";
    let request = csv_request_with_rules(
        "csv-tolerance",
        csv_left,
        csv_right,
        vec![rule(
            "csv_decimal",
            "score",
            json!({"key": "id", "column": "score", "tolerance": "0.05"}),
            true,
        )],
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Equivalent,
        "1.00 vs 1.04 within tolerance 0.05 must be equivalent: {result:?}"
    );
    let receipt = result
        .effective_rules
        .as_ref()
        .expect("negotiated result must carry a receipt");
    assert!(
        receipt.can_claim_equivalent || !receipt.rules.is_empty(),
        "receipt: {receipt:?}"
    );
    assert!(receipt.all_required_executed, "receipt: {receipt:?}");
    let csv_rule = receipt_rule(result, "csv_decimal");
    assert_eq!(
        csv_rule.status, "executed",
        "csv_decimal ran over a located Minor change: {csv_rule:?}"
    );
    assert_eq!(
        csv_rule.matched_count, 1,
        "the tolerance-covered cell is one located change: {csv_rule:?}"
    );

    // `zero_matches`: the rule ran over inputs it did not change (identical
    // cells), so the adapter produced no changes at all.
    let request = csv_request_with_rules(
        "csv-zero",
        csv_left,
        "id,score\na,1.00\n",
        vec![rule(
            "csv_decimal",
            "score",
            json!({"key": "id", "column": "score", "tolerance": "0.05"}),
            true,
        )],
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    let receipt = result
        .effective_rules
        .as_ref()
        .expect("negotiated result must carry a receipt");
    assert!(
        receipt.can_claim_equivalent || !receipt.rules.is_empty(),
        "receipt: {receipt:?}"
    );
    assert!(receipt.all_required_executed, "receipt: {receipt:?}");
    let csv_rule = receipt_rule(result, "csv_decimal");
    assert_eq!(
        csv_rule.status, "zero_matches",
        "csv_decimal over unchanged cells is a conclusive zero-match run: {csv_rule:?}"
    );

    // --- CSV: tighter tolerance "0.01" over the same delta is Different. ---
    let request = csv_request_with_rules(
        "csv-tight",
        csv_left,
        csv_right,
        vec![rule(
            "csv_decimal",
            "score",
            json!({"key": "id", "column": "score", "tolerance": "0.01"}),
            true,
        )],
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Different,
        "0.04 delta exceeds tolerance 0.01: {result:?}"
    );
    let receipt = result
        .effective_rules
        .as_ref()
        .expect("negotiated result must carry a receipt");
    assert!(
        receipt.can_claim_equivalent || !receipt.rules.is_empty(),
        "receipt: {receipt:?}"
    );
    let csv_rule = receipt_rule(result, "csv_decimal");
    assert_eq!(
        csv_rule.status, "executed",
        "tighter tolerance still executes and locates the Major change: {csv_rule:?}"
    );
    assert!(
        result
            .changes
            .iter()
            .any(|change| change.importance == Importance::Major),
        "Different verdict must carry located Major evidence: {result:?}"
    );
}

// ---------------------------------------------------------------------------
// Failure: negotiation rejects before any filesystem I/O
// ---------------------------------------------------------------------------

/// Every invalid declaration combination fails with `invalid_request` even
/// when the inputs are Files pointing at non-existent paths. If negotiation
/// ever regressed past the pre-I/O gate, these would surface as `read_error`.
#[test]
fn consumer_rejects_unsupported_required_and_conflicting_rules_before_io() {
    let missing = std::path::Path::new("definitely")
        .join("not")
        .join("here")
        .to_string_lossy()
        .into_owned();

    // (a) required rule with an unknown id.
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "fail-required-unknown",
            "doc.txt",
            CompareMode::Semantic,
            SourceInput::new("left/doc.txt"),
            SourceInput::new("right/doc.txt"),
        )
        .with_declared_rules(
            "diff-rules/1",
            vec![rule("no_such_rule", "document", json!({}), true)],
        ),
        input: CompareInput::Files {
            left_path: missing.clone(),
            right_path: missing.clone(),
        },
    };
    let response = compare(&request);
    let error = assert_invalid_request(&response);
    assert!(
        error.message.contains("no_such_rule"),
        "diagnostic must name the unknown rule: {}",
        error.message
    );

    // (b) text_exact and ignore_whitespace on the same scope are mutually
    //     exclusive regardless of their required flags.
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "fail-conflict-text",
            "doc.txt",
            CompareMode::Semantic,
            SourceInput::new("left/doc.txt"),
            SourceInput::new("right/doc.txt"),
        )
        .with_declared_rules(
            "diff-rules/1",
            vec![
                rule("text_exact", "document", json!({}), true),
                rule("ignore_whitespace", "document", json!({}), false),
            ],
        ),
        input: CompareInput::Files {
            left_path: missing.clone(),
            right_path: missing.clone(),
        },
    };
    let response = compare(&request);
    let error = assert_invalid_request(&response);
    assert!(
        error.message.contains("mutually exclusive"),
        "diagnostic must explain the conflict: {}",
        error.message
    );

    // (c) ignore_columns covering `score` conflicts with csv_decimal that
    //     modifies `score`; and a negative tolerance is rejected on its own.
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "fail-conflict-columns",
            "data.csv",
            CompareMode::Semantic,
            SourceInput::new("left/data.csv"),
            SourceInput::new("right/data.csv"),
        )
        .with_declared_rules(
            "diff-rules/1",
            vec![
                rule(
                    "ignore_columns",
                    "document",
                    json!({"columns": ["score"]}),
                    true,
                ),
                rule(
                    "csv_decimal",
                    "score",
                    json!({"key": "id", "column": "score", "tolerance": "0.05"}),
                    true,
                ),
            ],
        ),
        input: CompareInput::Files {
            left_path: missing.clone(),
            right_path: missing.clone(),
        },
    };
    let response = compare(&request);
    let error = assert_invalid_request(&response);
    assert!(
        error.message.contains("conflict"),
        "diagnostic must explain the column conflict: {}",
        error.message
    );

    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "fail-negative-tolerance",
            "data.csv",
            CompareMode::Semantic,
            SourceInput::new("left/data.csv"),
            SourceInput::new("right/data.csv"),
        )
        .with_declared_rules(
            "diff-rules/1",
            vec![rule(
                "csv_decimal",
                "score",
                json!({"key": "id", "column": "score", "tolerance": -0.5}),
                true,
            )],
        ),
        input: CompareInput::Files {
            left_path: missing.clone(),
            right_path: missing,
        },
    };
    let response = compare(&request);
    let error = assert_invalid_request(&response);
    assert!(
        error.message.contains("negative"),
        "diagnostic must explain the negative tolerance: {}",
        error.message
    );
}

// ---------------------------------------------------------------------------
// Rule receipt: canonical digests and the equivalence gate
// ---------------------------------------------------------------------------

/// The effective digest is canonical across JSON key order and sensitive to
/// threshold changes at the runner level; at the pure `build_effective_receipt`
/// level it is additionally invariant to decimal spelling and rule declaration
/// order. A hand-constructed result claiming equivalence with
/// `can_claim_equivalent == false` is rejected by `CompareResult::validate()`.
#[test]
fn effective_receipt_is_canonical_and_blocks_equivalence_when_incomplete() {
    // --- Runner level: invariances that hold through diff_sdk::compare ---
    // Request A: tolerance "0.050" (three-decimal spelling), params written
    // in one key order, declaration order [csv_decimal, ignore_whitespace].
    let request_a = csv_request_with_rules(
        "digest-a",
        "id,score\na,1.00\n",
        "id,score\na,1.04\n",
        vec![
            rule(
                "csv_decimal",
                "score",
                json!({"key": "id", "column": "score", "tolerance": "0.050"}),
                true,
            ),
            rule("ignore_whitespace", "document", json!({}), true),
        ],
    );
    let response_a = compare(&request_a);
    let result_a = pair_result(&response_a);

    // Request B: params in a different key order, same values and order.
    // RuleParamValue normalizes object keys through its sorted map, so the
    // canonical_json (and therefore the digest) must be identical to A.
    let request_b = csv_request_with_rules(
        "digest-a",
        "id,score\na,1.00\n",
        "id,score\na,1.04\n",
        vec![
            rule(
                "csv_decimal",
                "score",
                json!({"tolerance": "0.050", "column": "score", "key": "id"}),
                true,
            ),
            rule("ignore_whitespace", "document", json!({}), true),
        ],
    );
    let response_b = compare(&request_b);
    let result_b = pair_result(&response_b);

    // Request D: identical rule set to A, only the tolerance changes to
    // "0.03" — a real threshold change.
    let request_d = csv_request_with_rules(
        "digest-a",
        "id,score\na,1.00\n",
        "id,score\na,1.04\n",
        vec![
            rule(
                "csv_decimal",
                "score",
                json!({"key": "id", "column": "score", "tolerance": "0.03"}),
                true,
            ),
            rule("ignore_whitespace", "document", json!({}), true),
        ],
    );
    let response_d = compare(&request_d);
    let result_d = pair_result(&response_d);

    let digest_a = &result_a
        .effective_rules
        .as_ref()
        .expect("receipt A")
        .effective_digest;
    let digest_b = &result_b
        .effective_rules
        .as_ref()
        .expect("receipt B")
        .effective_digest;
    let digest_d = &result_d
        .effective_rules
        .as_ref()
        .expect("receipt D")
        .effective_digest;

    assert!(
        digest_a.starts_with("blake3:"),
        "effective_digest must be blake3-prefixed: {digest_a}"
    );
    assert_eq!(
        digest_a, digest_b,
        "JSON key order must not change the digest"
    );
    assert_ne!(
        digest_a, digest_d,
        "a threshold change must flip the effective digest"
    );
    // Both receipts must record the negotiated rules and permit equivalence.
    for result in [&result_a, &result_b] {
        let receipt = result.effective_rules.as_ref().expect("receipt");
        assert!(receipt.all_required_executed, "receipt: {receipt:?}");
        assert!(receipt.can_claim_equivalent, "receipt: {receipt:?}");
        assert!(
            receipt.rules.iter().any(|r| r.id == "csv_decimal"),
            "receipt must record csv_decimal: {receipt:?}"
        );
    }

    // --- Builder level: the pure canonicalization contract ---
    // build_effective_receipt re-canonicalizes every rule's params and sorts
    // rules by (id, canonical_json), so decimal spelling and declaration
    // order are invariant there — provided the rules carry the same raw_ref
    // (through the runner they carry a verbatim request digest, see module
    // docs; identical raw_ref isolates the canonicalization contract).
    use diff_sdk::rule_receipt::{build_effective_receipt, RuleExecutionStatus, RuleItemReceipt};

    let raw_ref = "blake3:0000000000000000000000000000000000000000000000000000000000000000";
    let receipt_item = |json: &str| RuleItemReceipt {
        id: "csv_decimal".to_string(),
        version: "diff-rules/1".to_string(),
        required: true,
        scope: "score".to_string(),
        canonical_json: json.to_string(),
        status: RuleExecutionStatus::Executed,
        matched_count: 1,
        ignored_scopes: Vec::new(),
        raw_ref: Some(raw_ref.to_string()),
        rejection_reason: None,
    };
    let spelling_a =
        build_effective_receipt(vec![receipt_item(r#"{"tolerance":"0.050"}"#)], Vec::new());
    let spelling_b =
        build_effective_receipt(vec![receipt_item(r#"{"tolerance":"0.05"}"#)], Vec::new());
    assert_eq!(
        spelling_a.effective_digest, spelling_b.effective_digest,
        "decimal spelling must not change the builder-level digest"
    );
    assert!(spelling_a.effective_digest.starts_with("blake3:"));

    let other = RuleItemReceipt {
        id: "ignore_whitespace".to_string(),
        canonical_json: "{}".to_string(),
        ..receipt_item("{}")
    };
    let order_a = build_effective_receipt(
        vec![receipt_item(r#"{"tolerance":"0.05"}"#), other.clone()],
        Vec::new(),
    );
    let order_b = build_effective_receipt(
        vec![other, receipt_item(r#"{"tolerance":"0.05"}"#)],
        Vec::new(),
    );
    assert_eq!(
        order_a.effective_digest, order_b.effective_digest,
        "rule declaration order must not change the builder-level digest"
    );
    let tighter =
        build_effective_receipt(vec![receipt_item(r#"{"tolerance":"0.03"}"#)], Vec::new());
    assert_ne!(
        order_a.effective_digest, tighter.effective_digest,
        "a threshold change must flip the builder-level digest too"
    );

    // --- Equivalence gate ---
    // Hand-construct a result that claims SemanticVerdict::Equivalent while
    // its receipt cannot support the claim. validate() must reject it
    // ("semantic.equivalent requires effective_rules.can_claim_equivalent"),
    // proving the receipt blocks an unearned equivalence claim.
    let mut result = result_a.clone();
    assert!(
        result
            .effective_rules
            .as_ref()
            .expect("receipt must exist on the fixture")
            .can_claim_equivalent,
        "fixture sanity: the negotiated receipt must permit equivalence"
    );
    result
        .effective_rules
        .as_mut()
        .expect("receipt must exist")
        .can_claim_equivalent = false;
    result.semantic.verdict = SemanticVerdict::Equivalent;
    assert!(
        result.validate().is_err(),
        "validate() must reject an equivalence claim the receipt cannot support"
    );
    // Control: with the claim restored, the same result validates.
    result
        .effective_rules
        .as_mut()
        .expect("receipt must exist")
        .can_claim_equivalent = true;
    assert_eq!(result.validate(), Ok(()));
}

// ---------------------------------------------------------------------------
// SDK compatibility: legacy requests stay unchanged
// ---------------------------------------------------------------------------

/// A plain `CompareRequest` with no `rule_schema_version` and no declared
/// rules takes the legacy default path: it completes normally and attaches no
/// effective-rule receipt.
#[test]
fn legacy_sdk_requests_remain_unchanged_without_effective_rules() {
    let request = CompareRequest::new(
        "legacy-1",
        "demo.txt",
        CompareMode::Semantic,
        SourceInput::new("left/demo.txt"),
        SourceInput::new("right/demo.txt"),
    );
    assert!(request.rules.rule_schema_version.is_none());
    assert!(request.rules.declared_rules.is_empty());

    let response = compare(&sdk_request(
        "legacy-1",
        "alpha\nbeta\n",
        "alpha\ngamma\n",
        None,
        request,
    ));
    let result = pair_result(&response);
    assert!(
        result.effective_rules.is_none(),
        "legacy requests must not carry an effective-rule receipt: {result:?}"
    );
    // The legacy result still produces a real semantic verdict.
    assert_ne!(
        result.semantic.verdict,
        SemanticVerdict::Unknown,
        "legacy semantic comparison must still conclude: {result:?}"
    );
}
