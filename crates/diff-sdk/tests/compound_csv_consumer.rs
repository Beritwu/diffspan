//! Consumer-side integration tests for the typed compound-key CSV adapter
//! (`compound-csv/1`) through the public `diff_sdk::compare` surface.
//!
//! Trace under test:
//!
//! ```text
//! SdkRequest{format: "compound_csv" | rules.compound_csv | declared compound_csv rule}
//!   -> runner::compare_internal / prepare_negotiated_request (crates/diff-sdk/src/runner.rs)
//!     -> CompareRequest::validate                    (pre-I/O structural gate)
//!     -> rule_contract::negotiate_rules              (diff-rules/1 declarations)
//!     -> runner::compare_pair_for_format             (exact pre-pass + semantic adapter)
//!       -> diff_core::compound_csv::compare_compound_csv
//!         -> CompareResult{semantic, adapter_version, changes with
//!            row_key / column / left_record / right_record}
//! ```
//!
//! Coverage maps to the required consumer matrix:
//!
//! * sdk:             `capabilities_and_sdk_negotiation_wire_compound_csv_without_breaking_legacy_csv`
//! * compound_key:    `compound_key_prevents_separator_injection_and_distinguishes_null_variants`
//! * consumer:        `consumer_runs_compound_csv_set_multiset_ordered_and_units`
//! * decimal_boundary: `closed_tolerance_boundary_and_sign_unit_edges`
//! * failure:         `compound_csv_fails_closed_on_ignored_key_unit_mismatch_and_ambiguous_key`
//!
//! The `cli` consumer node (`diff-cli/compound_csv_wire`) is exercised by its
//! own consumer test binary and is outside this file's scope.
//!
//! Every test here is feature-independent: it runs identically under
//! `--all-features` and `--no-default-features` (no `directory`-gated items).
//!
//! # Ground-truth notes discovered while tracing the implementation
//!
//! * `CompareRequest::validate()` rejects an ignored key column, a negative
//!   tolerance and `rules.csv` + `rules.compound_csv` together *before* the
//!   runner touches the filesystem, so Files inputs at non-existent paths
//!   surface as `invalid_request`, never `read_error`.
//! * The compound-csv runner arm fails closed: ambiguous keys produce
//!   `RunState::Failed` with `ErrorCode::AmbiguousKey`, and structural
//!   adapter errors (unit mismatch, malformed CSV, invalid decimals) produce
//!   `RunState::Failed` with `ErrorCode::InvalidRule`; both report
//!   `SemanticVerdict::Unknown` and a non-empty `errors` list.
//! * Within-tolerance and type-equivalent cell differences (unit conversion,
//!   timestamp normalization, boolean spelling, trailing decimals) are located
//!   `Minor` changes, never `Major`, so `SemanticVerdict::Equivalent` never
//!   carries a Major change (enforced by `CompareResult::validate()`).
//! * Compound keys are length-prefixed and type-tagged per cell, so
//!   separator injection (`"a|b","c"` vs `"a","b|c"`) and the null variants
//!   `""` / `\N` / missing cannot collide.

use diff_core::{
    compound_csv::{
        CollectionSemantics, ColumnPolicy, ColumnType, ToleranceMode, COMPOUND_CSV_ADAPTER_VERSION,
    },
    BytesVerdict, CompareMode, CompareRequest, CompareResult, CompoundCsvRules, CsvRules,
    DeclaredRule, ErrorCode, Importance, RunState, SemanticVerdict, SourceInput,
};
use diff_sdk::{
    capabilities, compare, ByteInput, CompareInput, CompareOutcome, CompareResponse,
    ResponseStatus, SdkError, SdkErrorCode, SdkRequest,
};

// ---------------------------------------------------------------------------
// Shared fixtures and helpers
// ---------------------------------------------------------------------------

/// Build one column policy.
fn pol(name: &str, col_type: ColumnType, is_key: bool) -> ColumnPolicy {
    ColumnPolicy {
        name: name.to_string(),
        col_type,
        is_key,
        tolerance: None,
        unit: None,
    }
}

/// Build a semantic-mode `SdkRequest` with inline UTF-8 compound-CSV inputs.
///
/// Locators are plain labels; the engine never opens them for inline input,
/// so nothing in these tests depends on the working directory or on any
/// `directory`-gated feature.
fn compound_inline(id: &str, left: &str, right: &str, rules: CompoundCsvRules) -> SdkRequest {
    let request = CompareRequest::new(
        id,
        format!("{id}.csv"),
        CompareMode::Semantic,
        SourceInput::new(format!("left/{id}.csv")),
        SourceInput::new(format!("right/{id}.csv")),
    )
    .with_compound_csv_rules(rules);
    SdkRequest {
        format: Some("compound_csv".to_string()),
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    }
}

/// Build a semantic-mode request whose Files inputs point at non-existent
/// paths: any filesystem access would surface as `read_error`, so an
/// `invalid_request` outcome proves rejection happened before I/O.
fn compound_files_missing(
    id: &str,
    rules: CompoundCsvRules,
    left_path: &str,
    right_path: &str,
) -> SdkRequest {
    let request = CompareRequest::new(
        id,
        format!("{id}.csv"),
        CompareMode::Semantic,
        SourceInput::new(format!("left/{id}.csv")),
        SourceInput::new(format!("right/{id}.csv")),
    )
    .with_compound_csv_rules(rules);
    SdkRequest {
        format: None,
        request,
        input: CompareInput::Files {
            left_path: left_path.to_string(),
            right_path: right_path.to_string(),
        },
    }
}

/// Extract the pair result of a response, regardless of terminal status.
fn pair_result(response: &CompareResponse) -> &CompareResult {
    match &response.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("expected a pair outcome, got {other:?}"),
    }
}

/// Assert the response failed structurally with `invalid_request` and return
/// the error. Any other outcome (notably `read_error`) is a hard failure: it
/// would mean the SDK touched the filesystem before validation rejected the
/// request.
fn invalid_error(response: &CompareResponse) -> &SdkError {
    assert_eq!(
        response.status,
        ResponseStatus::Failed,
        "invalid request must produce a failed response, got {response:?}"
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

/// Assert a completed pair result satisfies the contract invariants and
/// report its compound-CSV adapter identity.
fn completed_compound(result: &CompareResult) {
    assert_eq!(
        result.validate(),
        Ok(()),
        "pair result must satisfy contract invariants: {result:?}"
    );
    assert_eq!(
        result.adapter_version.as_deref(),
        Some(COMPOUND_CSV_ADAPTER_VERSION),
        "semantic layer must record the compound-csv adapter: {result:?}"
    );
}

// ---------------------------------------------------------------------------
// sdk: capability advertisement, legacy CSV parity, negotiated compound_csv
// ---------------------------------------------------------------------------

/// The engine advertises the `compound_csv` format with the `compound-csv/1`
/// adapter and rule id, keeps the legacy `csv` / `csv-table/1` surface intact
/// end-to-end, and honors a required negotiated `compound_csv` rule with a
/// deterministic `effective_rules` receipt.
#[test]
fn capabilities_and_sdk_negotiation_wire_compound_csv_without_breaking_legacy_csv() {
    // 1. Capability advertisement.
    let caps = capabilities();
    let compound = caps
        .formats
        .iter()
        .find(|format| format.id == "compound_csv")
        .expect("capabilities must advertise the compound_csv format");
    assert!(compound.available, "compound_csv must be available");
    assert!(
        compound
            .adapters
            .iter()
            .any(|adapter| adapter == COMPOUND_CSV_ADAPTER_VERSION),
        "compound_csv adapters must contain `compound-csv/1`: {:?}",
        compound.adapters
    );
    assert!(
        compound.locating.contains(&"csv_row_key".to_string()),
        "compound_csv locating must include csv_row_key: {:?}",
        compound.locating
    );
    for feature in ["csv_column", "csv_record_number"] {
        assert!(
            compound.locating.contains(&feature.to_string()),
            "compound_csv locating must include {feature}: {:?}",
            compound.locating
        );
    }

    let csv = caps
        .formats
        .iter()
        .find(|format| format.id == "csv")
        .expect("capabilities must advertise the csv format");
    assert!(csv.available, "csv must remain available");
    assert!(
        csv.adapters
            .iter()
            .any(|adapter| adapter == diff_core::csv::CSV_ADAPTER_VERSION),
        "csv adapters must contain `csv-table/1`: {:?}",
        csv.adapters
    );
    assert_eq!(diff_core::csv::CSV_ADAPTER_VERSION, "csv-table/1");

    assert!(
        caps.rule_contract
            .supported_rule_ids
            .iter()
            .any(|id| id == "compound_csv"),
        "rule contract must support compound_csv: {:?}",
        caps.rule_contract.supported_rule_ids
    );
    assert!(
        caps.adapters
            .iter()
            .any(|adapter| adapter.id == COMPOUND_CSV_ADAPTER_VERSION && adapter.available),
        "adapters list must expose compound-csv/1 as available"
    );

    // 2. Legacy `csv` with `CsvRules::decimal_score` still works end-to-end.
    let legacy_request = CompareRequest::new(
        "legacy-csv",
        "legacy.csv",
        CompareMode::Semantic,
        SourceInput::new("left/legacy.csv"),
        SourceInput::new("right/legacy.csv"),
    )
    .with_csv_rules(CsvRules::decimal_score("id", "score", "0.05"));
    let legacy = SdkRequest {
        format: Some("csv".to_string()),
        request: legacy_request,
        input: CompareInput::Inline {
            left: ByteInput::utf8("id,score\n1,10.00\n"),
            right: ByteInput::utf8("id,score\n1,10.04\n"),
        },
    };
    let response = compare(&legacy);
    let result = pair_result(&response);
    assert_eq!(response.format.as_deref(), Some("csv"));
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(
        result.adapter_version.as_deref(),
        Some(diff_core::csv::CSV_ADAPTER_VERSION),
        "legacy csv must keep its own adapter version: {result:?}"
    );
    assert_eq!(result.validate(), Ok(()));

    // 3. Negotiated `diff-rules/1` request with a required compound_csv rule.
    //    The params are serialized from the typed contract structs so the wire
    //    JSON cannot drift from the Rust contract (no hand-written enum tags).
    let negotiated_rules = CompoundCsvRules {
        key_columns: vec!["k1".to_string(), "k2".to_string()],
        policies: vec![
            pol("k1", ColumnType::Text, true),
            pol("k2", ColumnType::Text, true),
            ColumnPolicy {
                name: "v".to_string(),
                col_type: ColumnType::Decimal,
                is_key: false,
                tolerance: Some(ToleranceMode::Absolute("0.05".to_string())),
                unit: None,
            },
        ],
        semantics: CollectionSemantics::Set,
    };
    let params = serde_json::to_value(&negotiated_rules)
        .expect("typed compound_csv rules serialize to JSON");
    let declared = DeclaredRule {
        id: "compound_csv".to_string(),
        version: "diff-rules/1".to_string(),
        required: true,
        scope: "table".to_string(),
        params: serde_json::from_value(params).expect("rule params parse into RuleParamValue"),
    };
    let request = CompareRequest::new(
        "neg-csv",
        "neg.csv",
        CompareMode::Semantic,
        SourceInput::new("left/neg.csv"),
        SourceInput::new("right/neg.csv"),
    )
    .with_declared_rules("diff-rules/1", vec![declared]);
    let negotiated = SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8("k1,k2,v\na,b,10.00\n"),
            right: ByteInput::utf8("k1,k2,v\na,b,10.04\n"),
        },
    };
    let response = compare(&negotiated);
    let result = pair_result(&response);
    assert_eq!(response.format.as_deref(), Some("compound_csv"));
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Equivalent,
        "10.00 vs 10.04 within tolerance 0.05 must be equivalent: {result:?}"
    );
    assert_eq!(
        result.adapter_version.as_deref(),
        Some(COMPOUND_CSV_ADAPTER_VERSION)
    );
    let receipt = result
        .effective_rules
        .as_ref()
        .expect("negotiated result must carry an effective_rules receipt");
    assert!(receipt.all_required_executed, "receipt: {receipt:?}");
    assert!(receipt.can_claim_equivalent, "receipt: {receipt:?}");
    let entry = receipt
        .rules
        .iter()
        .find(|rule| rule.id == "compound_csv")
        .expect("receipt must record the compound_csv rule");
    assert_eq!(
        entry.status, "executed",
        "the tolerance-covered cell is one located Minor change: {entry:?}"
    );
    assert_eq!(entry.matched_count, 1, "receipt: {entry:?}");
    assert_eq!(result.validate(), Ok(()));
}

// ---------------------------------------------------------------------------
// compound_key: separator injection and null-variant separation
// ---------------------------------------------------------------------------

/// Compound keys are length-prefixed and type-tagged per cell: a pipe inside
/// a key cell cannot forge a different key split, and `""`, `\N` and a
/// missing cell never collide.
#[test]
fn compound_key_prevents_separator_injection_and_distinguishes_null_variants() {
    let rules = CompoundCsvRules {
        key_columns: vec!["org".to_string(), "acct".to_string()],
        policies: vec![
            pol("org", ColumnType::Text, true),
            pol("acct", ColumnType::Text, true),
            pol("val", ColumnType::Decimal, false),
        ],
        semantics: CollectionSemantics::Set,
    };

    // 1. Separator injection: ("a|b", "c") must not collide with ("a", "b|c").
    let request = compound_inline(
        "inject-pipe",
        "org,acct,val\na|b,c,10\n",
        "org,acct,val\na,b|c,10\n",
        rules.clone(),
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Different,
        "injected separator must not pair the rows: {result:?}"
    );
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    completed_compound(result);

    // 2. Explicit null `\N` must not collide with the empty string `""`.
    let request = compound_inline(
        "null-vs-empty",
        "org,acct,val\n\\N,k,10\n",
        "org,acct,val\n,k,10\n",
        rules.clone(),
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Different,
        "\\N and \"\" must stay distinct keys: {result:?}"
    );
    completed_compound(result);

    // 3. A missing key cell (short row) must not collide with `""`.
    let request = compound_inline(
        "missing-vs-empty",
        "org,acct,val\na,,10\n",
        "org,acct,val\na\n",
        rules.clone(),
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Different,
        "missing and empty key cells must stay distinct: {result:?}"
    );
    completed_compound(result);
}

// ---------------------------------------------------------------------------
// consumer: Set / Multiset / OrderedSequence semantics, units, types
// ---------------------------------------------------------------------------

/// The consumer path runs the full typed matrix through the SDK: Set pairing
/// with inline unit conversion, timestamp normalization, boolean spelling and
/// ignored columns stays `Equivalent` with `Minor` located changes (and a
/// `Different` byte verdict); OrderedSequence is positional; Multiset pairs
/// duplicates in order.
#[test]
fn consumer_runs_compound_csv_set_multiset_ordered_and_units() {
    // --- Set: reordered rows, inline units, DateTz, Bool, Ignored. ---
    let set_rules = CompoundCsvRules {
        key_columns: vec!["k1".to_string(), "k2".to_string()],
        policies: vec![
            pol("k1", ColumnType::Text, true),
            pol("k2", ColumnType::Text, true),
            pol("len", ColumnType::Decimal, false),
            pol("val", ColumnType::Decimal, false),
            pol("ts", ColumnType::DateTz, false),
            pol("flag", ColumnType::Bool, false),
            pol("meta", ColumnType::Ignored, false),
        ],
        semantics: CollectionSemantics::Set,
    };
    let left = "k1,k2,len,val,ts,flag,meta\n\
                1,a,1000 mm,10,2026-01-01T01:00:00+01:00,YES,x\n\
                2,b,2 m,20,2026-01-01T00:00:00Z,1,y\n";
    let right = "k1,k2,len,val,ts,flag,meta\n\
                 2,b,2 m,20,2026-01-01T00:00:00Z,1,y\n\
                 1,a,1 m,10,2026-01-01T00:00:00Z,1,z\n";
    let request = compound_inline("set-equiv", left, right, set_rules);
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(response.format.as_deref(), Some("compound_csv"));
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Equivalent,
        "unit/timestamp/bool equivalence with an ignored column change must be \
         equivalent: {result:?}"
    );
    assert_eq!(
        result.bytes.verdict,
        BytesVerdict::Different,
        "raw bytes differ even though values are equivalent"
    );
    completed_compound(result);
    // CLI wire parity: located changes carry row key, column, record numbers
    // and raw values.
    // Changes are emitted column-major in pair order (pairs follow left row
    // order), so the three value-equivalent cell diffs of the reordered Set
    // fixture (ts/flag on row "1,a" plus len on the reordered row) are
    // contiguous and every one of them is a Minor located change; pre-sort
    // record numbers are preserved.
    assert_eq!(result.changes.len(), 3, "changes: {result:?}");
    assert!(
        result.changes.iter().all(|change| {
            change.importance == Importance::Minor && change.column.as_deref() != Some("meta")
        }),
        "every located change must be a Minor, non-ignored change: {result:?}"
    );
    let len_change = result
        .changes
        .iter()
        .find(|change| change.column.as_deref() == Some("len"))
        .expect("located change for the len column");
    assert_eq!(len_change.importance, Importance::Minor);
    assert_eq!(len_change.row_key.as_deref(), Some("k1=1,k2=a"));
    assert_eq!(len_change.left_record, Some(1));
    assert_eq!(len_change.right_record, Some(2));
    assert_eq!(len_change.left_value.as_deref(), Some("1000 mm"));
    assert_eq!(len_change.right_value.as_deref(), Some("1 m"));
    assert!(
        len_change.left.is_some() && len_change.right.is_some(),
        "changes must carry byte-span locations on both sides"
    );
    // The changed Bool/DateTz cells stay Minor too (same instant / same value).
    for column in ["flag", "ts"] {
        let change = result
            .changes
            .iter()
            .find(|change| change.column.as_deref() == Some(column))
            .unwrap_or_else(|| panic!("located change for column `{column}`"));
        assert_eq!(
            change.importance,
            Importance::Minor,
            "column `{column}` is value-equal: {change:?}"
        );
    }

    // --- OrderedSequence: identical rows reordered -> positional mismatch. ---
    let ordered_rules = CompoundCsvRules {
        key_columns: vec!["k1".to_string()],
        policies: vec![
            pol("k1", ColumnType::Text, true),
            pol("v", ColumnType::Decimal, false),
        ],
        semantics: CollectionSemantics::OrderedSequence,
    };
    let request = compound_inline(
        "ordered-reorder",
        "k1,v\na,1\nb,2\n",
        "k1,v\nb,2\na,1\n",
        ordered_rules.clone(),
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Different,
        "ordered semantics pair by position, not by key: {result:?}"
    );
    completed_compound(result);

    // --- OrderedSequence: row count mismatch fails closed. ---
    let request = compound_inline(
        "ordered-count",
        "k1,v\na,1\nb,2\n",
        "k1,v\na,1\n",
        ordered_rules.clone(),
    );
    let response = compare(&request);
    assert_eq!(response.status, ResponseStatus::Failed);
    let result = pair_result(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert!(
        !result.errors.is_empty(),
        "sequence mismatch must carry an error: {result:?}"
    );
    assert_eq!(result.validate(), Ok(()));

    // --- Multiset: two duplicate keys vs two order-matched occurrences. ---
    let multiset_rules = CompoundCsvRules {
        key_columns: vec!["k1".to_string()],
        policies: vec![
            pol("k1", ColumnType::Text, true),
            pol("v", ColumnType::Decimal, false),
        ],
        semantics: CollectionSemantics::Multiset,
    };
    let request = compound_inline(
        "multiset-eq",
        "k1,v\nx,1\nx,2\n",
        "k1,v\nx,1.0\nx,2.0\n",
        multiset_rules.clone(),
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Equivalent,
        "duplicates pair in order; 1 vs 1.0 and 2 vs 2.0 are value-equal: {result:?}"
    );
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    completed_compound(result);

    // --- Multiset: differing multiplicity (2 vs 1) -> Different. ---
    let request = compound_inline(
        "multiset-count",
        "k1,v\nx,1\nx,2\n",
        "k1,v\nx,1.0\n",
        multiset_rules,
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Different,
        "a surplus occurrence must surface as a difference: {result:?}"
    );
    completed_compound(result);
}

// ---------------------------------------------------------------------------
// decimal_boundary: closed tolerances, relative baseline, zero baseline
// ---------------------------------------------------------------------------

/// Tolerances are exact closed-boundary decimal comparisons: `|L - R| <= limit`
/// passes (located `Minor`), one unit past fails (located `Major`). Relative
/// tolerances use the left baseline; a zero baseline forces an exact match.
#[test]
fn closed_tolerance_boundary_and_sign_unit_edges() {
    let decimal_rules = |tolerance: ToleranceMode| CompoundCsvRules {
        key_columns: vec!["k".to_string()],
        policies: vec![
            pol("k", ColumnType::Text, true),
            ColumnPolicy {
                name: "v".to_string(),
                col_type: ColumnType::Decimal,
                is_key: false,
                tolerance: Some(tolerance),
                unit: None,
            },
        ],
        semantics: CollectionSemantics::Set,
    };

    // --- Absolute "0.05": exactly on the closed boundary passes. ---
    let request = compound_inline(
        "abs-edge",
        "k,v\nrow,10.00\n",
        "k,v\nrow,10.05\n",
        decimal_rules(ToleranceMode::Absolute("0.05".to_string())),
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Equivalent,
        "|10.00 - 10.05| == 0.05 is inside the closed boundary: {result:?}"
    );
    assert_eq!(result.changes.len(), 1);
    assert_eq!(result.changes[0].importance, Importance::Minor);
    completed_compound(result);

    // --- Absolute "0.05": one unit past the boundary fails. ---
    let request = compound_inline(
        "abs-over",
        "k,v\nrow,10.00\n",
        "k,v\nrow,10.0501\n",
        decimal_rules(ToleranceMode::Absolute("0.05".to_string())),
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Different,
        "0.0501 delta exceeds the 0.05 tolerance: {result:?}"
    );
    assert_eq!(result.changes.len(), 1);
    assert_eq!(result.changes[0].importance, Importance::Major);
    completed_compound(result);

    // --- Relative "0.1": 100 vs 110 sits exactly on the relative bound. ---
    let request = compound_inline(
        "rel-edge",
        "k,v\nrow,100\n",
        "k,v\nrow,110\n",
        decimal_rules(ToleranceMode::Relative("0.1".to_string())),
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Equivalent,
        "|100 - 110| == 0.1 * 100 is inside the closed relative boundary: {result:?}"
    );
    completed_compound(result);

    // --- Relative with a zero baseline: 0 vs 0.01 must be Different. ---
    let request = compound_inline(
        "rel-zero",
        "k,v\nrow,0\n",
        "k,v\nrow,0.01\n",
        decimal_rules(ToleranceMode::Relative("0.1".to_string())),
    );
    let response = compare(&request);
    let result = pair_result(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Different,
        "a zero baseline collapses the relative bound to zero: {result:?}"
    );
    completed_compound(result);
}

// ---------------------------------------------------------------------------
// failure: fail-closed paths (pre-I/O rejection, unit mismatch, ambiguity)
// ---------------------------------------------------------------------------

/// Structural violations are rejected before any file I/O; adapter-level
/// structural errors (unit mismatch) and duplicate compound keys under Set
/// fail closed with `RunState::Failed`, `SemanticVerdict::Unknown` and a
/// non-empty error list — never a false equality claim.
#[test]
fn compound_csv_fails_closed_on_ignored_key_unit_mismatch_and_ambiguous_key() {
    let missing_left = "definitely/not/here-left.csv";
    let missing_right = "definitely/not/here-right.csv";

    // 1. A key column declared Ignored is rejected up front (before I/O).
    let ignored_key_rules = CompoundCsvRules {
        key_columns: vec!["k".to_string()],
        policies: vec![ColumnPolicy {
            name: "k".to_string(),
            col_type: ColumnType::Ignored,
            is_key: true,
            tolerance: None,
            unit: None,
        }],
        semantics: CollectionSemantics::Set,
    };
    let request = compound_files_missing(
        "fail-ignored-key",
        ignored_key_rules,
        missing_left,
        missing_right,
    );
    let response = compare(&request);
    let error = invalid_error(&response);
    assert!(
        error.message.contains("ignored"),
        "diagnostic must explain the ignored key column: {}",
        error.message
    );

    // 2. A negative tolerance is rejected up front (before I/O).
    let negative_rules = CompoundCsvRules {
        key_columns: vec!["k".to_string()],
        policies: vec![
            pol("k", ColumnType::Text, true),
            ColumnPolicy {
                name: "v".to_string(),
                col_type: ColumnType::Decimal,
                is_key: false,
                tolerance: Some(ToleranceMode::Absolute("-0.1".to_string())),
                unit: None,
            },
        ],
        semantics: CollectionSemantics::Set,
    };
    let request =
        compound_files_missing("fail-negative", negative_rules, missing_left, missing_right);
    let response = compare(&request);
    let error = invalid_error(&response);
    assert!(
        error.message.contains("negative"),
        "diagnostic must explain the negative tolerance: {}",
        error.message
    );

    // 3. Both rules.csv and rules.compound_csv set -> rejected (before I/O).
    let both_rules = CompoundCsvRules {
        key_columns: vec!["k".to_string()],
        policies: vec![pol("k", ColumnType::Text, true)],
        semantics: CollectionSemantics::Set,
    };
    let mut request = compound_files_missing("fail-both", both_rules, missing_left, missing_right);
    request.request = request
        .request
        .with_csv_rules(CsvRules::decimal_score("id", "v", "0.05"));
    let response = compare(&request);
    let error = invalid_error(&response);
    assert!(
        error.message.contains("both be set"),
        "diagnostic must explain the rules conflict: {}",
        error.message
    );

    // 4. Unit mismatch ("10 m" vs "10 kg") fails closed at execution time.
    let unit_rules = CompoundCsvRules {
        key_columns: vec!["k".to_string()],
        policies: vec![
            pol("k", ColumnType::Text, true),
            pol("m", ColumnType::Decimal, false),
        ],
        semantics: CollectionSemantics::Set,
    };
    let request = compound_inline("fail-unit", "k,m\nx,10 m\n", "k,m\nx,10 kg\n", unit_rules);
    let response = compare(&request);
    assert_eq!(response.status, ResponseStatus::Failed);
    let result = pair_result(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Unknown,
        "a unit mismatch must never claim equality: {result:?}"
    );
    assert!(
        !result.errors.is_empty(),
        "unit mismatch must carry an error: {result:?}"
    );
    assert!(
        result
            .errors
            .iter()
            .any(|err| err.code == ErrorCode::InvalidRule),
        "unit mismatch must be reported as invalid_rule: {result:?}"
    );
    assert!(
        result
            .errors
            .iter()
            .any(|err| err.message.contains("unit mismatch")),
        "diagnostic must name the unit mismatch: {result:?}"
    );
    assert_eq!(result.validate(), Ok(()));

    // 5. Duplicate compound keys under Set fail closed with ambiguous_key.
    let set_rules = CompoundCsvRules {
        key_columns: vec!["k".to_string()],
        policies: vec![
            pol("k", ColumnType::Text, true),
            pol("v", ColumnType::Decimal, false),
        ],
        semantics: CollectionSemantics::Set,
    };
    let request = compound_inline(
        "fail-ambiguous",
        "k,v\nx,1\nx,2\n",
        "k,v\nx,1.0\n",
        set_rules,
    );
    let response = compare(&request);
    assert_eq!(response.status, ResponseStatus::Failed);
    let result = pair_result(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Unknown,
        "ambiguous keys must never claim equality: {result:?}"
    );
    assert!(
        result
            .errors
            .iter()
            .any(|err| err.code == ErrorCode::AmbiguousKey),
        "duplicate keys must be reported as ambiguous_key: {result:?}"
    );
    assert_eq!(result.validate(), Ok(()));
}
