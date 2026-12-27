//! Generates structured acceptance evidence for G1.3 T07 (V07, CSV adapter).
//!
//! Usage:
//!   cargo run --locked --offline -p diff-core --example csv_evidence
//!
//! Every case calls the real public `compare_pair` API and records the actual
//! serialized result. Each case's `expected` document is verified
//! field-by-field against the observed serialized `CompareResult` by
//! [`verify_expected`], so no claimed expectation is left unchecked. The three
//! fixed devkit samples are loaded at runtime from
//! `devkit/examples/review.json` and compared against the JSON expectations in
//! that fixture. If any assertion fails the example exits with status 1 after
//! printing the JSON document.

use diff_core::model::*;
use diff_core::{compare_pair, Cancel, CompareInputs};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

const REVIEW_LHS: &str = "id,score\n1,10.00\n2,20.00\n";
const MTIME: i64 = 1_700_000_000;

#[derive(Default)]
struct Checks {
    items: Vec<Value>,
    failed: Vec<String>,
}

impl Checks {
    fn check(&mut self, name: &str, ok: bool, detail: impl Into<Value>) {
        if !ok {
            self.failed.push(name.to_string());
        }
        self.items.push(json!({
            "name": name,
            "passed": ok,
            "detail": detail.into(),
        }));
    }

    fn take(&mut self) -> (Vec<Value>, bool) {
        (std::mem::take(&mut self.items), self.failed.is_empty())
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn utc_iso8601(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let (hour, minute, second) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year_base = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year_base + 1 } else { year_base };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn command_version(program: &str) -> String {
    std::process::Command::new(program)
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn run_id() -> String {
    std::env::var("DIFF_ENGINE_RUN_ID").unwrap_or_else(|_| "r2-01".to_string())
}

fn header(kind: &str, run_id: &str) -> Value {
    let now = now_secs();
    json!({
        "schema": kind,
        "generated_unix_seconds": now,
        "generated_at_utc": utc_iso8601(now),
        "crate_version": env!("CARGO_PKG_VERSION"),
        "contract_schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "product": {
            "workspace": "diff-engine",
            "package": env!("CARGO_PKG_NAME"),
            "version": env!("CARGO_PKG_VERSION"),
        },
        "toolchain": {
            "rustc": command_version("rustc"),
            "cargo": command_version("cargo"),
            "target_arch": std::env::consts::ARCH,
            "target_os": std::env::consts::OS,
        },
    })
}

fn to_value<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).expect("evidence values must serialize")
}

fn run(request: &CompareRequest, left: &[u8], right: &[u8]) -> CompareResult {
    let cancel = AtomicBool::new(false);
    compare_pair(
        request,
        CompareInputs { left, right },
        &cancel as &dyn Cancel,
    )
}

fn source_at(locator: &str, bytes: &[u8], mtime: i64) -> SourceInput {
    SourceInput::new(locator).with_metadata(bytes.len() as u64, Some(mtime))
}

fn source(locator: &str, bytes: &[u8]) -> SourceInput {
    source_at(locator, bytes, MTIME)
}

fn review_rules() -> CsvRules {
    CsvRules::decimal_score("id", "score", "0.05")
}

fn note_text_rules() -> CsvRules {
    CsvRules {
        key: "id".to_string(),
        column: "note".to_string(),
        value_type: CsvColumnType::Text,
        absolute_tolerance: None,
        ..CsvRules::default()
    }
}

fn csv_request_with_profile(
    request_id: &str,
    lhs: &[u8],
    rhs: &[u8],
    rules: CsvRules,
    profile: ProfileRef,
) -> CompareRequest {
    CompareRequest::new(
        request_id,
        format!("{request_id}.csv"),
        CompareMode::Semantic,
        source("left.csv", lhs),
        source("right.csv", rhs),
    )
    .with_csv_rules(rules)
    .with_profile(profile)
}

fn csv_request(request_id: &str, lhs: &[u8], rhs: &[u8], rules: CsvRules) -> CompareRequest {
    csv_request_with_profile(
        request_id,
        lhs,
        rhs,
        rules,
        ProfileRef::new("csv-score", "1"),
    )
}

fn note_request(request_id: &str, lhs: &[u8], rhs: &[u8]) -> CompareRequest {
    csv_request_with_profile(
        request_id,
        lhs,
        rhs,
        note_text_rules(),
        ProfileRef::new("csv-note", "1"),
    )
}

fn rules_from_profile(profile: &Value) -> CsvRules {
    let key_type = match profile["key_type"].as_str() {
        Some("text") => CsvKeyType::Text,
        _ => CsvKeyType::Text,
    };
    let order = match profile["order"].as_str() {
        Some("ordered") => CsvRowOrder::Ordered,
        _ => CsvRowOrder::Unordered,
    };
    let value_type = match profile["type"].as_str() {
        Some("text") => CsvColumnType::Text,
        _ => CsvColumnType::Decimal,
    };
    let duplicate_keys = match profile["duplicate_keys"].as_str() {
        Some("ambiguous") => DuplicateKeyPolicy::Ambiguous,
        _ => DuplicateKeyPolicy::Ambiguous,
    };
    CsvRules {
        key: profile["key"].as_str().unwrap_or("").to_string(),
        key_type,
        order,
        column: profile["column"].as_str().unwrap_or("").to_string(),
        value_type,
        absolute_tolerance: profile["absolute_tolerance"]
            .as_str()
            .map(|text| text.to_string()),
        duplicate_keys,
        delimiter: None,
    }
}

// ---------------------------------------------------------------------------
// Generic expected-document verifier
//
// `expected` is a subset document using CompareResult's serialized field
// names. Every field present in the expectation is compared against the
// observed serialized result; nothing is trusted without a check.
// ---------------------------------------------------------------------------

fn verify_object_subset(
    prefix: &str,
    expected: &Value,
    observed: &Value,
    mismatches: &mut Vec<Value>,
) {
    if let Some(obj) = expected.as_object() {
        for (key, exp) in obj {
            let path = format!("{prefix}.{key}");
            let obs = observed.get(key).cloned().unwrap_or(Value::Null);
            if exp.is_object() && obs.is_object() {
                verify_object_subset(&path, exp, &obs, mismatches);
            } else if &obs != exp {
                mismatches.push(json!({"path": path, "expected": exp, "observed": obs}));
            }
        }
    } else if expected != observed {
        mismatches.push(json!({"path": prefix, "expected": expected, "observed": observed}));
    }
}

fn span_value(side: Option<&Value>) -> Value {
    match side.and_then(|location| location.get("span")) {
        Some(span) => json!([
            span.get("start").cloned().unwrap_or(Value::Null),
            span.get("end").cloned().unwrap_or(Value::Null)
        ]),
        None => Value::Null,
    }
}

fn verify_changes(expected: &Value, observed: &Value, mismatches: &mut Vec<Value>) {
    let Some(exp_arr) = expected.as_array() else {
        if expected != observed {
            mismatches.push(json!({"path": "changes", "expected": expected, "observed": observed}));
        }
        return;
    };
    let obs_arr = observed.as_array().cloned().unwrap_or_default();
    if exp_arr.len() != obs_arr.len() {
        mismatches.push(json!({
            "path": "changes.length",
            "expected": exp_arr.len(),
            "observed": obs_arr.len(),
        }));
    }
    for (index, exp_change) in exp_arr.iter().enumerate() {
        let Some(obs_change) = obs_arr.get(index) else {
            continue;
        };
        let Some(obj) = exp_change.as_object() else {
            if exp_change != obs_change {
                mismatches.push(json!({
                    "path": format!("changes[{index}]"),
                    "expected": exp_change,
                    "observed": obs_change,
                }));
            }
            continue;
        };
        for (key, exp_val) in obj {
            let path = format!("changes[{index}].{key}");
            let obs_val = match key.as_str() {
                "left_span" => span_value(obs_change.get("left")),
                "right_span" => span_value(obs_change.get("right")),
                "left_line" => obs_change
                    .get("left")
                    .and_then(|location| location.get("line"))
                    .cloned()
                    .unwrap_or(Value::Null),
                "right_line" => obs_change
                    .get("right")
                    .and_then(|location| location.get("line"))
                    .cloned()
                    .unwrap_or(Value::Null),
                _ => obs_change.get(key).cloned().unwrap_or(Value::Null),
            };
            if &obs_val != exp_val {
                mismatches.push(json!({
                    "path": path,
                    "expected": exp_val,
                    "observed": obs_val,
                }));
            }
        }
    }
}

fn verify_errors(expected: &Value, observed: &Value, mismatches: &mut Vec<Value>) {
    let Some(exp_arr) = expected.as_array() else {
        if expected != observed {
            mismatches.push(json!({"path": "errors", "expected": expected, "observed": observed}));
        }
        return;
    };
    let obs_arr = observed.as_array().cloned().unwrap_or_default();
    if exp_arr.len() != obs_arr.len() {
        mismatches.push(json!({
            "path": "errors.length",
            "expected": exp_arr.len(),
            "observed": obs_arr.len(),
        }));
    }
    for (index, exp_err) in exp_arr.iter().enumerate() {
        let Some(obs_err) = obs_arr.get(index) else {
            continue;
        };
        let Some(obj) = exp_err.as_object() else {
            if exp_err != obs_err {
                mismatches.push(json!({
                    "path": format!("errors[{index}]"),
                    "expected": exp_err,
                    "observed": obs_err,
                }));
            }
            continue;
        };
        for (key, exp_val) in obj {
            let path = format!("errors[{index}].{key}");
            match key.as_str() {
                "span" => {
                    let obs_span = match obs_err.get("span") {
                        Some(span) => json!([
                            span.get("start").cloned().unwrap_or(Value::Null),
                            span.get("end").cloned().unwrap_or(Value::Null)
                        ]),
                        None => Value::Null,
                    };
                    if &obs_span != exp_val {
                        mismatches.push(json!({
                            "path": path,
                            "expected": exp_val,
                            "observed": obs_span,
                        }));
                    }
                }
                "message_contains" => {
                    let message = obs_err.get("message").and_then(Value::as_str).unwrap_or("");
                    let needles: Vec<&str> = match exp_val {
                        Value::String(text) => vec![text.as_str()],
                        Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
                        _ => Vec::new(),
                    };
                    let shape_ok = exp_val.is_string() || exp_val.is_array();
                    let missing: Vec<&str> = needles
                        .iter()
                        .copied()
                        .filter(|needle| !message.contains(needle))
                        .collect();
                    if !shape_ok || !missing.is_empty() {
                        mismatches.push(json!({
                            "path": path,
                            "expected": exp_val,
                            "observed": message,
                            "missing_substrings": missing,
                        }));
                    }
                }
                _ => {
                    let obs_val = obs_err.get(key).cloned().unwrap_or(Value::Null);
                    if &obs_val != exp_val {
                        mismatches.push(json!({
                            "path": path,
                            "expected": exp_val,
                            "observed": obs_val,
                        }));
                    }
                }
            }
        }
    }
}

fn verify_type_fallbacks(expected: &Value, observed: Option<&Value>, mismatches: &mut Vec<Value>) {
    let Some(exp_arr) = expected.as_array() else {
        let obs = observed.cloned().unwrap_or(Value::Null);
        if expected != &obs {
            mismatches
                .push(json!({"path": "type_fallbacks", "expected": expected, "observed": obs}));
        }
        return;
    };
    let obs_arr: Vec<Value> = observed
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if exp_arr.len() != obs_arr.len() {
        mismatches.push(json!({
            "path": "type_fallbacks.length",
            "expected": exp_arr.len(),
            "observed": obs_arr.len(),
        }));
    }
    let mut used = vec![false; obs_arr.len()];
    for (index, exp_item) in exp_arr.iter().enumerate() {
        let found = obs_arr
            .iter()
            .enumerate()
            .find_map(|(obs_index, obs_item)| {
                if used[obs_index] {
                    return None;
                }
                let matches = match exp_item.as_object() {
                    Some(obj) => obj.iter().all(|(key, exp_val)| {
                        obs_item.get(key).cloned().unwrap_or(Value::Null) == *exp_val
                    }),
                    None => exp_item == obs_item,
                };
                matches.then_some(obs_index)
            });
        match found {
            Some(obs_index) => used[obs_index] = true,
            None => mismatches.push(json!({
                "path": format!("type_fallbacks[{index}]"),
                "expected": exp_item,
                "observed": obs_arr,
            })),
        }
    }
}

fn verify_expected(expected: &Value, observed: &Value) -> Vec<Value> {
    let mut mismatches = Vec::new();
    let Some(obj) = expected.as_object() else {
        if expected != observed {
            mismatches.push(json!({"path": "", "expected": expected, "observed": observed}));
        }
        return mismatches;
    };
    for (field, exp) in obj {
        match field.as_str() {
            "changes" => verify_changes(
                exp,
                observed.get("changes").unwrap_or(&Value::Null),
                &mut mismatches,
            ),
            "type_fallbacks" => {
                verify_type_fallbacks(exp, observed.get("type_fallbacks"), &mut mismatches)
            }
            "errors" => verify_errors(
                exp,
                observed.get("errors").unwrap_or(&Value::Null),
                &mut mismatches,
            ),
            "bytes" | "semantic" => verify_object_subset(
                field,
                exp,
                observed.get(field).unwrap_or(&Value::Null),
                &mut mismatches,
            ),
            "coverage" => match exp {
                Value::String(_) => {
                    let obs = observed
                        .get("coverage")
                        .and_then(|coverage| coverage.get("state"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    if &obs != exp {
                        mismatches.push(json!({
                            "path": "coverage.state",
                            "expected": exp,
                            "observed": obs,
                        }));
                    }
                }
                _ => verify_object_subset(
                    "coverage",
                    exp,
                    observed.get("coverage").unwrap_or(&Value::Null),
                    &mut mismatches,
                ),
            },
            _ => {
                let obs = observed.get(field).cloned().unwrap_or(Value::Null);
                if &obs != exp {
                    mismatches.push(json!({"path": field, "expected": exp, "observed": obs}));
                }
            }
        }
    }
    mismatches
}

#[allow(clippy::too_many_arguments)]
fn record_case(
    c: &mut Checks,
    cases: &mut Vec<Value>,
    name: &str,
    request: &CompareRequest,
    lhs: &[u8],
    rhs: &[u8],
    expected: Value,
) -> CompareResult {
    let result = run(request, lhs, rhs);
    let observed = to_value(&result);
    c.check(
        &format!("{name}_validates"),
        result.validate().is_ok(),
        json!({"err": result.validate().err()}),
    );
    c.check(
        &format!("{name}_applicable_false"),
        !result.applicable,
        json!({}),
    );
    let mismatches = verify_expected(&expected, &observed);
    c.check(
        &format!("{name}_expected_fields_match"),
        mismatches.is_empty(),
        json!({"mismatches": mismatches, "expected": expected}),
    );
    cases.push(json!({
        "name": name,
        "request": to_value(request),
        "inputs": {
            "left": {
                "locator": request.left.locator.as_str(),
                "bytes": lhs.len(),
                "blake3": ContentRevision::of_bytes(lhs),
            },
            "right": {
                "locator": request.right.locator.as_str(),
                "bytes": rhs.len(),
                "blake3": ContentRevision::of_bytes(rhs),
            },
        },
        "expected": expected,
        "observed": observed,
    }));
    result
}

fn devkit_review_json() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/review.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
    serde_json::from_str(&text).expect("review.json must be valid JSON")
}

// ---------------------------------------------------------------------------
// V07: fixed devkit review.json samples
// ---------------------------------------------------------------------------

fn review_evidence(c: &mut Checks, cases: &mut Vec<Value>) {
    let review = devkit_review_json();
    let profile = &review["profile"];

    let expected_profile = json!({
        "id": "csv-score",
        "revision": "1",
        "key": "id",
        "key_type": "text",
        "order": "unordered",
        "column": "score",
        "type": "decimal",
        "absolute_tolerance": "0.05",
        "duplicate_keys": "ambiguous",
    });
    let profile_ok = expected_profile
        .as_object()
        .map(|obj| obj.iter().all(|(key, value)| &profile[key] == value))
        .unwrap_or(false);
    c.check(
        "review_json_profile_fields_match",
        review["schema_version"] == json!("draft-1") && profile_ok,
        json!({"profile": profile, "expected": expected_profile}),
    );

    let fixture_mtime = review["mtime_seconds"].as_i64();
    c.check(
        "review_json_mtime_seconds",
        fixture_mtime == Some(MTIME),
        json!({"fixture_mtime_seconds": fixture_mtime, "expected": MTIME}),
    );
    let fixture_mtime = fixture_mtime.unwrap_or(MTIME);

    let rules = rules_from_profile(profile);
    let rules_match_fixed = rules == review_rules();
    let profile_ref = ProfileRef::new(
        profile["id"].as_str().unwrap_or("csv-score"),
        profile["revision"].as_str().unwrap_or("1"),
    );
    c.check(
        "review_json_rules_match_fixed_profile",
        rules_match_fixed,
        json!({"derived_rules": rules, "fixed_rules": review_rules()}),
    );

    let expected_cases = [
        ("within", "within.csv", "id,score\n2,20.00\n1,10.04\n"),
        ("boundary", "boundary.csv", "id,score\n2,20.00\n1,10.05\n"),
        ("outside", "outside.csv", "id,score\n2,20.00\n1,10.06\n"),
    ];
    let cases_json = review["cases"].as_array().cloned().unwrap_or_default();
    c.check(
        "review_json_has_three_cases",
        cases_json.len() == 3,
        json!({"count": cases_json.len()}),
    );

    let mut request_ids: Vec<String> = cases_json
        .iter()
        .map(|case| case["request_id"].as_str().unwrap_or("").to_string())
        .collect();
    let unique: std::collections::BTreeSet<&str> = request_ids.iter().map(String::as_str).collect();
    let no_duplicates = unique.len() == request_ids.len();
    request_ids.sort();
    let exact_set_ok = no_duplicates && request_ids == vec!["boundary", "outside", "within"];
    c.check(
        "review_json_request_ids_exact_set",
        exact_set_ok,
        json!({"request_ids": request_ids, "unique": no_duplicates}),
    );

    for case in &cases_json {
        let request_id = case["request_id"].as_str().unwrap_or("unknown");
        let fixture_scope = case["scope"].as_str().unwrap_or("");
        let fixture_mode_str = case["mode"].as_str().unwrap_or("");
        let lhs_str = case["lhs"].as_str().unwrap_or("");
        let rhs_str = case["rhs"].as_str().unwrap_or("");
        let lhs = lhs_str.as_bytes();
        let rhs = rhs_str.as_bytes();
        let exact_expected = expected_cases
            .iter()
            .find(|(id, _, _)| *id == request_id)
            .copied();

        let scope_ok = exact_expected.is_some_and(|(_, scope, _)| scope == fixture_scope);
        c.check(
            &format!("review_{request_id}_scope_matches_fixture"),
            scope_ok,
            json!({
                "fixture_scope": fixture_scope,
                "expected_scope": exact_expected.map(|(_, scope, _)| scope),
            }),
        );

        let fixture_mode = match fixture_mode_str {
            "semantic" => CompareMode::Semantic,
            "exact" => CompareMode::Exact,
            "quick" => CompareMode::Quick,
            _ => {
                c.check(
                    &format!("review_{request_id}_mode_semantic"),
                    false,
                    json!({"fixture_mode": fixture_mode_str}),
                );
                CompareMode::Semantic
            }
        };
        c.check(
            &format!("review_{request_id}_mode_semantic"),
            fixture_mode == CompareMode::Semantic && fixture_mode_str == "semantic",
            json!({"fixture_mode": fixture_mode_str}),
        );

        let lhs_exact_ok = lhs_str == REVIEW_LHS;
        let rhs_exact_ok = exact_expected.is_some_and(|(_, _, rhs_text)| rhs_text == rhs_str);
        c.check(
            &format!("review_{request_id}_lhs_exact_raw_string"),
            lhs_exact_ok,
            json!({
                "bytes": lhs.len(),
                "blake3": ContentRevision::of_bytes(lhs),
                "matches": lhs_exact_ok,
            }),
        );
        c.check(
            &format!("review_{request_id}_rhs_exact_raw_string"),
            rhs_exact_ok,
            json!({
                "bytes": rhs.len(),
                "blake3": ContentRevision::of_bytes(rhs),
                "matches": rhs_exact_ok,
            }),
        );
        let lf_ok =
            lhs.len() == 25 && rhs.len() == 25 && !lhs.contains(&b'\r') && !rhs.contains(&b'\r');
        c.check(
            &format!("review_{request_id}_inputs_25_bytes_lf"),
            lf_ok,
            json!({
                "lhs_bytes": lhs.len(),
                "rhs_bytes": rhs.len(),
                "lhs_has_cr": lhs.contains(&b'\r'),
                "rhs_has_cr": rhs.contains(&b'\r'),
            }),
        );

        let request = CompareRequest::new(
            request_id,
            fixture_scope,
            fixture_mode,
            source_at("left.csv", lhs, fixture_mtime),
            source_at("right.csv", rhs, fixture_mtime),
        )
        .with_csv_rules(rules.clone())
        .with_profile(profile_ref.clone());
        let res = record_case(
            c,
            cases,
            &format!("review_{request_id}"),
            &request,
            lhs,
            rhs,
            case["expected"].clone(),
        );
        let exp = &case["expected"];

        let bytes_ok = to_value(&res.bytes.basis) == exp["bytes"]["basis"]
            && to_value(&res.bytes.verdict) == exp["bytes"]["verdict"]
            && res.bytes.coverage == CoverageState::Complete;
        c.check(
            &format!("review_{request_id}_bytes_match_json"),
            bytes_ok,
            json!({"observed": res.bytes, "expected": exp["bytes"]}),
        );

        let semantic_ok = to_value(&res.semantic.basis) == exp["semantic"]["basis"]
            && to_value(&res.semantic.verdict) == exp["semantic"]["verdict"]
            && res.semantic.coverage == CoverageState::Complete;
        c.check(
            &format!("review_{request_id}_semantic_match_json"),
            semantic_ok,
            json!({"observed": res.semantic, "expected": exp["semantic"]}),
        );

        let coverage_ok = to_value(&res.coverage.state) == exp["coverage"]
            && res.coverage.state == CoverageState::Complete
            && res.coverage.bytes == CoverageState::Complete
            && res.coverage.semantic == CoverageState::Complete
            && res.coverage.reason.is_none();
        c.check(
            &format!("review_{request_id}_coverage_complete"),
            coverage_ok,
            json!({"observed": res.coverage, "expected": exp["coverage"]}),
        );

        let applicable_ok = to_value(&res.applicable) == exp["applicable"] && !res.applicable;
        c.check(
            &format!("review_{request_id}_applicable_matches_json"),
            applicable_ok,
            json!({"observed": res.applicable, "expected": exp["applicable"]}),
        );

        let state_ok = res.state == RunState::Completed
            && res.mode == fixture_mode
            && res.adapter_version.as_deref() == Some("csv-table/1")
            && json!(res.profile_id.clone()) == profile["id"]
            && json!(res.rule_revision.clone()) == profile["revision"]
            && res.metadata.is_none()
            && res.left.modified_unix_seconds == Some(fixture_mtime)
            && res.right.modified_unix_seconds == Some(fixture_mtime);
        c.check(
            &format!("review_{request_id}_state_adapter_profile"),
            state_ok,
            json!({
                "state": res.state,
                "adapter_version": res.adapter_version,
                "profile_id": res.profile_id,
                "rule_revision": res.rule_revision,
                "left_mtime": res.left.modified_unix_seconds,
                "right_mtime": res.right.modified_unix_seconds,
            }),
        );

        let exp_changes = exp["changes"].as_array().cloned().unwrap_or_default();
        let mut change_checks = Vec::new();
        let mut changes_ok = res.changes.len() == exp_changes.len();
        for (index, expected_change) in exp_changes.iter().enumerate() {
            let observed_change = res.changes.get(index);
            let observed_fields = observed_change.map(|ch| {
                json!({
                    "row_key": ch.row_key,
                    "column": ch.column,
                    "left_value": ch.left_value,
                    "right_value": ch.right_value,
                    "left_record": ch.left_record,
                    "right_record": ch.right_record,
                    "left_span": ch.left.as_ref().map(|loc| json!([loc.span.start, loc.span.end])),
                    "right_span": ch.right.as_ref().map(|loc| json!([loc.span.start, loc.span.end])),
                    "importance": ch.importance,
                })
            });
            let mut change_ok = observed_change.is_some();
            let mut field_results = serde_json::Map::new();
            if let Some(fields) = &observed_fields {
                for field in [
                    "row_key",
                    "column",
                    "left_value",
                    "right_value",
                    "left_record",
                    "right_record",
                    "left_span",
                    "right_span",
                    "importance",
                ] {
                    let field_ok = fields[field] == expected_change[field];
                    change_ok &= field_ok;
                    field_results.insert(field.to_string(), json!(field_ok));
                }
            }
            let shape_ok = observed_change.is_some_and(|ch| {
                ch.kind == ChangeKind::Changed
                    && ch.left.as_ref().is_some_and(|loc| loc.line.is_none())
                    && ch.right.as_ref().is_some_and(|loc| loc.line.is_none())
            });
            change_ok &= shape_ok;
            changes_ok &= change_ok;
            change_checks.push(json!({
                "index": index,
                "passed": change_ok,
                "shape_ok": shape_ok,
                "fields": Value::Object(field_results),
                "observed": observed_fields,
                "expected": expected_change,
            }));
        }
        let total_ok = res.total_changes == Some(exp_changes.len() as u64)
            && !res.changes_truncated
            && !res.has_more;
        c.check(
            &format!("review_{request_id}_changes_match_json"),
            changes_ok && total_ok,
            json!({
                "changes_ok": changes_ok,
                "total_ok": total_ok,
                "observed_count": res.changes.len(),
                "expected_count": exp_changes.len(),
                "per_change": change_checks,
            }),
        );

        let misc_ok =
            res.errors.is_empty() && res.type_fallbacks.is_empty() && res.fallback_reason.is_none();
        c.check(
            &format!("review_{request_id}_no_errors_or_fallbacks"),
            misc_ok,
            json!({
                "errors": res.errors,
                "type_fallbacks": res.type_fallbacks,
                "fallback_reason": res.fallback_reason,
            }),
        );
    }
}

// ---------------------------------------------------------------------------
// V07: additional CSV evidence cases
// ---------------------------------------------------------------------------

fn pairing_evidence(c: &mut Checks, cases: &mut Vec<Value>) {
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rhs = b"id,score\n2,20.06\n1,10.04\n";
    let req = csv_request("reversed-both-changed", lhs, rhs, review_rules());
    let res = record_case(
        c,
        cases,
        "reversed_order_both_changed",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "different", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [
                {"kind": "changed", "importance": "minor", "row_key": "1", "column": "score",
                 "left_value": "10.00", "right_value": "10.04",
                 "left_record": 1, "right_record": 2,
                 "left_span": [11, 16], "right_span": [19, 24]},
                {"kind": "changed", "importance": "major", "row_key": "2", "column": "score",
                 "left_value": "20.00", "right_value": "20.06",
                 "left_record": 2, "right_record": 1,
                 "left_span": [19, 24], "right_span": [11, 16]},
            ],
            "total_changes": 2,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    let key1 = res
        .changes
        .iter()
        .find(|ch| ch.row_key.as_deref() == Some("1"));
    let key2 = res
        .changes
        .iter()
        .find(|ch| ch.row_key.as_deref() == Some("2"));
    c.check(
        "reversed_order_pairs_both_rows_by_key",
        res.semantic.verdict == SemanticVerdict::Different
            && res.changes.len() == 2
            && res.total_changes == Some(2)
            && key1.is_some_and(|ch| {
                ch.importance == Importance::Minor
                    && ch.kind == ChangeKind::Changed
                    && ch.left_record == Some(1)
                    && ch.right_record == Some(2)
                    && ch.left_value.as_deref() == Some("10.00")
                    && ch.right_value.as_deref() == Some("10.04")
            })
            && key2.is_some_and(|ch| {
                ch.importance == Importance::Major
                    && ch.kind == ChangeKind::Changed
                    && ch.left_record == Some(2)
                    && ch.right_record == Some(1)
                    && ch.left_value.as_deref() == Some("20.00")
                    && ch.right_value.as_deref() == Some("20.06")
            }),
        json!({"semantic": res.semantic, "changes": res.changes}),
    );

    let rhs_same = b"id,score\n2,20.00\n1,10.00\n";
    let req = csv_request("reversed-no-change", lhs, rhs_same, review_rules());
    let res_same = record_case(
        c,
        cases,
        "reversed_order_no_value_changes",
        &req,
        lhs,
        rhs_same,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [],
            "total_changes": 0,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "reversed_order_no_changes_equivalent",
        res_same.bytes.verdict == BytesVerdict::Different
            && res_same.semantic.verdict == SemanticVerdict::Equivalent
            && res_same.semantic.basis == Basis::CsvCells
            && res_same.changes.is_empty()
            && res_same.total_changes == Some(0),
        json!({"bytes": res_same.bytes, "semantic": res_same.semantic, "changes": res_same.changes}),
    );

    // Ordered mode uses csv-score rule_revision "3".
    let ordered_rules = CsvRules {
        order: CsvRowOrder::Ordered,
        ..review_rules()
    };
    let ordered_profile = ProfileRef::new("csv-score", "3");
    let req = csv_request_with_profile(
        "ordered-reversed",
        lhs,
        rhs_same,
        ordered_rules,
        ordered_profile,
    );
    let res_ordered = record_case(
        c,
        cases,
        "ordered_reversed_rows_differ",
        &req,
        lhs,
        rhs_same,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "3",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "different", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [
                {"kind": "left_only", "importance": "major", "row_key": "1", "column": null,
                 "left_value": null, "right_value": null,
                 "left_record": 1, "right_record": null,
                 "left_span": [9, 16], "right_span": null},
                {"kind": "right_only", "importance": "major", "row_key": "1", "column": null,
                 "left_value": null, "right_value": null,
                 "left_record": null, "right_record": 2,
                 "left_span": null, "right_span": [17, 24]},
            ],
            "total_changes": 2,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "ordered_reversed_rows_not_equivalent",
        res_ordered.semantic.verdict == SemanticVerdict::Different
            && res_ordered.rule_revision == "3"
            && !res_ordered.changes.is_empty()
            && res_ordered
                .changes
                .iter()
                .any(|ch| ch.importance == Importance::Major || ch.kind != ChangeKind::Changed)
            && res_ordered.total_changes == Some(2),
        json!({"semantic": res_ordered.semantic, "changes": res_ordered.changes}),
    );
    let unordered = run(
        &csv_request("unordered-same-input", lhs, rhs_same, review_rules()),
        lhs,
        rhs_same,
    );
    c.check(
        "unordered_same_reversed_input_equivalent",
        unordered.semantic.verdict == SemanticVerdict::Equivalent && unordered.changes.is_empty(),
        json!({"semantic": unordered.semantic, "changes": unordered.changes}),
    );
}

fn duplicate_evidence(c: &mut Checks, cases: &mut Vec<Value>) {
    let check_reason = |res: &CompareResult| -> bool {
        res.state == RunState::Failed
            && res.semantic.verdict == SemanticVerdict::Unknown
            && res.semantic.basis == Basis::None
            && res.semantic.coverage == CoverageState::None
            && res.coverage.reason == Some(GapReason::AmbiguousKey)
            && res.bytes.basis == Basis::Bytewise
            && res.bytes.coverage == CoverageState::Complete
            && res.changes.is_empty()
            && res
                .errors
                .first()
                .is_some_and(|err| err.code == ErrorCode::AmbiguousKey)
    };

    // Both sides duplicate key "1".
    let lhs = b"id,score\n1,10.00\n1,10.02\n";
    let rhs = b"id,score\n1,10.00\n1,10.03\n";
    let req = csv_request("duplicate-both-sides", lhs, rhs, review_rules());
    let res = record_case(
        c,
        cases,
        "duplicate_keys_both_sides",
        &req,
        lhs,
        rhs,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "ambiguous_key"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "ambiguous_key",
                "side": null,
                "span": null,
                "limit": null,
                "message_contains": ["duplicate key pairing is ambiguous: key `1` (left_rows=2, right_rows=2)"],
            }],
            "type_fallbacks": [],
        }),
    );
    let message = res
        .errors
        .first()
        .map(|err| err.message.as_str())
        .unwrap_or("");
    c.check(
        "duplicate_keys_both_sides_ambiguous",
        check_reason(&res)
            && res.bytes.verdict == BytesVerdict::Different
            && message
                == "duplicate key pairing is ambiguous: key `1` (left_rows=2, right_rows=2)",
        json!({"state": res.state, "errors": res.errors, "coverage": res.coverage, "changes": res.changes}),
    );

    // Only the left side duplicates key "1".
    let lhs_one = b"id,score\n1,10.00\n1,10.01\n";
    let rhs_one = b"id,score\n1,10.00\n";
    let req = csv_request("duplicate-one-side", lhs_one, rhs_one, review_rules());
    let res = record_case(
        c,
        cases,
        "duplicate_keys_one_side",
        &req,
        lhs_one,
        rhs_one,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "ambiguous_key"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "ambiguous_key",
                "side": null,
                "span": null,
                "limit": null,
                "message_contains": ["duplicate key pairing is ambiguous: key `1` (left_rows=2, right_rows=1)"],
            }],
            "type_fallbacks": [],
        }),
    );
    let message = res
        .errors
        .first()
        .map(|err| err.message.as_str())
        .unwrap_or("");
    c.check(
        "duplicate_keys_one_side_ambiguous",
        check_reason(&res)
            && res.bytes.verdict == BytesVerdict::Different
            && message
                == "duplicate key pairing is ambiguous: key `1` (left_rows=2, right_rows=1)",
        json!({"state": res.state, "errors": res.errors, "coverage": res.coverage, "changes": res.changes}),
    );
}

fn span_evidence(c: &mut Checks, cases: &mut Vec<Value>) {
    // Quoted and escaped cells use the text-note profile csv-note rev "1".
    let lhs = b"id,note\n1,\"a,b\"\n2,\"x\"\"y\"\n";
    let rhs = b"id,note\n1,\"a,b\"\n2,\"x\"\"z\"\n";
    let req = note_request("quoted-escaped", lhs, rhs);
    let res = record_case(
        c,
        cases,
        "quoted_escaped_source_range",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-note",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "different", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "major", "row_key": "2", "column": "note",
                "left_value": "x\"y", "right_value": "x\"z",
                "left_record": 2, "right_record": 2,
                "left_span": [18, 24], "right_span": [18, 24],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    let change = res.changes.first();
    c.check(
        "quoted_escaped_cell_spans_and_values",
        res.semantic.verdict == SemanticVerdict::Different
            && res.profile_id == "csv-note"
            && res.rule_revision == "1"
            && res.changes.len() == 1
            && change.is_some_and(|ch| {
                ch.kind == ChangeKind::Changed
                    && ch.importance == Importance::Major
                    && ch.row_key.as_deref() == Some("2")
                    && ch.column.as_deref() == Some("note")
                    && ch.left_record == Some(2)
                    && ch.right_record == Some(2)
                    && ch.left_value.as_deref() == Some("x\"y")
                    && ch.right_value.as_deref() == Some("x\"z")
                    && ch.left.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(18, 24))
                    && ch.right.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(18, 24))
                    && ch.left.as_ref().is_some_and(|loc| loc.line.is_none())
                    && ch.right.as_ref().is_some_and(|loc| loc.line.is_none())
            })
            && &lhs[18..24] == b"\"x\"\"y\""
            && &rhs[18..24] == b"\"x\"\"z\"",
        json!({"changes": res.changes, "left_raw": String::from_utf8_lossy(&lhs[18..24]), "right_raw": String::from_utf8_lossy(&rhs[18..24])}),
    );

    // Multiline field: the source range covers the embedded LF and record 2
    // stays record 2 even though physical line numbers differ.
    let lhs = b"id,note\n1,\"line1\nline2\"\n2,plain\n";
    let rhs = b"id,note\n1,\"line1\nline2!\"\n2,plain\n";
    let req = note_request("multiline", lhs, rhs);
    let res = record_case(
        c,
        cases,
        "multiline_field_source_range",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-note",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "different", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "major", "row_key": "1", "column": "note",
                "left_value": "line1\nline2", "right_value": "line1\nline2!",
                "left_record": 1, "right_record": 1,
                "left_span": [10, 23], "right_span": [10, 24],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    let change = res.changes.first();
    let left_raw_ok = change.is_some_and(|ch| {
        ch.left
            .as_ref()
            .is_some_and(|loc| lhs[loc.span.start as usize..loc.span.end as usize].contains(&b'\n'))
    });
    let right_raw_ok = change.is_some_and(|ch| {
        ch.right
            .as_ref()
            .is_some_and(|loc| rhs[loc.span.start as usize..loc.span.end as usize].contains(&b'\n'))
    });
    c.check(
        "multiline_field_spans_cover_embedded_lf",
        res.semantic.verdict == SemanticVerdict::Different
            && res.profile_id == "csv-note"
            && res.rule_revision == "1"
            && res.changes.len() == 1
            && change.is_some_and(|ch| {
                ch.kind == ChangeKind::Changed
                    && ch.importance == Importance::Major
                    && ch.row_key.as_deref() == Some("1")
                    && ch.column.as_deref() == Some("note")
                    && ch.left_record == Some(1)
                    && ch.right_record == Some(1)
                    && ch.left_value.as_deref() == Some("line1\nline2")
                    && ch.right_value.as_deref() == Some("line1\nline2!")
                    && ch.left.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(10, 23))
                    && ch.right.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(10, 24))
                    && ch.left.as_ref().is_some_and(|loc| loc.line.is_none())
                    && ch.right.as_ref().is_some_and(|loc| loc.line.is_none())
            })
            && left_raw_ok
            && right_raw_ok,
        json!({
            "changes": res.changes,
            "left_raw": String::from_utf8_lossy(&lhs[10..23]),
            "right_raw": String::from_utf8_lossy(&rhs[10..24]),
            "left_raw_contains_lf": left_raw_ok,
            "right_raw_contains_lf": right_raw_ok,
        }),
    );

    // Quoted numeric cell: raw span includes quotes, value is the parsed cell.
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rhs = b"id,score\n1,\"10.04\"\n2,20.00\n";
    let req = csv_request("quoted-numeric", lhs, rhs, review_rules());
    let res = record_case(
        c,
        cases,
        "quoted_numeric_cell",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "minor", "row_key": "1", "column": "score",
                "left_value": "10.00", "right_value": "10.04",
                "left_record": 1, "right_record": 1,
                "left_span": [11, 16], "right_span": [11, 18],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    let change = res.changes.first();
    c.check(
        "quoted_numeric_span_includes_quotes",
        res.semantic.verdict == SemanticVerdict::Equivalent
            && res.changes.len() == 1
            && change.is_some_and(|ch| {
                ch.importance == Importance::Minor
                    && ch.right_value.as_deref() == Some("10.04")
                    && ch.right.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(11, 18))
            })
            && &rhs[11..18] == b"\"10.04\"",
        json!({"changes": res.changes, "right_raw": String::from_utf8_lossy(&rhs[11..18])}),
    );

    // CRLF vs LF line terminators are not cell content.
    let lhs = b"id,score\r\n1,10.00\r\n";
    let rhs = b"id,score\n1,10.00\n";
    let req = csv_request("crlf-vs-lf", lhs, rhs, review_rules());
    let res = record_case(
        c,
        cases,
        "crlf_vs_lf_equivalent",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [],
            "total_changes": 0,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "crlf_vs_lf_bytes_differ_semantic_equivalent",
        res.bytes.verdict == BytesVerdict::Different
            && res.semantic.verdict == SemanticVerdict::Equivalent
            && res.semantic.basis == Basis::CsvCells
            && res.changes.is_empty()
            && res.total_changes == Some(0),
        json!({"bytes": res.bytes, "semantic": res.semantic, "changes": res.changes}),
    );
}

fn tolerance_evidence(c: &mut Checks, cases: &mut Vec<Value>) {
    let lhs = b"id,score\n1,10.00\n2,20.00\n";

    // Tolerance 0.15 uses csv-score rule_revision "4": 10.15 is
    // Minor/Equivalent, 10.16 is Major/Different.
    let rules_015 = CsvRules::decimal_score("id", "score", "0.15");
    let profile_015 = ProfileRef::new("csv-score", "4");
    let rhs = b"id,score\n1,10.15\n2,20.00\n";
    let req = csv_request_with_profile(
        "tolerance-015-within",
        lhs,
        rhs,
        rules_015.clone(),
        profile_015.clone(),
    );
    let res = record_case(
        c,
        cases,
        "tolerance_0_15_within",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "4",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "minor", "row_key": "1", "column": "score",
                "left_value": "10.00", "right_value": "10.15",
                "left_record": 1, "right_record": 1,
                "left_span": [11, 16], "right_span": [11, 16],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "tolerance_0_15_boundary_inclusive",
        res.profile_id == "csv-score"
            && res.rule_revision == "4"
            && res.semantic.verdict == SemanticVerdict::Equivalent
            && res.changes.len() == 1
            && res.changes[0].importance == Importance::Minor
            && res.changes[0].right_value.as_deref() == Some("10.15"),
        json!({"profile_id": res.profile_id, "rule_revision": res.rule_revision, "semantic": res.semantic, "changes": res.changes}),
    );

    let rhs = b"id,score\n1,10.16\n2,20.00\n";
    let req = csv_request_with_profile("tolerance-015-outside", lhs, rhs, rules_015, profile_015);
    let res = record_case(
        c,
        cases,
        "tolerance_0_15_outside",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "4",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "different", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "major", "row_key": "1", "column": "score",
                "left_value": "10.00", "right_value": "10.16",
                "left_record": 1, "right_record": 1,
                "left_span": [11, 16], "right_span": [11, 16],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "tolerance_0_15_boundary_exceeded",
        res.profile_id == "csv-score"
            && res.rule_revision == "4"
            && res.semantic.verdict == SemanticVerdict::Different
            && res.changes.len() == 1
            && res.changes[0].importance == Importance::Major
            && res.changes[0].right_value.as_deref() == Some("10.16"),
        json!({"profile_id": res.profile_id, "rule_revision": res.rule_revision, "semantic": res.semantic, "changes": res.changes}),
    );

    // Tolerance 0.049 under rule_revision "2": 10.05 Major, 10.04 Minor.
    let rules_0049 = CsvRules::decimal_score("id", "score", "0.049");
    let profile_rev2 = ProfileRef::new("csv-score", "2");
    let rhs = b"id,score\n1,10.05\n2,20.00\n";
    let req = csv_request_with_profile(
        "tolerance-0049-outside",
        lhs,
        rhs,
        rules_0049.clone(),
        profile_rev2.clone(),
    );
    let res = record_case(
        c,
        cases,
        "tolerance_0_049_revision2_outside",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "2",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "different", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "major", "row_key": "1", "column": "score",
                "left_value": "10.00", "right_value": "10.05",
                "left_record": 1, "right_record": 1,
                "left_span": [11, 16], "right_span": [11, 16],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "tolerance_0_049_revision_2_10_05_major",
        res.profile_id == "csv-score"
            && res.rule_revision == "2"
            && res.semantic.verdict == SemanticVerdict::Different
            && res.changes.len() == 1
            && res.changes[0].importance == Importance::Major
            && res.changes[0].right_value.as_deref() == Some("10.05"),
        json!({"rule_revision": res.rule_revision, "semantic": res.semantic, "changes": res.changes}),
    );

    let rhs = b"id,score\n1,10.04\n2,20.00\n";
    let req = csv_request_with_profile("tolerance-0049-within", lhs, rhs, rules_0049, profile_rev2);
    let res = record_case(
        c,
        cases,
        "tolerance_0_049_revision2_within",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "2",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "minor", "row_key": "1", "column": "score",
                "left_value": "10.00", "right_value": "10.04",
                "left_record": 1, "right_record": 1,
                "left_span": [11, 16], "right_span": [11, 16],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "tolerance_0_049_revision_2_10_04_minor",
        res.profile_id == "csv-score"
            && res.rule_revision == "2"
            && res.semantic.verdict == SemanticVerdict::Equivalent
            && res.changes.len() == 1
            && res.changes[0].importance == Importance::Minor
            && res.changes[0].right_value.as_deref() == Some("10.04"),
        json!({"rule_revision": res.rule_revision, "semantic": res.semantic, "changes": res.changes}),
    );
}

fn type_fallback_evidence(c: &mut Checks, cases: &mut Vec<Value>) {
    let lhs = b"id,score\n1,abc\n2,20.00\n";
    let rhs = b"id,score\n1,abd\n2,20.00\n";
    let req = csv_request("type-fallback", lhs, rhs, review_rules());
    let res = record_case(
        c,
        cases,
        "type_fallback_records",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "different", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "major", "row_key": "1", "column": "score",
                "left_value": "abc", "right_value": "abd",
                "left_record": 1, "right_record": 1,
                "left_span": [11, 14], "right_span": [11, 14],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [
                {"side": "left", "record": 1, "column": "score", "value": "abc", "expected": "decimal"},
                {"side": "right", "record": 1, "column": "score", "value": "abd", "expected": "decimal"},
            ],
        }),
    );
    let expected = [
        TypeFallback {
            side: Side::Left,
            record: 1,
            column: "score".to_string(),
            value: "abc".to_string(),
            expected: "decimal".to_string(),
        },
        TypeFallback {
            side: Side::Right,
            record: 1,
            column: "score".to_string(),
            value: "abd".to_string(),
            expected: "decimal".to_string(),
        },
    ];
    let fallbacks_ok = res.type_fallbacks.len() == expected.len()
        && expected
            .iter()
            .all(|item| res.type_fallbacks.contains(item));
    c.check(
        "type_fallback_records_both_sides",
        res.semantic.verdict == SemanticVerdict::Different
            && res.changes.len() == 1
            && res.changes[0].importance == Importance::Major
            && fallbacks_ok,
        json!({"type_fallbacks": res.type_fallbacks, "changes": res.changes}),
    );

    let observed = to_value(&res);
    let expected_json = json!([
        {"side": "left", "record": 1, "column": "score", "value": "abc", "expected": "decimal"},
        {"side": "right", "record": 1, "column": "score", "value": "abd", "expected": "decimal"},
    ]);
    let observed_array = observed["type_fallbacks"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let expected_array = expected_json.as_array().cloned().unwrap_or_default();
    let observed_json_ok = observed_array.len() == 2
        && expected_array
            .iter()
            .all(|item| observed_array.contains(item));
    c.check(
        "type_fallback_observed_json_array",
        observed_json_ok,
        json!({"observed": observed["type_fallbacks"], "expected": expected_json}),
    );

    let observed_change = observed["changes"].get(0).cloned().unwrap_or(Value::Null);
    let observed_change_ok = observed_change["row_key"] == json!("1")
        && observed_change["column"] == json!("score")
        && observed_change["left_value"] == json!("abc")
        && observed_change["right_value"] == json!("abd")
        && observed_change["importance"] == json!("major");
    c.check(
        "type_fallback_observed_change_fields",
        observed_change_ok,
        json!({"observed_change": observed_change}),
    );
}

fn error_and_limit_evidence(c: &mut Checks, cases: &mut Vec<Value>) {
    // Invalid UTF-8 with byte fallback allowed (default).
    let left = b"id,score\n1,10.00\n";
    let right: &[u8] = b"id,score\n1,10.0\xff\n";
    let req = csv_request("invalid-utf8-fallback-on", left, right, review_rules());
    let res = record_case(
        c,
        cases,
        "invalid_utf8_fallback_on",
        &req,
        left,
        right,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "decode_error"},
            "changes": [{
                "kind": "changed", "importance": "major",
                "row_key": null, "column": null,
                "left_value": null, "right_value": null,
                "left_record": null, "right_record": null,
                "left_span": [15, 16], "right_span": [15, 16],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": "decode_error",
            "errors": [{
                "code": "decode_error",
                "side": "right",
                "span": [15, 16],
                "limit": null,
                "message_contains": ["right input is not valid UTF-8 at byte offset 15"],
            }],
            "type_fallbacks": [],
        }),
    );
    let err_ok = res.errors.first().is_some_and(|err| {
        err.code == ErrorCode::DecodeError
            && err.side == Some(Side::Right)
            && err.span == Some(ByteSpan::new(15, 16))
    });
    c.check(
        "invalid_utf8_fallback_on_unknown_not_equivalent",
        res.state == RunState::Completed
            && res.bytes.verdict == BytesVerdict::Different
            && res.bytes.basis == Basis::Bytewise
            && res.bytes.coverage == CoverageState::Complete
            && res.semantic.verdict == SemanticVerdict::Unknown
            && res.semantic.basis == Basis::None
            && res.semantic.coverage == CoverageState::None
            && res.fallback_reason == Some(FallbackReason::DecodeError)
            && res.coverage.reason == Some(GapReason::DecodeError)
            && err_ok
            && res.semantic.verdict != SemanticVerdict::Equivalent,
        json!({
            "state": res.state,
            "bytes": res.bytes,
            "semantic": res.semantic,
            "fallback_reason": res.fallback_reason,
            "coverage": res.coverage,
            "errors": res.errors,
        }),
    );

    // Invalid UTF-8 with fallback disabled.
    let mut req_no = csv_request("invalid-utf8-fallback-off", left, right, review_rules());
    req_no.fallbacks.allow_byte_fallback_on_decode_error = false;
    let res_no = record_case(
        c,
        cases,
        "invalid_utf8_fallback_off",
        &req_no,
        left,
        right,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "decode_error"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "decode_error",
                "side": "right",
                "span": [15, 16],
                "limit": null,
                "message_contains": ["right input is not valid UTF-8 at byte offset 15"],
            }],
            "type_fallbacks": [],
        }),
    );
    let err_ok = res_no.errors.first().is_some_and(|err| {
        err.code == ErrorCode::DecodeError
            && err.side == Some(Side::Right)
            && err.span == Some(ByteSpan::new(15, 16))
    });
    c.check(
        "invalid_utf8_fallback_off_failed_bytes_retained",
        res_no.state == RunState::Failed
            && res_no.bytes.verdict == BytesVerdict::Different
            && res_no.bytes.basis == Basis::Bytewise
            && res_no.bytes.coverage == CoverageState::Complete
            && res_no.semantic.verdict == SemanticVerdict::Unknown
            && res_no.fallback_reason.is_none()
            && res_no.coverage.reason == Some(GapReason::DecodeError)
            && err_ok,
        json!({
            "state": res_no.state,
            "bytes": res_no.bytes,
            "semantic": res_no.semantic,
            "fallback_reason": res_no.fallback_reason,
            "coverage": res_no.coverage,
            "errors": res_no.errors,
        }),
    );

    // decode_item_bytes budget smaller than a data row.
    let lhs = b"k,v\n1,10.0000000000\n";
    let rhs = b"k,v\n1,10.0000000001\n";
    let mut req = csv_request(
        "decode-item-limit",
        lhs,
        rhs,
        CsvRules::decimal_score("k", "v", "0.05"),
    )
    .with_profile(ProfileRef::new("csv-decode-limit", "1"));
    req.limits.decode_item_bytes = 8;
    let res = record_case(
        c,
        cases,
        "limit_decode_item_bytes",
        &req,
        lhs,
        rhs,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-decode-limit",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "limit_exceeded"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "limit_exceeded",
                "side": "left",
                "span": [4, 19],
                "limit": "decode_item_bytes",
                "message_contains": ["left data row 1 is 15 bytes", "exceeding decode_item_bytes budget 8"],
            }],
            "type_fallbacks": [],
        }),
    );
    let err = res.errors.first();
    let err_ok = err.is_some_and(|err| {
        err.code == ErrorCode::LimitExceeded
            && err.limit == Some(LimitKind::DecodeItemBytes)
            && err.side == Some(Side::Left)
            && err.span == Some(ByteSpan::new(4, 19))
    });
    c.check(
        "limit_decode_item_bytes_failed_with_span",
        res.state == RunState::Failed
            && res.semantic.verdict == SemanticVerdict::Unknown
            && res.bytes.verdict == BytesVerdict::Different
            && res.coverage.reason == Some(GapReason::LimitExceeded)
            && err_ok
            && res.changes.is_empty(),
        json!({"state": res.state, "errors": res.errors, "coverage": res.coverage}),
    );
}

fn truncation_and_cancel_evidence(c: &mut Checks, cases: &mut Vec<Value>) {
    let lhs = b"id,score\n1,10.00\n2,20.00\n3,30.00\n";
    let rhs_major = b"id,score\n1,10.60\n2,20.70\n3,30.80\n";
    let mut req = csv_request("max-changes-major", lhs, rhs_major, review_rules());
    req.limits.max_changes = 1;
    let res = record_case(
        c,
        cases,
        "max_changes_truncation_major",
        &req,
        lhs,
        rhs_major,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "different", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "major", "row_key": "1", "column": "score",
                "left_value": "10.00", "right_value": "10.60",
                "left_record": 1, "right_record": 1,
                "left_span": [11, 16], "right_span": [11, 16],
            }],
            "total_changes": 3,
            "changes_truncated": true,
            "has_more": true,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "max_changes_truncates_but_keeps_major_verdict",
        res.state == RunState::Completed
            && res.semantic.verdict == SemanticVerdict::Different
            && res.changes.len() == 1
            && res.total_changes == Some(3)
            && res.changes_truncated
            && res.has_more,
        json!({
            "semantic": res.semantic,
            "changes_len": res.changes.len(),
            "total_changes": res.total_changes,
            "changes_truncated": res.changes_truncated,
            "has_more": res.has_more,
        }),
    );

    let rhs_minor = b"id,score\n1,10.04\n2,20.04\n3,30.04\n";
    let mut req_minor = csv_request("max-changes-minor", lhs, rhs_minor, review_rules());
    req_minor.limits.max_changes = 0;
    let res_minor = record_case(
        c,
        cases,
        "max_changes_truncation_minor_equivalent",
        &req_minor,
        lhs,
        rhs_minor,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [],
            "total_changes": 3,
            "changes_truncated": true,
            "has_more": true,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "max_changes_zero_minor_sample_still_equivalent",
        res_minor.state == RunState::Completed
            && res_minor.semantic.verdict == SemanticVerdict::Equivalent
            && res_minor.changes.is_empty()
            && res_minor.total_changes == Some(3)
            && res_minor.changes_truncated
            && res_minor.has_more,
        json!({
            "semantic": res_minor.semantic,
            "changes_len": res_minor.changes.len(),
            "total_changes": res_minor.total_changes,
            "changes_truncated": res_minor.changes_truncated,
            "has_more": res_minor.has_more,
        }),
    );

    // Pre-cancel.
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rhs = b"id,score\n2,20.00\n1,10.04\n";
    let req = csv_request("pre-cancel", lhs, rhs, review_rules());
    let flag = AtomicBool::new(true);
    let res = compare_pair(
        &req,
        CompareInputs {
            left: lhs,
            right: rhs,
        },
        &flag as &dyn Cancel,
    );
    let observed = to_value(&res);
    let expected = json!({
        "state": "cancelled",
        "mode": "semantic",
        "profile_id": "csv-score",
        "rule_revision": "1",
        "adapter_version": null,
        "applicable": false,
        "bytes": {"verdict": "unknown", "basis": "none", "coverage": "none"},
        "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
        "coverage": {"state": "none", "bytes": "none", "semantic": "none", "reason": "cancelled"},
        "changes": [],
        "total_changes": null,
        "changes_truncated": false,
        "has_more": false,
        "fallback_reason": null,
        "errors": [],
        "type_fallbacks": [],
    });
    let mismatches = verify_expected(&expected, &observed);
    c.check(
        "pre_cancel_expected_fields_match",
        mismatches.is_empty(),
        json!({"mismatches": mismatches, "expected": expected}),
    );
    c.check(
        "pre_cancel_validates",
        res.validate().is_ok(),
        json!({"err": res.validate().err()}),
    );
    c.check(
        "pre_cancel_cancelled_unknown",
        res.state == RunState::Cancelled
            && res.bytes.verdict == BytesVerdict::Unknown
            && res.bytes.basis == Basis::None
            && res.semantic.verdict == SemanticVerdict::Unknown
            && res.semantic.basis == Basis::None
            && res.coverage.reason == Some(GapReason::Cancelled)
            && res.errors.is_empty()
            && res.changes.is_empty(),
        json!({
            "state": res.state,
            "bytes": res.bytes,
            "semantic": res.semantic,
            "coverage": res.coverage,
            "errors": res.errors,
        }),
    );
    cases.push(json!({
        "name": "pre_cancel",
        "request": to_value(&req),
        "inputs": {
            "left": {"bytes": lhs.len(), "blake3": ContentRevision::of_bytes(lhs)},
            "right": {"bytes": rhs.len(), "blake3": ContentRevision::of_bytes(rhs)},
        },
        "expected": expected,
        "observed": observed,
    }));
}

fn header_binding_evidence(c: &mut Checks, cases: &mut Vec<Value>) {
    // Case variant `ID` on the right is an extra right-only column; left `id`
    // pairs with the exact right `id` column.
    let lhs = b"id,score\n1,10.00\n";
    let rhs = b"ID,id,score\nx,1,10.00\n";
    let req = csv_request("header-case-variant-extra", lhs, rhs, review_rules());
    let res = record_case(
        c,
        cases,
        "header_case_variant_extra_column",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "different", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "right_only", "importance": "major", "row_key": "1", "column": "ID",
                "left_value": null, "right_value": "x",
                "left_record": 1, "right_record": 1,
                "left_span": null, "right_span": [12, 13],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    let change = res.changes.first();
    c.check(
        "header_case_variant_pairs_exact_key_column",
        res.semantic.verdict == SemanticVerdict::Different
            && res.changes.len() == 1
            && change.is_some_and(|ch| {
                ch.kind == ChangeKind::RightOnly
                    && ch.importance == Importance::Major
                    && ch.row_key.as_deref() == Some("1")
                    && ch.column.as_deref() == Some("ID")
                    && ch.left.is_none()
                    && ch.left_value.is_none()
                    && ch.right_value.as_deref() == Some("x")
                    && ch.left_record == Some(1)
                    && ch.right_record == Some(1)
                    && ch.right.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(12, 13))
            }),
        json!({"changes": res.changes, "right_raw": String::from_utf8_lossy(&rhs[12..13])}),
    );

    // Exact `id` column on the left duplicates key "1"; `ID` is not the key.
    let lhs = b"ID,id,score\nx,1,10.00\ny,1,20.00\n";
    let rhs = b"id,score\n1,10.00\n";
    let req = csv_request("header-duplicate-key-exact", lhs, rhs, review_rules());
    let res = record_case(
        c,
        cases,
        "header_duplicate_key_exact_binding",
        &req,
        lhs,
        rhs,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "ambiguous_key"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "ambiguous_key",
                "side": null,
                "span": null,
                "limit": null,
                "message_contains": ["duplicate key pairing is ambiguous: key `1` (left_rows=2, right_rows=1)"],
            }],
            "type_fallbacks": [],
        }),
    );
    let message = res
        .errors
        .first()
        .map(|err| err.message.as_str())
        .unwrap_or("");
    c.check(
        "header_duplicate_key_exact_binding_ambiguous",
        res.state == RunState::Failed
            && res.semantic.verdict == SemanticVerdict::Unknown
            && res.changes.is_empty()
            && message == "duplicate key pairing is ambiguous: key `1` (left_rows=2, right_rows=1)",
        json!({"state": res.state, "errors": res.errors, "coverage": res.coverage}),
    );

    // Duplicate required header names are invalid rules.
    let rules = review_rules();
    let lhs = b"id,id,score\n1,2,10\n";
    let rhs = b"id,score\n1,10\n";
    let req = csv_request("dup-header-key-left", lhs, rhs, rules.clone());
    let res = record_case(
        c,
        cases,
        "duplicate_required_key_header_invalid_rule",
        &req,
        lhs,
        rhs,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "invalid_rule"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "invalid_rule",
                "side": null,
                "span": null,
                "limit": null,
                "message_contains": ["key column `id` appears 2 times in the left header"],
            }],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "duplicate_required_key_header_message",
        res.errors
            .first()
            .is_some_and(|err| err.message == "key column `id` appears 2 times in the left header"),
        json!({"errors": res.errors}),
    );

    let lhs = b"id,score\n1,10\n";
    let rhs = b"id,score,score\n1,10,10\n";
    let req = csv_request("dup-header-value-right", lhs, rhs, rules);
    let res = record_case(
        c,
        cases,
        "duplicate_required_value_header_invalid_rule",
        &req,
        lhs,
        rhs,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "invalid_rule"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "invalid_rule",
                "side": null,
                "span": null,
                "limit": null,
                "message_contains": ["value column `score` appears 2 times in the right header"],
            }],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "duplicate_required_value_header_message",
        res.errors.first().is_some_and(|err| {
            err.message == "value column `score` appears 2 times in the right header"
        }),
        json!({"errors": res.errors}),
    );

    // Swapped right header order `score,id` maps columns by exact name.
    let lhs = b"id,score\n1,10.00\n";
    let rhs = b"score,id\n10.04,1\n";
    let req = csv_request("swapped-header", lhs, rhs, review_rules());
    let res = record_case(
        c,
        cases,
        "swapped_header_order_maps_by_name",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "minor", "row_key": "1", "column": "score",
                "left_value": "10.00", "right_value": "10.04",
                "left_record": 1, "right_record": 1,
                "left_span": [11, 16], "right_span": [9, 14],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    let change = res.changes.first();
    c.check(
        "swapped_header_maps_key_and_value_columns",
        res.semantic.verdict == SemanticVerdict::Equivalent
            && res.changes.len() == 1
            && change.is_some_and(|ch| {
                ch.kind == ChangeKind::Changed
                    && ch.importance == Importance::Minor
                    && ch.row_key.as_deref() == Some("1")
                    && ch.column.as_deref() == Some("score")
                    && ch.left_value.as_deref() == Some("10.00")
                    && ch.right_value.as_deref() == Some("10.04")
                    && ch.left_record == Some(1)
                    && ch.right_record == Some(1)
                    && ch.left.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(11, 16))
                    && ch.right.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(9, 14))
            }),
        json!({"changes": res.changes}),
    );
}

fn unnamed_and_header_budget_evidence(c: &mut Checks, cases: &mut Vec<Value>) {
    // Identical ragged/trailing-delimiter inputs: unnamed columns pair by
    // unnamed order, so nothing becomes a spurious Major difference.
    let identical_cases: [(&str, &[u8]); 4] = [
        (
            "unnamed_trailing_delimiter_identical",
            b"id,score\n1,10.00,\n",
        ),
        (
            "unnamed_header_trailing_delimiter_identical",
            b"id,score,\n",
        ),
        ("unnamed_extra_cell_identical", b"id,score\n1,10.00,extra\n"),
        (
            "unnamed_ragged_identical",
            b"id,score\n1,10.00,\n2,20.00,extra\n",
        ),
    ];
    for (name, sample) in identical_cases {
        let req = csv_request(name, sample, sample, review_rules());
        let res = record_case(
            c,
            cases,
            name,
            &req,
            sample,
            sample,
            json!({
                "state": "completed",
                "mode": "semantic",
                "profile_id": "csv-score",
                "rule_revision": "1",
                "adapter_version": "csv-table/1",
                "applicable": false,
                "bytes": {"verdict": "same", "basis": "bytewise", "coverage": "complete"},
                "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
                "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
                "changes": [],
                "total_changes": 0,
                "changes_truncated": false,
                "has_more": false,
                "fallback_reason": null,
                "errors": [],
                "type_fallbacks": [],
            }),
        );
        c.check(
            &format!("{name}_equivalent_no_changes"),
            res.state == RunState::Completed
                && res.bytes.verdict == BytesVerdict::Same
                && res.semantic.verdict == SemanticVerdict::Equivalent
                && res.semantic.basis == Basis::CsvCells
                && res.semantic.coverage == CoverageState::Complete
                && res.changes.is_empty()
                && res.total_changes == Some(0)
                && res.type_fallbacks.is_empty(),
            json!({"semantic": res.semantic, "changes": res.changes, "type_fallbacks": res.type_fallbacks}),
        );
    }

    // Trailing delimiter with a score change: only the named score cell is
    // reported as Minor; the unnamed column produces no change.
    let lhs = b"id,score\n1,10.00,\n";
    let rhs = b"id,score\n1,10.04,\n";
    let req = csv_request("unnamed-trailing-diff", lhs, rhs, review_rules());
    let res = record_case(
        c,
        cases,
        "unnamed_trailing_delimiter_minor_score",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "minor", "row_key": "1", "column": "score",
                "left_value": "10.00", "right_value": "10.04",
                "left_record": 1, "right_record": 1,
                "left_span": [11, 16], "right_span": [11, 16],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "unnamed_trailing_delimiter_only_minor_score_change",
        res.semantic.verdict == SemanticVerdict::Equivalent
            && res.changes.len() == 1
            && res.changes[0].importance == Importance::Minor
            && res.changes[0].column.as_deref() == Some("score")
            && res.changes[0].row_key.as_deref() == Some("1")
            && res.changes[0].left.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(11, 16))
            && res.changes[0].right.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(11, 16))
            && res.errors.is_empty()
            && res.type_fallbacks.is_empty(),
        json!({"semantic": res.semantic, "changes": res.changes, "errors": res.errors}),
    );

    // Header trailing delimiter with a score change.
    let lhs = b"id,score,\n1,10.00,\n";
    let rhs = b"id,score,\n1,10.04,\n";
    let req = csv_request("header-trailing-diff", lhs, rhs, review_rules());
    let res = record_case(
        c,
        cases,
        "unnamed_header_trailing_delimiter_minor_score",
        &req,
        lhs,
        rhs,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [{
                "kind": "changed", "importance": "minor", "row_key": "1", "column": "score",
                "left_value": "10.00", "right_value": "10.04",
                "left_record": 1, "right_record": 1,
                "left_span": [12, 17], "right_span": [12, 17],
            }],
            "total_changes": 1,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "unnamed_header_trailing_delimiter_only_minor_score_change",
        res.semantic.verdict == SemanticVerdict::Equivalent
            && res.changes.len() == 1
            && res.changes[0].importance == Importance::Minor
            && res.changes[0].column.as_deref() == Some("score")
            && res.changes[0].left.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(12, 17))
            && res.changes[0].right.as_ref().map(|loc| loc.span) == Some(ByteSpan::new(12, 17))
            && res.errors.is_empty()
            && res.type_fallbacks.is_empty(),
        json!({"semantic": res.semantic, "changes": res.changes, "errors": res.errors}),
    );

    // Header decode budget: header row content "id,note" is 7 bytes; budget 0
    // fails on the left header before data rows.
    let lhs = b"id,note\n";
    let rhs = b"id,note\n";
    let mut req = note_request("header-budget-zero", lhs, rhs);
    req.limits.decode_item_bytes = 0;
    let res = record_case(
        c,
        cases,
        "header_decode_budget_zero",
        &req,
        lhs,
        rhs,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-note",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "same", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "limit_exceeded"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "limit_exceeded",
                "side": "left",
                "span": [0, 7],
                "limit": "decode_item_bytes",
                "message_contains": ["left header row is 7 bytes, exceeding decode_item_bytes budget 0"],
            }],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "header_decode_budget_zero_failed",
        res.state == RunState::Failed
            && res.semantic.verdict == SemanticVerdict::Unknown
            && res.coverage.reason == Some(GapReason::LimitExceeded)
            && res.errors.first().is_some_and(|err| {
                err.code == ErrorCode::LimitExceeded
                    && err.limit == Some(LimitKind::DecodeItemBytes)
                    && err.side == Some(Side::Left)
                    && err.span == Some(ByteSpan::new(0, 7))
                    && err.message
                        == "left header row is 7 bytes, exceeding decode_item_bytes budget 0"
            }),
        json!({"state": res.state, "errors": res.errors, "coverage": res.coverage}),
    );

    // Different inputs still fail on the left header first; bytes differ.
    let lhs = b"id,note\n";
    let rhs = b"id,note\n1,x\n";
    let mut req = note_request("header-budget-zero-diff", lhs, rhs);
    req.limits.decode_item_bytes = 0;
    let res = record_case(
        c,
        cases,
        "header_decode_budget_zero_bytes_differ",
        &req,
        lhs,
        rhs,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-note",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "limit_exceeded"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "limit_exceeded",
                "side": "left",
                "span": [0, 7],
                "limit": "decode_item_bytes",
                "message_contains": ["left header row is 7 bytes, exceeding decode_item_bytes budget 0"],
            }],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "header_decode_budget_zero_bytes_differ_left_first",
        res.state == RunState::Failed
            && res.bytes.verdict == BytesVerdict::Different
            && res.errors.first().is_some_and(|err| {
                err.span == Some(ByteSpan::new(0, 7)) && err.side == Some(Side::Left)
            }),
        json!({"bytes": res.bytes, "errors": res.errors}),
    );

    // Header content "id,score,xxxxxxxx" is 17 bytes; budget 8 fails on it.
    let lhs = b"id,score,xxxxxxxx\n1,10.00,x\n";
    let rhs = b"id,score,xxxxxxxx\n1,10.04,x\n";
    let mut req = csv_request("header-budget-eight", lhs, rhs, review_rules());
    req.limits.decode_item_bytes = 8;
    let res = record_case(
        c,
        cases,
        "header_decode_budget_eight",
        &req,
        lhs,
        rhs,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "different", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "limit_exceeded"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "limit_exceeded",
                "side": "left",
                "span": [0, 17],
                "limit": "decode_item_bytes",
                "message_contains": ["left header row is 17 bytes, exceeding decode_item_bytes budget 8"],
            }],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "header_decode_budget_eight_header_span",
        res.state == RunState::Failed
            && res.semantic.verdict == SemanticVerdict::Unknown
            && res.errors.first().is_some_and(|err| {
                err.code == ErrorCode::LimitExceeded
                    && err.limit == Some(LimitKind::DecodeItemBytes)
                    && err.side == Some(Side::Left)
                    && err.span == Some(ByteSpan::new(0, 17))
                    && err.message
                        == "left header row is 17 bytes, exceeding decode_item_bytes budget 8"
            }),
        json!({"state": res.state, "errors": res.errors, "coverage": res.coverage}),
    );

    // Header length exactly equal to the budget passes; the row budget applies.
    let fits = b"id,score\n1,123456\n";
    let mut req = csv_request("header-budget-exact-fit", fits, fits, review_rules());
    req.limits.decode_item_bytes = 8;
    let res = record_case(
        c,
        cases,
        "header_decode_budget_exact_fit",
        &req,
        fits,
        fits,
        json!({
            "state": "completed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": "csv-table/1",
            "applicable": false,
            "bytes": {"verdict": "same", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "equivalent", "basis": "csv_cells", "coverage": "complete"},
            "coverage": {"state": "complete", "bytes": "complete", "semantic": "complete", "reason": null},
            "changes": [],
            "total_changes": 0,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "header_decode_budget_exact_fit_completed",
        res.state == RunState::Completed
            && res.semantic.verdict == SemanticVerdict::Equivalent
            && res.changes.is_empty()
            && res.errors.is_empty(),
        json!({"state": res.state, "semantic": res.semantic, "errors": res.errors}),
    );

    let row_over = b"id,score\n1,1234567\n";
    let mut req = csv_request(
        "header-budget-row-exceeded",
        row_over,
        row_over,
        review_rules(),
    );
    req.limits.decode_item_bytes = 8;
    let res = record_case(
        c,
        cases,
        "header_decode_budget_row_exceeded",
        &req,
        row_over,
        row_over,
        json!({
            "state": "failed",
            "mode": "semantic",
            "profile_id": "csv-score",
            "rule_revision": "1",
            "adapter_version": null,
            "applicable": false,
            "bytes": {"verdict": "same", "basis": "bytewise", "coverage": "complete"},
            "semantic": {"verdict": "unknown", "basis": "none", "coverage": "none"},
            "coverage": {"state": "partial", "bytes": "complete", "semantic": "none", "reason": "limit_exceeded"},
            "changes": [],
            "total_changes": null,
            "changes_truncated": false,
            "has_more": false,
            "fallback_reason": null,
            "errors": [{
                "code": "limit_exceeded",
                "side": "left",
                "span": [9, 18],
                "limit": "decode_item_bytes",
                "message_contains": ["left data row 1 is 9 bytes, exceeding decode_item_bytes budget 8"],
            }],
            "type_fallbacks": [],
        }),
    );
    c.check(
        "header_decode_budget_row_exceeded_data_span",
        res.state == RunState::Failed
            && res.errors.first().is_some_and(|err| {
                err.code == ErrorCode::LimitExceeded
                    && err.limit == Some(LimitKind::DecodeItemBytes)
                    && err.side == Some(Side::Left)
                    && err.span == Some(ByteSpan::new(9, 18))
                    && err.message
                        == "left data row 1 is 9 bytes, exceeding decode_item_bytes budget 8"
            }),
        json!({"state": res.state, "errors": res.errors, "coverage": res.coverage}),
    );
}

fn main() {
    let run_id = run_id();
    let mut c = Checks::default();
    let mut cases: Vec<Value> = Vec::new();

    review_evidence(&mut c, &mut cases);
    pairing_evidence(&mut c, &mut cases);
    duplicate_evidence(&mut c, &mut cases);
    span_evidence(&mut c, &mut cases);
    tolerance_evidence(&mut c, &mut cases);
    type_fallback_evidence(&mut c, &mut cases);
    error_and_limit_evidence(&mut c, &mut cases);
    truncation_and_cancel_evidence(&mut c, &mut cases);
    header_binding_evidence(&mut c, &mut cases);
    unnamed_and_header_budget_evidence(&mut c, &mut cases);

    let (assertions, ok) = c.take();
    let document = json!({
        "header": header("diff-engine.g1.3.csv/v1", &run_id),
        "gate": "G1.3",
        "run_id": run_id,
        "task": "T07",
        "case_id": "V07",
        "cases": cases,
        "assertions": assertions,
        "all_assertions_passed": ok,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&document).expect("serialize evidence document")
    );
    if !ok {
        std::process::exit(1);
    }
}
