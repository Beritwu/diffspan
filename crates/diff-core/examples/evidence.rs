//! Generates structured acceptance evidence for G1.1/G1.2 (V04, V05, V06).
//!
//! Usage:
//!   cargo run --locked --offline -p diff-core --example evidence -- contract
//!   cargo run --locked --offline -p diff-core --example evidence -- bytes
//!   cargo run --locked --offline -p diff-core --example evidence -- text
//!
//! Every case below calls the real public API and records the actual result.
//! If any assertion fails the example exits with status 1 after printing the
//! JSON document, so a failed run can never masquerade as passing evidence.

use diff_core::bytes::{compare_bytes, verify_exact_cancellable};
use diff_core::model::*;
use diff_core::text::{self, TextFailure};
use diff_core::{compare_pair, Cancel, CompareInputs};
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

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

fn text_request(id: &str, lhs: &[u8], rhs: &[u8], rules: TextRules) -> CompareRequest {
    let left = SourceInput::new("left.txt").with_metadata(lhs.len() as u64, Some(1_700_000_000));
    let right = SourceInput::new("right.txt").with_metadata(rhs.len() as u64, Some(1_700_000_000));
    CompareRequest::new(id, id, CompareMode::Semantic, left, right).with_text_rules(rules)
}

fn exact_request(id: &str, lhs: &[u8], rhs: &[u8]) -> CompareRequest {
    let left = SourceInput::new("left.bin").with_metadata(lhs.len() as u64, Some(1_700_000_000));
    let right = SourceInput::new("right.bin").with_metadata(rhs.len() as u64, Some(1_700_000_000));
    CompareRequest::new(id, id, CompareMode::Exact, left, right)
}

fn pseudo_random(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push((state >> 24) as u8);
    }
    out
}

/// Rebuild the right side from the left side plus located changes.
fn reconstruct_right(left: &[u8], right: &[u8], changes: &[Change]) -> Result<Vec<u8>, String> {
    // Omitted same-runs advance both sides by the same length, so the gap
    // before each change is derived from whichever side the change names.
    let mut out = Vec::new();
    let mut left_cursor: usize = 0;
    let mut right_cursor: usize = 0;
    for change in changes {
        let next_left = change.left.as_ref().map(|l| l.span.start as usize);
        let next_right = change.right.as_ref().map(|r| r.span.start as usize);
        let gap = match (next_left, next_right) {
            (Some(ls), Some(rs)) => {
                if ls - left_cursor != rs - right_cursor {
                    return Err(format!(
                        "asymmetric same-gap before change: left {} right {}",
                        ls - left_cursor,
                        rs - right_cursor
                    ));
                }
                ls - left_cursor
            }
            (Some(ls), None) => ls - left_cursor,
            (None, Some(rs)) => rs - right_cursor,
            (None, None) => return Err("change without either side".to_string()),
        };
        if left_cursor + gap > left.len() {
            return Err("same-gap past left end".to_string());
        }
        out.extend_from_slice(&left[left_cursor..left_cursor + gap]);
        left_cursor += gap;
        right_cursor += gap;
        match (&change.left, &change.right) {
            (Some(l), Some(r)) => {
                let (ls, le) = (l.span.start as usize, l.span.end as usize);
                let (rs, re) = (r.span.start as usize, r.span.end as usize);
                if ls != left_cursor
                    || rs != right_cursor
                    || le < ls
                    || le > left.len()
                    || re < rs
                    || re > right.len()
                {
                    return Err(format!(
                        "invalid spans left={:?} right={:?}",
                        l.span, r.span
                    ));
                }
                out.extend_from_slice(&right[rs..re]);
                left_cursor = le;
                right_cursor = re;
            }
            (Some(l), None) => {
                let (ls, le) = (l.span.start as usize, l.span.end as usize);
                if ls != left_cursor || le < ls || le > left.len() {
                    return Err(format!("invalid left span {:?}", l.span));
                }
                left_cursor = le;
            }
            (None, Some(r)) => {
                let (rs, re) = (r.span.start as usize, r.span.end as usize);
                if rs != right_cursor || re < rs || re > right.len() {
                    return Err(format!("invalid right span {:?}", r.span));
                }
                out.extend_from_slice(&right[rs..re]);
                right_cursor = re;
            }
            (None, None) => return Err("change without either side".to_string()),
        }
    }
    if left_cursor > left.len() {
        return Err("left cursor past end".to_string());
    }
    out.extend_from_slice(&left[left_cursor..]);
    Ok(out)
}

fn changed_right_bytes(changes: &[Change]) -> u64 {
    changes
        .iter()
        .filter_map(|c| c.right.as_ref())
        .map(|l| l.span.len())
        .sum()
}

fn hot_spans(changes: &[Change], side: bool) -> Vec<Value> {
    changes
        .iter()
        .map(|c| {
            let loc = if side { &c.right } else { &c.left };
            json!({
                "kind": c.kind,
                "importance": c.importance,
                "left": c.left.as_ref().map(|l| json!({"span": l.span, "line": l.line})),
                "right": c.right.as_ref().map(|l| json!({"span": l.span, "line": l.line})),
                "present": loc.is_some(),
            })
        })
        .collect()
}

fn main() {
    let mode = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "contract".to_string());
    let (document, ok) = match mode.as_str() {
        "contract" => contract_evidence(),
        "bytes" => bytes_evidence(),
        "text" => text_evidence(),
        other => {
            eprintln!("unknown evidence mode: {other}");
            std::process::exit(2);
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&document).expect("serialize evidence document")
    );
    if !ok {
        std::process::exit(1);
    }
}

fn run_id() -> String {
    std::env::var("DIFF_ENGINE_RUN_ID").unwrap_or_else(|_| "r1-01".to_string())
}

fn header(kind: &str) -> Value {
    json!({
        "schema": kind,
        "generated_unix_seconds": now_secs(),
        "crate_version": env!("CARGO_PKG_VERSION"),
        "contract_schema_version": SCHEMA_VERSION,
    })
}

// ---------------------------------------------------------------------------
// V04: contract evidence (T04)
// ---------------------------------------------------------------------------

fn contract_evidence() -> (Value, bool) {
    let mut c = Checks::default();
    let mut cases: Vec<Value> = Vec::new();

    // 1. Request JSON round trip against a hand-written fixture.
    let fixture = r#"{
        "schema_version": "diff-engine/1",
        "request_id": "fixture-1",
        "scope": "notes.txt",
        "left": {"locator": "notes.txt", "size_bytes": 12, "modified_unix_seconds": 1700000000},
        "right": {"locator": "notes.txt", "size_bytes": 12, "modified_unix_seconds": 1700000000},
        "mode": "semantic",
        "profile": {"id": "text/default", "rule_revision": "1"},
        "rules": {"text": {"ignore_case": true, "ignore_line_endings": false, "replacements": [{"pattern": "x+", "replacement": "X"}], "algorithm": "myers"}},
        "options": {"include_changes": true},
        "limits": {"read_bytes": 1048576, "decode_item_bytes": 65536, "return_bytes": 65536, "max_changes": 100, "time_ms": 5000},
        "fallbacks": {"allow_byte_fallback_on_decode_error": true}
    }"#;
    let parsed: Result<CompareRequest, _> = serde_json::from_str(fixture);
    let parsed_ok = parsed.is_ok();
    match &parsed {
        Ok(req) => {
            c.check(
                "request_fixture_parses",
                true,
                json!({"request_id": req.request_id}),
            );
            c.check(
                "request_fixture_mode_semantic",
                req.mode == CompareMode::Semantic,
                json!({"mode": req.mode}),
            );
            c.check(
                "request_fixture_ignore_case",
                req.rules.text.ignore_case,
                json!({}),
            );
            c.check(
                "request_fixture_eol_strict",
                !req.rules.text.ignore_line_endings,
                json!({}),
            );
            c.check(
                "request_fixture_algorithm_myers",
                req.rules.text.algorithm == TextAlgorithm::Myers,
                json!({}),
            );
            c.check(
                "request_fixture_replacements",
                req.rules.text.replacements.len() == 1,
                json!({}),
            );
            let round = serde_json::to_value(req).unwrap_or(Value::Null);
            let back: Result<CompareRequest, _> = serde_json::from_value(round.clone());
            let rt_ok = matches!(&back, Ok(r) if *r == *req);
            c.check(
                "request_json_roundtrip_equal",
                rt_ok,
                json!({"equal": rt_ok, "roundtrip_fields": round.as_object().map(|o| o.len())}),
            );
            cases.push(json!({"name": "request_fixture", "request": to_value(req)}));
        }
        Err(err) => {
            c.check(
                "request_fixture_parses",
                false,
                json!({"error": err.to_string()}),
            );
        }
    }
    let _ = parsed_ok;

    // 2. Result JSON round trip from a real comparison.
    let rules_case = TextRules {
        ignore_case: true,
        ..TextRules::default()
    };
    let req = text_request("roundtrip", b"Foo\n", b"foo\n", rules_case);
    let res = run(&req, b"Foo\n", b"foo\n");
    c.check(
        "roundtrip_result_validates",
        res.validate().is_ok(),
        json!({"validate": res.validate().err()}),
    );
    let res_json = serde_json::to_string(&res).unwrap_or_default();
    let res_back: Result<CompareResult, _> = serde_json::from_str(&res_json);
    let roundtrip_ok = matches!(&res_back, Ok(r) if *r == res);
    c.check(
        "result_json_roundtrip_equal",
        roundtrip_ok,
        json!({"ok": roundtrip_ok}),
    );
    let res_value: Value = serde_json::from_str(&res_json).unwrap_or(Value::Null);
    c.check(
        "result_json_schema_version",
        res_value["schema_version"] == json!(SCHEMA_VERSION),
        json!({}),
    );
    c.check(
        "result_json_applicable_false",
        res_value["applicable"] == json!(false),
        json!({}),
    );
    c.check(
        "result_json_verdict_strings",
        res_value["bytes"]["verdict"] == json!("different")
            && res_value["semantic"]["verdict"] == json!("equivalent")
            && res_value["semantic"]["basis"] == json!("text_rules"),
        json!({"bytes": res_value["bytes"], "semantic": res_value["semantic"]}),
    );
    cases.push(json!({"name": "json_roundtrip_result", "result": res_value}));

    // 3. Quick: metadata match, content unread and unknown.
    let mut quick = CompareRequest::new(
        "quick-match",
        "quick.bin",
        CompareMode::Quick,
        SourceInput::new("a.bin").with_metadata(2, Some(1_700_000_000)),
        SourceInput::new("b.bin").with_metadata(2, Some(1_700_000_000)),
    );
    quick.options.include_changes = true;
    let qres = run(&quick, b"AB", b"AC");
    c.check(
        "quick_match_state_completed",
        qres.state == RunState::Completed,
        json!({"state": qres.state}),
    );
    c.check(
        "quick_match_metadata_match",
        qres.metadata.as_ref().map(|m| m.verdict) == Some(QuickVerdict::MetadataMatch),
        json!({"metadata": qres.metadata}),
    );
    c.check(
        "quick_match_bytes_unknown_metadata_basis",
        qres.bytes.verdict == BytesVerdict::Unknown
            && qres.bytes.basis == Basis::Metadata
            && qres.bytes.coverage == CoverageState::None,
        json!({"bytes": qres.bytes}),
    );
    c.check(
        "quick_match_not_promoted_to_same",
        qres.bytes.verdict != BytesVerdict::Same
            && qres.semantic.verdict == SemanticVerdict::Unknown,
        json!({"verdict": qres.bytes.verdict}),
    );
    c.check(
        "quick_match_coverage_none_quick_reason",
        qres.coverage.state == CoverageState::None
            && qres.coverage.reason == Some(GapReason::QuickMetadataOnly)
            && qres.coverage.checked_left.is_empty()
            && !qres.coverage.unchecked_left.is_empty(),
        json!({"coverage": qres.coverage}),
    );
    c.check(
        "quick_match_validates",
        qres.validate().is_ok(),
        json!({"err": qres.validate().err()}),
    );
    cases.push(json!({"name": "quick_metadata_match_unread_content", "result": to_value(&qres)}));

    let mut quick_diff = CompareRequest::new(
        "quick-diff",
        "quick.bin",
        CompareMode::Quick,
        SourceInput::new("a.bin").with_metadata(2, Some(1_700_000_000)),
        SourceInput::new("b.bin").with_metadata(3, Some(1_700_000_001)),
    );
    quick_diff.options.include_changes = false;
    let qdres = run(&quick_diff, b"AB", b"AC");
    c.check(
        "quick_diff_metadata_different",
        qdres.metadata.as_ref().map(|m| m.verdict) == Some(QuickVerdict::MetadataDifferent)
            && qdres.metadata.as_ref().map(|m| m.mtime_equal) == Some(Some(false))
            && qdres.bytes.verdict == BytesVerdict::Unknown,
        json!({"metadata": qdres.metadata, "bytes": qdres.bytes}),
    );
    c.check(
        "quick_diff_validates",
        qdres.validate().is_ok(),
        json!({"err": qdres.validate().err()}),
    );
    cases.push(json!({"name": "quick_metadata_different", "result": to_value(&qdres)}));

    // 3b. Quick with a zero wall-clock budget fails like every other mode.
    let mut quick_zero_time = CompareRequest::new(
        "quick-time-zero",
        "quick.bin",
        CompareMode::Quick,
        SourceInput::new("a.bin").with_metadata(2, Some(1_700_000_000)),
        SourceInput::new("b.bin").with_metadata(2, Some(1_700_000_000)),
    );
    quick_zero_time.limits.time_ms = 0;
    let qzres = run(&quick_zero_time, b"AB", b"AC");
    c.check(
        "quick_zero_time_fails",
        qzres.state == RunState::Failed
            && qzres
                .errors
                .iter()
                .any(|e| e.code == ErrorCode::LimitExceeded && e.limit == Some(LimitKind::Time))
            && qzres.validate().is_ok(),
        json!({"state": qzres.state, "errors": qzres.errors}),
    );
    cases.push(json!({"name": "quick_zero_time_budget", "result": to_value(&qzres)}));

    // 4. Bytes different, semantic equivalent; and bytes same.
    let eq_req = text_request(
        "bytes-diff-semantic-eq",
        b"Foo\n",
        b"foo\n",
        TextRules {
            ignore_case: true,
            ..TextRules::default()
        },
    );
    let eq_res = run(&eq_req, b"Foo\n", b"foo\n");
    c.check(
        "bytes_diff_semantic_equiv_verdicts",
        eq_res.bytes.verdict == BytesVerdict::Different
            && eq_res.bytes.basis == Basis::Bytewise
            && eq_res.bytes.coverage == CoverageState::Complete
            && eq_res.semantic.verdict == SemanticVerdict::Equivalent
            && eq_res.semantic.basis == Basis::TextRules
            && eq_res.semantic.coverage == CoverageState::Complete,
        json!({"bytes": eq_res.bytes, "semantic": eq_res.semantic}),
    );
    c.check(
        "bytes_diff_semantic_equiv_minor_changes",
        !eq_res.changes.is_empty()
            && eq_res
                .changes
                .iter()
                .all(|ch| ch.importance == Importance::Minor),
        json!({"changes": eq_res.changes}),
    );
    c.check(
        "bytes_diff_semantic_equiv_applicable_false",
        !eq_res.applicable,
        json!({}),
    );
    c.check(
        "bytes_diff_semantic_equiv_validates",
        eq_res.validate().is_ok(),
        json!({"err": eq_res.validate().err()}),
    );
    cases.push(json!({"name": "bytes_different_semantic_equivalent", "result": to_value(&eq_res)}));

    let same_req = text_request(
        "bytes-same-semantic-eq",
        b"same\n",
        b"same\n",
        TextRules::default(),
    );
    let same_res = run(&same_req, b"same\n", b"same\n");
    c.check(
        "bytes_same_semantic_equiv",
        same_res.bytes.verdict == BytesVerdict::Same
            && same_res.bytes.basis == Basis::Bytewise
            && same_res.semantic.verdict == SemanticVerdict::Equivalent
            && same_res.changes.is_empty(),
        json!({"bytes": same_res.bytes, "semantic": same_res.semantic, "changes": same_res.changes}),
    );
    c.check(
        "bytes_same_validates",
        same_res.validate().is_ok(),
        json!({"err": same_res.validate().err()}),
    );
    cases.push(json!({"name": "bytes_same_semantic_equivalent", "result": to_value(&same_res)}));

    // 5. Limit exceeded: read budget.
    let mut budget_req = exact_request("read-budget", b"0123456789", b"0123456789");
    budget_req.limits.read_bytes = 3;
    let budget_res = run(&budget_req, b"0123456789", b"0123456789");
    c.check(
        "limit_read_bytes_failed",
        budget_res.state == RunState::Failed
            && budget_res.errors.iter().any(|e| e.code == ErrorCode::LimitExceeded && e.limit == Some(LimitKind::ReadBytes))
            && budget_res.bytes.verdict == BytesVerdict::Unknown
            && budget_res.coverage.state == CoverageState::None
            && budget_res.coverage.reason == Some(GapReason::LimitExceeded),
        json!({"state": budget_res.state, "errors": budget_res.errors, "coverage": budget_res.coverage}),
    );
    c.check(
        "limit_read_bytes_validates",
        budget_res.validate().is_ok(),
        json!({"err": budget_res.validate().err()}),
    );
    cases.push(json!({"name": "limit_read_bytes_exceeded", "result": to_value(&budget_res)}));

    let mut decode_req = text_request("decode-limit", b"12345\n", b"12345\n", TextRules::default());
    decode_req.limits.decode_item_bytes = 4;
    let decode_res = run(&decode_req, b"12345\n", b"12345\n");
    c.check(
        "limit_decode_item_failed",
        decode_res.state == RunState::Failed
            && decode_res.errors.iter().any(|e| e.code == ErrorCode::LimitExceeded && e.limit == Some(LimitKind::DecodeItemBytes))
            && decode_res.bytes.verdict == BytesVerdict::Same
            && decode_res.semantic.verdict == SemanticVerdict::Unknown,
        json!({"state": decode_res.state, "errors": decode_res.errors, "bytes": decode_res.bytes, "semantic": decode_res.semantic}),
    );
    c.check(
        "limit_decode_item_validates",
        decode_res.validate().is_ok(),
        json!({"err": decode_res.validate().err()}),
    );
    cases.push(json!({"name": "limit_decode_item_exceeded", "result": to_value(&decode_res)}));

    let mut time_req = exact_request("time-zero", b"abc", b"abd");
    time_req.limits.time_ms = 0;
    let time_res = run(&time_req, b"abc", b"abd");
    c.check(
        "limit_time_zero_failed",
        time_res.state == RunState::Failed
            && time_res
                .errors
                .iter()
                .any(|e| e.code == ErrorCode::LimitExceeded && e.limit == Some(LimitKind::Time))
            && time_res.bytes.verdict == BytesVerdict::Unknown,
        json!({"state": time_res.state, "errors": time_res.errors}),
    );
    c.check(
        "limit_time_zero_validates",
        time_res.validate().is_ok(),
        json!({"err": time_res.validate().err()}),
    );
    cases.push(json!({"name": "limit_time_zero", "result": to_value(&time_res)}));

    // 6. Cancelled before start.
    let cancel_req = text_request(
        "cancel-pre",
        b"Foo\n",
        b"foo\n",
        TextRules {
            ignore_case: true,
            ..TextRules::default()
        },
    );
    let cancelled = AtomicBool::new(true);
    let cancel_res = compare_pair(
        &cancel_req,
        CompareInputs {
            left: b"Foo\n",
            right: b"foo\n",
        },
        &cancelled as &dyn Cancel,
    );
    c.check(
        "cancelled_state_distinct",
        cancel_res.state == RunState::Cancelled
            && cancel_res.bytes.verdict == BytesVerdict::Unknown
            && cancel_res.semantic.verdict == SemanticVerdict::Unknown
            && cancel_res.coverage.reason == Some(GapReason::Cancelled)
            && cancel_res.errors.is_empty(),
        json!({"state": cancel_res.state, "coverage": cancel_res.coverage}),
    );
    c.check(
        "cancelled_validates",
        cancel_res.validate().is_ok(),
        json!({"err": cancel_res.validate().err()}),
    );
    cases.push(json!({"name": "cancelled_pre_cancel", "result": to_value(&cancel_res)}));

    // 7. Stale: declared revision drift.
    let mut stale_req = exact_request("stale-rev", b"new", b"new");
    stale_req.left = stale_req
        .left
        .with_revision(ContentRevision::of_bytes(b"old"));
    let stale_res = run(&stale_req, b"new", b"new");
    c.check(
        "stale_revision_state",
        stale_res.state == RunState::Stale
            && stale_res.errors.iter().any(|e| e.code == ErrorCode::StaleRevision && e.side == Some(Side::Left))
            && stale_res.bytes.verdict == BytesVerdict::Unknown
            && stale_res.semantic.verdict == SemanticVerdict::Unknown
            && stale_res.coverage.state == CoverageState::None
            && stale_res.coverage.reason == Some(GapReason::StaleRevision),
        json!({"state": stale_res.state, "errors": stale_res.errors, "coverage": stale_res.coverage}),
    );
    c.check(
        "stale_revision_validates",
        stale_res.validate().is_ok(),
        json!({"err": stale_res.validate().err()}),
    );
    cases.push(json!({"name": "stale_revision_drift", "result": to_value(&stale_res)}));

    let mut stale_size_req = exact_request("stale-size", b"abcd", b"abcd");
    stale_size_req.right.size_bytes = Some(99);
    let stale_size_res = run(&stale_size_req, b"abcd", b"abcd");
    c.check(
        "stale_size_state",
        stale_size_res.state == RunState::Stale
            && stale_size_res
                .errors
                .iter()
                .any(|e| e.code == ErrorCode::StaleRevision && e.side == Some(Side::Right)),
        json!({"state": stale_size_res.state, "errors": stale_size_res.errors}),
    );
    c.check(
        "stale_size_validates",
        stale_size_res.validate().is_ok(),
        json!({"err": stale_size_res.validate().err()}),
    );
    cases.push(json!({"name": "stale_size_drift", "result": to_value(&stale_size_res)}));

    // 8. Unknown never promoted to same: FF vs FE decode failure.
    let ff_req = text_request("decode-ff-fe", &[0xFF], &[0xFE], TextRules::default());
    let ff_res = run(&ff_req, &[0xFF], &[0xFE]);
    c.check(
        "decode_error_semantic_unknown",
        ff_res.semantic.verdict == SemanticVerdict::Unknown
            && ff_res.semantic.verdict != SemanticVerdict::Equivalent
            && ff_res.bytes.verdict == BytesVerdict::Different
            && ff_res.fallback_reason == Some(FallbackReason::DecodeError)
            && ff_res.errors.iter().any(|e| e.code == ErrorCode::DecodeError),
        json!({"semantic": ff_res.semantic, "bytes": ff_res.bytes, "fallback": ff_res.fallback_reason, "errors": ff_res.errors}),
    );
    c.check(
        "decode_error_validates",
        ff_res.validate().is_ok(),
        json!({"err": ff_res.validate().err()}),
    );
    cases.push(
        json!({"name": "decode_error_ff_fe_unknown_not_equivalent", "result": to_value(&ff_res)}),
    );

    // 9. Invalid request validation.
    let mut bad_req = exact_request("bad-schema", b"a", b"b");
    bad_req.schema_version = "diff-engine/999".to_string();
    let bad_res = run(&bad_req, b"a", b"b");
    c.check(
        "invalid_request_fails",
        bad_res.state == RunState::Failed
            && bad_res
                .errors
                .iter()
                .any(|e| e.code == ErrorCode::InvalidRequest)
            && bad_res.bytes.verdict == BytesVerdict::Unknown
            && bad_res.validate().is_ok(),
        json!({"state": bad_res.state, "errors": bad_res.errors}),
    );
    cases.push(json!({"name": "invalid_request_schema", "result": to_value(&bad_res)}));

    // 10. Invalid results rejected by validate().
    let mut invalid_cases: Vec<Value> = Vec::new();
    let mut try_invalid = |name: &str, mutate: &dyn Fn(&mut CompareResult)| {
        let mut candidate = eq_res.clone();
        mutate(&mut candidate);
        let err = candidate.validate().err();
        c.check(
            &format!("validate_rejects_{name}"),
            err.is_some(),
            json!({"error": err.clone()}),
        );
        invalid_cases.push(json!({"name": name, "validate_error": err}));
    };
    try_invalid("bytes_same_metadata_basis", &|r| {
        r.bytes.verdict = BytesVerdict::Same;
        r.bytes.basis = Basis::Metadata;
    });
    try_invalid("bytes_same_partial_coverage", &|r| {
        r.bytes.verdict = BytesVerdict::Same;
        r.bytes.coverage = CoverageState::Partial;
    });
    try_invalid("semantic_equivalent_metadata_basis", &|r| {
        r.semantic.basis = Basis::Metadata;
    });
    try_invalid("applicable_true", &|r| {
        r.applicable = true;
    });
    try_invalid("metadata_match_with_bytes_same", &|r| {
        r.metadata = Some(MetadataCheck {
            verdict: QuickVerdict::MetadataMatch,
            size_equal: true,
            mtime_equal: Some(true),
        });
        r.bytes.verdict = BytesVerdict::Same;
    });
    try_invalid("truncated_without_has_more", &|r| {
        r.changes_truncated = true;
        r.has_more = false;
    });
    try_invalid("cancelled_with_bytes_different", &|r| {
        r.state = RunState::Cancelled;
    });
    try_invalid("failed_with_semantic_equivalent", &|r| {
        r.state = RunState::Failed;
    });
    try_invalid("exact_with_semantic_verdict", &|r| {
        r.mode = CompareMode::Exact;
        r.coverage.state = CoverageState::Partial;
    });
    try_invalid("quick_with_semantic_verdict", &|r| {
        r.mode = CompareMode::Quick;
        r.bytes = LayerResult {
            verdict: BytesVerdict::Unknown,
            basis: Basis::Metadata,
            coverage: CoverageState::None,
        };
        r.semantic.basis = Basis::Metadata;
        r.metadata = Some(MetadataCheck {
            verdict: QuickVerdict::MetadataMatch,
            size_equal: true,
            mtime_equal: Some(true),
        });
        r.coverage.bytes = CoverageState::None;
        r.coverage.state = CoverageState::Complete;
    });
    try_invalid("coverage_layer_mismatch", &|r| {
        r.coverage.semantic = CoverageState::Partial;
    });
    try_invalid("completed_coverage_state_mismatch", &|r| {
        r.semantic = LayerResult {
            verdict: SemanticVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        };
        r.coverage.semantic = CoverageState::None;
        r.coverage.state = CoverageState::Complete;
    });
    try_invalid("total_changes_smaller_than_changes", &|r| {
        r.total_changes = Some(0);
    });

    // 11. Error code JSON strings are distinct and snake_case.
    let codes = [
        ErrorCode::UnsupportedFormat,
        ErrorCode::DecodeError,
        ErrorCode::AmbiguousKey,
        ErrorCode::LimitExceeded,
        ErrorCode::ReadError,
        ErrorCode::StaleRevision,
        ErrorCode::InvalidCursor,
    ];
    let code_strings: Vec<String> = codes
        .iter()
        .map(|code| serde_json::to_string(code).unwrap_or_default())
        .collect();
    let unique: std::collections::BTreeSet<&String> = code_strings.iter().collect();
    c.check(
        "error_codes_distinct_snake_case",
        unique.len() == codes.len()
            && code_strings.iter().all(|s| {
                s.chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch == '_' || ch == '"')
            }),
        json!({"codes": code_strings}),
    );

    // 12. Unknown and same serialize differently.
    let unknown_json = serde_json::to_string(&BytesVerdict::Unknown).unwrap_or_default();
    let same_json = serde_json::to_string(&BytesVerdict::Same).unwrap_or_default();
    c.check(
        "unknown_vs_same_json_distinct",
        unknown_json == "\"unknown\"" && same_json == "\"same\"" && unknown_json != same_json,
        json!({"unknown": unknown_json, "same": same_json}),
    );

    let (assertions, ok) = c.take();
    let document = json!({
        "header": header("diff-engine.g1.1.contract/v1"),
        "gate": "G1.1",
        "run_id": run_id(),
        "task": "T04",
        "case_id": "V04",
        "cases": cases,
        "invalid_result_mutations": invalid_cases,
        "assertions": assertions,
        "all_assertions_passed": ok,
    });
    (document, ok)
}

// ---------------------------------------------------------------------------
// V05: bytes evidence (T05)
// ---------------------------------------------------------------------------

fn bytes_evidence() -> (Value, bool) {
    let mut c = Checks::default();
    let mut cases: Vec<Value> = Vec::new();
    let cancel_false = AtomicBool::new(false);
    let never = &cancel_false as &dyn Cancel;

    let mut record = |name: &str,
                      left: &[u8],
                      right: &[u8],
                      request: &CompareRequest,
                      c: &mut Checks|
     -> CompareResult {
        let result = run(request, left, right);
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
        cases.push(json!({
            "name": name,
            "left_bytes": left.len(),
            "right_bytes": right.len(),
            "left_revision": ContentRevision::of_bytes(left),
            "right_revision": ContentRevision::of_bytes(right),
            "changes_count": result.changes.len(),
            "total_changes": result.total_changes,
            "changes_truncated": result.changes_truncated,
            "has_more": result.has_more,
            "change_spans": hot_spans(&result.changes, true),
            "result": to_value(&result),
        }));
        result
    };

    // AB vs AC
    let ab = b"AB".to_vec();
    let ac = b"AC".to_vec();
    let res = record(
        "ab_vs_ac",
        &ab,
        &ac,
        &exact_request("ab-ac", &ab, &ac),
        &mut c,
    );
    let rebuilt = reconstruct_right(&ab, &ac, &res.changes);
    c.check(
        "ab_vs_ac_verdict_different",
        res.bytes.verdict == BytesVerdict::Different,
        json!({"verdict": res.bytes.verdict}),
    );
    c.check(
        "ab_vs_ac_single_changed_byte",
        res.changes.len() == 1
            && res.changes[0].kind == ChangeKind::Changed
            && res.changes[0].left.as_ref().map(|l| l.span) == Some(ByteSpan::new(1, 2))
            && res.changes[0].right.as_ref().map(|l| l.span) == Some(ByteSpan::new(1, 2)),
        json!({"changes": res.changes}),
    );
    c.check(
        "ab_vs_ac_reconstruct",
        rebuilt.as_deref() == Ok(ac.as_slice()),
        json!({"rebuilt_ok": rebuilt.as_deref() == Ok(ac.as_slice()), "err": rebuilt.err()}),
    );

    // identical
    let same = b"identical bytes 0123456789".to_vec();
    let res = record(
        "identical",
        &same,
        &same,
        &exact_request("identical", &same, &same),
        &mut c,
    );
    c.check(
        "identical_same_verdict",
        res.bytes.verdict == BytesVerdict::Same
            && res.bytes.basis == Basis::Bytewise
            && res.bytes.coverage == CoverageState::Complete
            && res.changes.is_empty(),
        json!({"bytes": res.bytes}),
    );

    // empty cases
    let res = record(
        "empty_empty",
        b"",
        b"",
        &exact_request("empty-empty", b"", b""),
        &mut c,
    );
    c.check(
        "empty_empty_same",
        res.bytes.verdict == BytesVerdict::Same && res.changes.is_empty(),
        json!({"bytes": res.bytes}),
    );
    let abc = b"abc".to_vec();
    let res = record(
        "empty_nonempty",
        b"",
        &abc,
        &exact_request("empty-nonempty", b"", &abc),
        &mut c,
    );
    c.check(
        "empty_nonempty_right_only",
        res.bytes.verdict == BytesVerdict::Different
            && res.changes.len() == 1
            && res.changes[0].kind == ChangeKind::RightOnly
            && res.changes[0].right.as_ref().map(|l| l.span) == Some(ByteSpan::new(0, 3)),
        json!({"changes": res.changes}),
    );
    c.check(
        "empty_nonempty_reconstruct",
        reconstruct_right(b"", &abc, &res.changes).as_deref() == Ok(abc.as_slice()),
        json!({}),
    );
    let res = record(
        "nonempty_empty",
        &abc,
        b"",
        &exact_request("nonempty-empty", &abc, b""),
        &mut c,
    );
    c.check(
        "nonempty_empty_left_only",
        res.bytes.verdict == BytesVerdict::Different
            && res.changes.len() == 1
            && res.changes[0].kind == ChangeKind::LeftOnly
            && res.changes[0].left.as_ref().map(|l| l.span) == Some(ByteSpan::new(0, 3)),
        json!({"changes": res.changes}),
    );
    c.check(
        "nonempty_empty_reconstruct",
        reconstruct_right(&abc, b"", &res.changes).as_deref() == Ok(&[][..]),
        json!({}),
    );

    // append only
    let hello = b"hello".to_vec();
    let hello_world = b"hello world".to_vec();
    let res = record(
        "append_end",
        &hello,
        &hello_world,
        &exact_request("append", &hello, &hello_world),
        &mut c,
    );
    c.check(
        "append_end_detected",
        res.bytes.verdict == BytesVerdict::Different
            && res
                .changes
                .iter()
                .all(|ch| ch.kind == ChangeKind::RightOnly)
            && res
                .changes
                .iter()
                .any(|ch| ch.right.as_ref().map(|l| l.span) == Some(ByteSpan::new(5, 11))),
        json!({"changes": res.changes}),
    );
    c.check(
        "append_end_reconstruct",
        reconstruct_right(&hello, &hello_world, &res.changes).as_deref()
            == Ok(hello_world.as_slice()),
        json!({}),
    );

    // insert 64 bytes in the middle
    let base = pseudo_random(4096, 0xC0FF_EE01);
    let mut inserted = base[..2048].to_vec();
    inserted.extend_from_slice(&[0xABu8; 64]);
    inserted.extend_from_slice(&base[2048..]);
    let res = record(
        "insert_64_middle",
        &base,
        &inserted,
        &exact_request("insert64", &base, &inserted),
        &mut c,
    );
    let rebuilt = reconstruct_right(&base, &inserted, &res.changes);
    let changed_right = changed_right_bytes(&res.changes);
    let covers_insert = res.changes.iter().any(|ch| {
        ch.right
            .as_ref()
            .is_some_and(|l| l.span.start <= 2048 && l.span.end >= 2112)
    });
    c.check(
        "insert_64_different",
        res.bytes.verdict == BytesVerdict::Different,
        json!({"verdict": res.bytes.verdict}),
    );
    c.check(
        "insert_64_reconstruct",
        rebuilt.as_deref() == Ok(inserted.as_slice()),
        json!({"err": rebuilt.err()}),
    );
    c.check(
        "insert_64_localized",
        (64..=4096).contains(&changed_right),
        json!({"changed_right_bytes": changed_right}),
    );
    c.check(
        "insert_64_covers_insertion",
        covers_insert,
        json!({"covers_insert": covers_insert}),
    );

    // large shift: 100-byte prefix on a 1 MiB input
    let big = pseudo_random(1 << 20, 0x5EED_1234);
    let mut shifted = vec![0xEEu8; 100];
    shifted.extend_from_slice(&big);
    let res = record(
        "large_shift_prefix_1mib",
        &big,
        &shifted,
        &exact_request("large-shift", &big, &shifted),
        &mut c,
    );
    let rebuilt = reconstruct_right(&big, &shifted, &res.changes);
    let changed_right = changed_right_bytes(&res.changes);
    c.check(
        "large_shift_different",
        res.bytes.verdict == BytesVerdict::Different,
        json!({"verdict": res.bytes.verdict}),
    );
    c.check(
        "large_shift_reconstruct",
        rebuilt.as_deref() == Ok(shifted.as_slice()),
        json!({"err": rebuilt.err()}),
    );
    c.check(
        "large_shift_localized",
        (100..=8192).contains(&changed_right),
        json!({"changed_right_bytes": changed_right}),
    );

    // large shift plus a tail edit
    let mut shifted_tail = vec![0xEEu8; 100];
    shifted_tail.extend_from_slice(&big[..big.len() - 16]);
    shifted_tail.extend_from_slice(&[0x55u8; 16]);
    let res = record(
        "large_shift_plus_tail_edit",
        &big,
        &shifted_tail,
        &exact_request("large-shift-tail", &big, &shifted_tail),
        &mut c,
    );
    let rebuilt = reconstruct_right(&big, &shifted_tail, &res.changes);
    let changed_right = changed_right_bytes(&res.changes);
    c.check(
        "large_shift_tail_different",
        res.bytes.verdict == BytesVerdict::Different,
        json!({}),
    );
    c.check(
        "large_shift_tail_reconstruct",
        rebuilt.as_deref() == Ok(shifted_tail.as_slice()),
        json!({"err": rebuilt.err()}),
    );
    c.check(
        "large_shift_tail_localized",
        changed_right <= 65536,
        json!({"changed_right_bytes": changed_right}),
    );

    // Periodic content with a prefix shift stays localized after prefix/suffix trim.
    let periodic: Vec<u8> = (0..(1usize << 20)).map(|i| (i % 251) as u8).collect();
    let mut periodic_right = pseudo_random(4096, 0x600D_F00D);
    periodic_right.extend_from_slice(&periodic);
    let res = record(
        "periodic_large_shift_prefix",
        &periodic,
        &periodic_right,
        &exact_request("periodic-shift", &periodic, &periodic_right),
        &mut c,
    );
    let rebuilt = reconstruct_right(&periodic, &periodic_right, &res.changes);
    let changed_right = changed_right_bytes(&res.changes);
    c.check(
        "periodic_shift_different",
        res.bytes.verdict == BytesVerdict::Different,
        json!({}),
    );
    c.check(
        "periodic_shift_reconstruct",
        rebuilt.as_deref() == Ok(periodic_right.as_slice()),
        json!({"err": rebuilt.err()}),
    );
    c.check(
        "periodic_shift_localized",
        (4096..=8192).contains(&changed_right),
        json!({"changed_right_bytes": changed_right}),
    );

    // scattered single-byte changes spread far apart so each lands in its own chunk
    let multi_left = pseudo_random(1 << 20, 0x0BAD_F00D);
    let mut multi_right = multi_left.clone();
    let offsets = [4096usize, 200_000, 400_000, 600_000, 800_000];
    for offset in offsets {
        multi_right[offset] ^= 0xFF;
    }
    let mut multi_req = exact_request("multi-change", &multi_left, &multi_right);
    let res = record(
        "multi_change_spread",
        &multi_left,
        &multi_right,
        &multi_req,
        &mut c,
    );
    let rebuilt = reconstruct_right(&multi_left, &multi_right, &res.changes);
    let total_multi = res.total_changes.unwrap_or(0);
    c.check(
        "multi_change_verdict",
        res.bytes.verdict == BytesVerdict::Different,
        json!({}),
    );
    c.check("multi_change_count", res.changes.len() == 5 && total_multi == 5,
        json!({"changes": res.changes.len(), "total": res.total_changes, "spans": hot_spans(&res.changes, false)}));
    c.check(
        "multi_change_all_localized",
        res.changes.iter().all(|ch| {
            ch.left.as_ref().is_some_and(|l| l.span.len() == 1)
                && ch.right.as_ref().is_some_and(|l| l.span.len() == 1)
        }),
        json!({"changes": res.changes}),
    );
    c.check(
        "multi_change_reconstruct",
        rebuilt.as_deref() == Ok(multi_right.as_slice()),
        json!({"err": rebuilt.err()}),
    );

    // truncation by max_changes
    multi_req.limits.max_changes = 2;
    let res = record(
        "truncated_max_changes_2",
        &multi_left,
        &multi_right,
        &multi_req,
        &mut c,
    );
    c.check("trunc_max_2_flags", res.changes.len() == 2 && res.total_changes == Some(total_multi) && total_multi > 2 && res.changes_truncated && res.has_more
        && res.state == RunState::Completed && res.bytes.verdict == BytesVerdict::Different, json!({"len": res.changes.len(), "total": res.total_changes, "truncated": res.changes_truncated, "has_more": res.has_more}));

    // truncation by return_bytes: allow exactly the first change's cost
    let first_cost = res
        .changes
        .first()
        .map(|ch| {
            ch.left.as_ref().map_or(0, |l| l.span.len())
                + ch.right.as_ref().map_or(0, |l| l.span.len())
        })
        .unwrap_or(2);
    let mut rb_req = exact_request("return-bytes", &multi_left, &multi_right);
    rb_req.limits.return_bytes = first_cost;
    let res = record(
        "truncated_return_bytes_first",
        &multi_left,
        &multi_right,
        &rb_req,
        &mut c,
    );
    c.check("trunc_return_bytes_flags", res.changes.len() == 1 && res.changes_truncated && res.has_more && res.total_changes == Some(total_multi),
        json!({"len": res.changes.len(), "budget": first_cost, "truncated": res.changes_truncated, "total": res.total_changes}));

    // max_changes zero = zero allowance
    let mut zero_req = exact_request("max-zero", &multi_left, &multi_right);
    zero_req.limits.max_changes = 0;
    let res = record(
        "truncated_max_changes_zero",
        &multi_left,
        &multi_right,
        &zero_req,
        &mut c,
    );
    c.check(
        "trunc_zero_flags",
        res.changes.is_empty()
            && res.changes_truncated
            && res.has_more
            && res.total_changes == Some(total_multi),
        json!({"len": res.changes.len(), "truncated": res.changes_truncated}),
    );

    // read budget
    let mut small_req = exact_request("read-budget", &multi_left, &multi_right);
    small_req.limits.read_bytes = 10;
    let res = record(
        "read_budget_exceeded",
        &multi_left,
        &multi_right,
        &small_req,
        &mut c,
    );
    c.check(
        "read_budget_failed",
        res.state == RunState::Failed
            && res.errors.iter().any(|e| {
                e.code == ErrorCode::LimitExceeded && e.limit == Some(LimitKind::ReadBytes)
            })
            && res.bytes.verdict == BytesVerdict::Unknown
            && res.coverage.reason == Some(GapReason::LimitExceeded),
        json!({"state": res.state, "errors": res.errors}),
    );

    // include_changes=false
    let mut no_changes_req = exact_request("no-changes", &ab, &ac);
    no_changes_req.options.include_changes = false;
    let res = record("include_changes_false", &ab, &ac, &no_changes_req, &mut c);
    c.check(
        "include_changes_false_flags",
        res.changes.is_empty()
            && !res.changes_truncated
            && !res.has_more
            && res.total_changes.is_none()
            && res.bytes.verdict == BytesVerdict::Different,
        json!({"changes": res.changes.len(), "total": res.total_changes}),
    );

    // pre-cancel paths
    let flag = AtomicBool::new(true);
    let v = verify_exact_cancellable(&ab, &ac, &flag as &dyn Cancel);
    let b = compare_bytes(&ab, &ac, &flag as &dyn Cancel);
    c.check(
        "pre_cancel_verify_exact",
        v.is_err(),
        json!({"cancelled": v.is_err()}),
    );
    c.check(
        "pre_cancel_compare_bytes",
        b.is_err(),
        json!({"cancelled": b.is_err()}),
    );
    let res = compare_pair(
        &exact_request("pre-cancel", &ab, &ac),
        CompareInputs {
            left: &ab,
            right: &ac,
        },
        &flag as &dyn Cancel,
    );
    c.check(
        "pre_cancel_engine_cancelled",
        res.state == RunState::Cancelled && res.validate().is_ok(),
        json!({"state": res.state}),
    );
    cases.push(json!({"name": "pre_cancel", "result": to_value(&res)}));

    // direct library outcomes for the core cases
    let direct = [
        (
            "ab_ac",
            verify_exact_cancellable(&ab, &ac, never).ok(),
            compare_bytes(&ab, &ac, never).ok(),
        ),
        (
            "same",
            verify_exact_cancellable(&same, &same, never).ok(),
            compare_bytes(&same, &same, never).ok(),
        ),
    ];
    for (name, verdict, cmp) in direct {
        c.check(
            &format!("direct_{name}_available"),
            verdict.is_some() && cmp.is_some(),
            json!({"name": name}),
        );
    }

    let (assertions, ok) = c.take();
    let document = json!({
        "header": header("diff-engine.g1.2.bytes/v1"),
        "gate": "G1.2",
        "run_id": run_id(),
        "task": "T05",
        "case_id": "V05",
        "cases": cases,
        "assertions": assertions,
        "all_assertions_passed": ok,
    });
    (document, ok)
}

// ---------------------------------------------------------------------------
// V06: text rules evidence (T06)
// ---------------------------------------------------------------------------

fn text_rules_with(configure: impl FnOnce(&mut TextRules)) -> TextRules {
    let mut rules = TextRules::default();
    configure(&mut rules);
    rules
}

fn text_case_checked(
    c: &mut Checks,
    name: &str,
    lhs: &[u8],
    rhs: &[u8],
    rules: TextRules,
) -> CompareResult {
    let req = text_request(name, lhs, rhs, rules);
    let res = run(&req, lhs, rhs);
    c.check(
        &format!("{name}_validates"),
        res.validate().is_ok(),
        json!({"err": res.validate().err()}),
    );
    res
}

fn text_evidence() -> (Value, bool) {
    let mut c = Checks::default();
    let mut cases: Vec<Value> = Vec::new();

    // Rule toggle pairs: (name, lhs, rhs, configure, expect_equivalent_when_on)
    struct ToggleCase {
        name: &'static str,
        lhs: &'static [u8],
        rhs: &'static [u8],
        configure: fn(&mut TextRules),
        expectation: &'static str,
    }

    let toggles = [
        ToggleCase {
            name: "case",
            lhs: b"Foo\nfoo\n",
            rhs: b"foo\nFOO\n",
            configure: |r| r.ignore_case = true,
            expectation: "Foo vs foo",
        },
        ToggleCase {
            name: "eol",
            lhs: b"alpha\r\nbeta\r\n",
            rhs: b"alpha\nbeta\n",
            configure: |r| r.ignore_line_endings = true,
            expectation: "CRLF vs LF",
        },
        ToggleCase {
            name: "whitespace",
            lhs: b"a b\n",
            rhs: b"ab\n",
            configure: |r| r.ignore_all_whitespace = true,
            expectation: "a b vs ab",
        },
        ToggleCase {
            name: "regex",
            lhs: b"date 2026-12-15\n",
            rhs: b"date 2027-01-01\n",
            configure: |r| {
                r.replacements.push(RegexReplacement {
                    pattern: "\\d{4}-\\d{2}-\\d{2}".to_string(),
                    replacement: "<DATE>".to_string(),
                })
            },
            expectation: "regex replacement",
        },
    ];

    for tc in &toggles {
        // "off" baseline: explicit strict settings for case/eol/whitespace/regex
        let off_rules = match tc.name {
            "eol" => TextRules {
                ignore_line_endings: false,
                ..TextRules::default()
            },
            _ => TextRules::default(),
        };
        let on_rules = text_rules_with(tc.configure);
        let off_req = text_request(
            &format!("{}-off", tc.name),
            tc.lhs,
            tc.rhs,
            off_rules.clone(),
        );
        let off_res = run(&off_req, tc.lhs, tc.rhs);
        c.check(
            &format!("{}_off_validates", tc.name),
            off_res.validate().is_ok(),
            json!({"err": off_res.validate().err()}),
        );
        c.check(&format!("{}_off_not_equivalent", tc.name),
            off_res.semantic.verdict == SemanticVerdict::Different && off_res.changes.iter().any(|ch| ch.importance == Importance::Major),
            json!({"expectation": tc.expectation, "semantic": off_res.semantic, "changes": off_res.changes}));
        cases.push(json!({"name": format!("{}_rule_off", tc.name), "expectation": tc.expectation, "result": to_value(&off_res)}));

        let on_req = text_request(&format!("{}-on", tc.name), tc.lhs, tc.rhs, on_rules.clone());
        let on_res = run(&on_req, tc.lhs, tc.rhs);
        c.check(
            &format!("{}_on_validates", tc.name),
            on_res.validate().is_ok(),
            json!({"err": on_res.validate().err()}),
        );
        c.check(&format!("{}_on_equivalent", tc.name),
            on_res.semantic.verdict == SemanticVerdict::Equivalent
                && on_res.semantic.basis == Basis::TextRules
                && on_res.changes.iter().all(|ch| ch.importance == Importance::Minor)
                && on_res.bytes.verdict == BytesVerdict::Different,
            json!({"expectation": tc.expectation, "semantic": on_res.semantic, "bytes": on_res.bytes, "changes": on_res.changes}));
        cases.push(json!({"name": format!("{}_rule_on", tc.name), "expectation": tc.expectation, "result": to_value(&on_res)}));
    }

    // Algorithm consistency: every alignment algorithm agrees on equivalence and
    // on the highest importance for each configuration.
    let algorithms = [
        TextAlgorithm::Standard,
        TextAlgorithm::Patience,
        TextAlgorithm::Myers,
        TextAlgorithm::MyersMinimal,
        TextAlgorithm::Unaligned,
    ];
    let mut algorithm_matrix: Vec<Value> = Vec::new();
    let mut all_consistent = true;

    type AlgorithmConfig = (
        &'static str,
        &'static [u8],
        &'static [u8],
        fn(&mut TextRules),
    );

    let configs: [AlgorithmConfig; 5] = [
        ("case_on", b"Foo\nfoo\n", b"foo\nFOO\n", |r| {
            r.ignore_case = true
        }),
        ("case_off", b"Foo\nfoo\n", b"foo\nFOO\n", |_| {}),
        ("eol_on", b"alpha\r\nbeta\r\n", b"alpha\nbeta\n", |r| {
            r.ignore_line_endings = true
        }),
        ("eol_off", b"alpha\r\nbeta\r\n", b"alpha\nbeta\n", |r| {
            r.ignore_line_endings = false
        }),
        (
            "multiline_edit",
            b"one\ntwo\nthree\nfour\nfive\n",
            b"one\nTWO\nthree\ninserted\nfour\nfive\n",
            |_| {},
        ),
    ];
    for (cfg_name, lhs, rhs, configure) in &configs {
        let mut per_algo: Vec<Value> = Vec::new();
        let mut seen: Option<(bool, String)> = None;
        for algo in algorithms {
            let mut rules = text_rules_with(*configure);
            rules.algorithm = algo;
            let req = text_request(&format!("{cfg_name}-{algo:?}"), lhs, rhs, rules);
            let result = run(&req, lhs, rhs);
            let major = result
                .changes
                .iter()
                .filter(|ch| ch.importance == Importance::Major)
                .count();
            let minor = result
                .changes
                .iter()
                .filter(|ch| ch.importance == Importance::Minor)
                .count();
            let equivalent = result.semantic.verdict == SemanticVerdict::Equivalent;
            let grade = if major > 0 {
                "major"
            } else if minor > 0 {
                "minor"
            } else {
                "none"
            };
            per_algo.push(json!({
                "algorithm": algo,
                "equivalent": equivalent,
                "max_importance": grade,
                "major_changes": major,
                "minor_changes": minor,
                "semantic": result.semantic,
                "bytes": result.bytes,
                "validates": result.validate().is_ok(),
            }));
            if result.validate().is_err() {
                all_consistent = false;
            }
            match &seen {
                None => seen = Some((equivalent, grade.to_string())),
                Some(prev) => {
                    if prev.0 != equivalent || prev.1 != grade {
                        all_consistent = false;
                    }
                }
            }
        }
        algorithm_matrix.push(json!({"configuration": cfg_name, "per_algorithm": per_algo}));
    }
    c.check(
        "algorithms_importance_consistent",
        all_consistent,
        json!({"matrix": algorithm_matrix}),
    );

    // Expected outcomes for the matrix configurations.

    // Invalid UTF-8: FF vs FE must never become equivalent via replacement chars.
    let ff_fe_rules = TextRules::default();
    let ff_direct = text::compare_text(
        &[0xFF],
        &[0xFE],
        &ff_fe_rules,
        &Limits::default(),
        &AtomicBool::new(false) as &dyn Cancel,
    );
    let ff_direct_json = match &ff_direct {
        Ok(cmp) => json!({"unexpected_ok": true, "equivalent": cmp.equivalent}),
        Err(TextFailure::DecodeError {
            side,
            span,
            message,
        }) => json!({"variant": "decode_error", "side": side, "span": span, "message": message}),
        Err(other) => json!({"variant": "other", "debug": format!("{other:?}")}),
    };
    c.check("ff_fe_direct_decode_error",
        matches!(&ff_direct, Err(TextFailure::DecodeError { side: Side::Left, span, .. }) if span.start == 0 && span.end == 1),
        ff_direct_json.clone());
    let ff_res = text_case_checked(
        &mut c,
        "invalid_utf8_ff_fe",
        &[0xFF],
        &[0xFE],
        TextRules::default(),
    );
    c.check("ff_fe_semantic_unknown",
        ff_res.semantic.verdict == SemanticVerdict::Unknown
            && ff_res.semantic.verdict != SemanticVerdict::Equivalent
            && ff_res.bytes.verdict == BytesVerdict::Different
            && ff_res.fallback_reason == Some(FallbackReason::DecodeError)
            && ff_res.errors.iter().any(|e| e.code == ErrorCode::DecodeError),
        json!({"semantic": ff_res.semantic, "bytes": ff_res.bytes, "fallback": ff_res.fallback_reason, "errors": ff_res.errors}));
    cases.push(json!({"name": "invalid_utf8_ff_fe", "direct_outcome": ff_direct_json, "result": to_value(&ff_res)}));

    let mut no_fallback_req = text_request(
        "invalid_utf8_no_fallback",
        &[0xFF],
        &[0xFE],
        TextRules::default(),
    );
    no_fallback_req
        .fallbacks
        .allow_byte_fallback_on_decode_error = false;
    let no_fallback_res = run(&no_fallback_req, &[0xFF], &[0xFE]);
    c.check("ff_fe_no_fallback_failed",
        no_fallback_res.state == RunState::Failed
            && no_fallback_res.semantic.verdict == SemanticVerdict::Unknown
            && no_fallback_res.bytes.verdict == BytesVerdict::Different
            && no_fallback_res.validate().is_ok(),
        json!({"state": no_fallback_res.state, "semantic": no_fallback_res.semantic, "bytes": no_fallback_res.bytes}));
    cases.push(json!({"name": "invalid_utf8_no_fallback", "result": to_value(&no_fallback_res)}));

    // Pre-cancel.
    let cancel_flag = AtomicBool::new(true);
    let cancel_direct = text::compare_text(
        b"Foo\n",
        b"foo\n",
        &TextRules::default(),
        &Limits::default(),
        &cancel_flag as &dyn Cancel,
    );
    c.check(
        "pre_cancel_direct_cancelled",
        matches!(cancel_direct, Err(TextFailure::Cancelled)),
        json!({"cancelled": matches!(cancel_direct, Err(TextFailure::Cancelled))}),
    );
    let cancel_req = text_request("pre-cancel", b"Foo\n", b"foo\n", TextRules::default());
    let cancel_engine = compare_pair(
        &cancel_req,
        CompareInputs {
            left: b"Foo\n",
            right: b"foo\n",
        },
        &cancel_flag as &dyn Cancel,
    );
    c.check(
        "pre_cancel_engine_cancelled",
        cancel_engine.state == RunState::Cancelled && cancel_engine.validate().is_ok(),
        json!({"state": cancel_engine.state, "coverage": cancel_engine.coverage}),
    );
    cases.push(json!({"name": "pre_cancel", "result": to_value(&cancel_engine)}));

    // Decode item budget.
    let mut limit_req = text_request("decode-limit", b"12345\n", b"12345\n", TextRules::default());
    limit_req.limits.decode_item_bytes = 4;
    let limit_res = run(&limit_req, b"12345\n", b"12345\n");
    c.check(
        "decode_item_limit_failed",
        limit_res.state == RunState::Failed
            && limit_res.errors.iter().any(|e| {
                e.code == ErrorCode::LimitExceeded
                    && e.limit == Some(LimitKind::DecodeItemBytes)
                    && e.side == Some(Side::Left)
            })
            && limit_res.bytes.verdict == BytesVerdict::Same
            && limit_res.semantic.verdict == SemanticVerdict::Unknown
            && limit_res.validate().is_ok(),
        json!({"state": limit_res.state, "errors": limit_res.errors}),
    );
    cases.push(json!({"name": "decode_item_limit", "result": to_value(&limit_res)}));

    // Invalid regex.
    let bad_rules = TextRules {
        replacements: vec![RegexReplacement {
            pattern: "(unclosed".to_string(),
            replacement: "x".to_string(),
        }],
        ..TextRules::default()
    };
    let bad_req = text_request("invalid-regex", b"a\n", b"a\n", bad_rules);
    let bad_res = run(&bad_req, b"a\n", b"a\n");
    c.check(
        "invalid_regex_failed",
        bad_res.state == RunState::Failed
            && bad_res
                .errors
                .iter()
                .any(|e| e.code == ErrorCode::InvalidRule)
            && bad_res.semantic.verdict == SemanticVerdict::Unknown
            && bad_res.validate().is_ok(),
        json!({"state": bad_res.state, "errors": bad_res.errors}),
    );
    cases.push(json!({"name": "invalid_regex", "result": to_value(&bad_res)}));

    // Mapping evidence via compare_text (Foo -> foo under ignore_case).
    let map_rules = TextRules {
        ignore_case: true,
        ..TextRules::default()
    };
    let map_cmp = text::compare_text(
        b"Foo\nbar\n",
        b"foo\nbar\n",
        &map_rules,
        &Limits::default(),
        &AtomicBool::new(false) as &dyn Cancel,
    );
    let map_json = match &map_cmp {
        Ok(cmp) => json!({
            "equivalent": cmp.equivalent,
            "changes": cmp.changes,
            "left_mapping": cmp.left_mapping.iter().map(|m| json!({
                "line": m.line,
                "original": m.original,
                "normalized": m.normalized,
                "runs": m.runs.iter().map(|r| json!({"normalized": r.normalized, "original": r.original})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "right_mapping": cmp.right_mapping.iter().map(|m| json!({
                "line": m.line,
                "original": m.original,
                "normalized": m.normalized,
                "runs": m.runs.iter().map(|r| json!({"normalized": r.normalized, "original": r.original})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }),
        Err(other) => json!({"error": format!("{other:?}")}),
    };
    let map_ok = match &map_cmp {
        Ok(cmp) => {
            let line1 = cmp.left_mapping.first();
            let line2 = cmp.left_mapping.get(1);
            let first_line_maps_to_foo = line1.is_some_and(|m| {
                let min_start = m.runs.iter().map(|r| r.original.start).min();
                let max_end = m.runs.iter().map(|r| r.original.end).max();
                min_start == Some(0)
                    && max_end == Some(3)
                    && m.runs.iter().map(|r| r.normalized.len()).sum::<u64>() == m.normalized.len()
            });
            let second_line_ok =
                line2.is_some_and(|m| m.original == ByteSpan::new(4, 8) && m.line == 2);
            let first_change_is_minor = cmp
                .changes
                .first()
                .is_some_and(|ch| ch.importance == Importance::Minor);
            let spans_cover_foo = cmp.changes.first().is_some_and(|ch| {
                ch.left
                    .as_ref()
                    .is_some_and(|l| l.span.start == 0 && l.span.end >= 3 && l.line == Some(1))
                    && ch
                        .right
                        .as_ref()
                        .is_some_and(|l| l.span.start == 0 && l.span.end >= 3 && l.line == Some(1))
            });
            json!({
                "left_line1_runs": line1.map(|m| m.runs.len()),
                "first_line_maps_to_foo": first_line_maps_to_foo,
                "second_line_ok": second_line_ok,
                "first_change_is_minor": first_change_is_minor,
                "spans_cover_foo": spans_cover_foo,
            })
        }
        Err(_) => json!({"mapping": "unavailable"}),
    };
    let map_passed = map_json.get("error").is_none()
        && map_ok["first_line_maps_to_foo"] == json!(true)
        && map_ok["second_line_ok"] == json!(true)
        && map_ok["first_change_is_minor"] == json!(true)
        && map_ok["spans_cover_foo"] == json!(true);
    c.check("mapping_normalized_to_original", map_passed, map_ok);
    cases.push(json!({"name": "mapping_normalized_to_original", "comparison": map_json}));

    // Mapping invariants under multi-rule chains (empty matches and cross-boundary matches).
    let chain_a_rules = TextRules {
        replacements: vec![
            RegexReplacement {
                pattern: "a".to_string(),
                replacement: "XY".to_string(),
            },
            RegexReplacement {
                pattern: "q*".to_string(),
                replacement: "Z".to_string(),
            },
        ],
        ..TextRules::default()
    };
    let chain_b_rules = TextRules {
        replacements: vec![
            RegexReplacement {
                pattern: "[a-z]".to_string(),
                replacement: "ab".to_string(),
            },
            RegexReplacement {
                pattern: "ba".to_string(),
                replacement: "Z".to_string(),
            },
        ],
        ..TextRules::default()
    };
    let chain_a = text::compare_text(
        b"ab",
        b"ab",
        &chain_a_rules,
        &Limits::default(),
        &AtomicBool::new(false) as &dyn Cancel,
    );
    let chain_b = text::compare_text(
        b"xy",
        b"xy",
        &chain_b_rules,
        &Limits::default(),
        &AtomicBool::new(false) as &dyn Cancel,
    );
    let monotonic = |cmp: &Result<text::TextComparison, TextFailure>,
                     original_len: u64|
     -> (bool, Vec<Value>) {
        match cmp {
            Ok(c) => {
                let mut ok = true;
                let mut runs_json = Vec::new();
                for line in &c.left_mapping {
                    let mut cursor = line.original.start;
                    let mut line_runs = Vec::new();
                    for run in &line.runs {
                        let run_ok = run.normalized.start < run.normalized.end
                            && run.original.start >= cursor
                            && run.original.end >= run.original.start
                            && run.original.end <= original_len;
                        ok &= run_ok;
                        cursor = run.original.end;
                        line_runs
                            .push(json!({"normalized": run.normalized, "original": run.original}));
                    }
                    runs_json.push(json!({"line": line.line, "runs": line_runs}));
                }
                (ok, runs_json)
            }
            Err(other) => (false, vec![json!({"error": format!("{other:?}")})]),
        }
    };
    let (chain_a_ok, chain_a_runs) = monotonic(&chain_a, 2);
    let (chain_b_ok, chain_b_runs) = monotonic(&chain_b, 2);
    c.check(
        "mapping_rule_chain_empty_match_monotonic",
        chain_a_ok,
        json!({"runs": chain_a_runs}),
    );
    c.check(
        "mapping_rule_chain_cross_boundary_monotonic",
        chain_b_ok,
        json!({"runs": chain_b_runs}),
    );
    cases.push(
        json!({"name": "mapping_rule_chains", "chain_a": chain_a_runs, "chain_b": chain_b_runs}),
    );

    // Truncated UTF-8 sequence span covers the whole incomplete prefix.
    let trunc_err = text::compare_text(
        &[0xE4, 0xB8],
        b"x",
        &TextRules::default(),
        &Limits::default(),
        &AtomicBool::new(false) as &dyn Cancel,
    );
    let trunc_ok = matches!(&trunc_err, Err(TextFailure::DecodeError { side: Side::Left, span, .. }) if *span == ByteSpan::new(0, 2));
    c.check(
        "truncated_utf8_span_covers_sequence",
        trunc_ok,
        json!({"ok": trunc_ok, "outcome": format!("{trunc_err:?}")}),
    );

    // Regex capture replacement mapping.
    let capture_rules = TextRules {
        replacements: vec![RegexReplacement {
            pattern: "id=(\\d+)".to_string(),
            replacement: "$1-$1".to_string(),
        }],
        ..TextRules::default()
    };
    let cap_lhs = b"user id=42 end\n".to_vec();
    let cap_rhs = b"user 42-42 end\n".to_vec();
    let cap_cmp = text::compare_text(
        &cap_lhs,
        &cap_rhs,
        &capture_rules,
        &Limits::default(),
        &AtomicBool::new(false) as &dyn Cancel,
    );
    let cap_json = match &cap_cmp {
        Ok(cmp) => json!({
            "equivalent": cmp.equivalent,
            "changes": cmp.changes,
            "left_mapping": cmp.left_mapping.iter().map(|m| json!({
                "line": m.line,
                "original": m.original,
                "normalized": m.normalized,
                "runs": m.runs.iter().map(|r| json!({"normalized": r.normalized, "original": r.original})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }),
        Err(other) => json!({"error": format!("{other:?}")}),
    };
    let cap_ok = matches!(&cap_cmp, Ok(cmp) if cmp.equivalent && cmp.changes.iter().all(|ch| ch.importance == Importance::Minor));
    c.check(
        "regex_capture_equivalence",
        cap_ok,
        json!({"equivalent": matches!(&cap_cmp, Ok(cmp) if cmp.equivalent)}),
    );
    cases.push(json!({"name": "regex_capture_replacement", "comparison": cap_json}));

    // Engine truncation with max_changes = 0 for semantic mode.
    let mut trunc_zero_req = text_request(
        "semantic-trunc-zero",
        b"Foo\n",
        b"foo\n",
        TextRules {
            ignore_case: true,
            ..TextRules::default()
        },
    );
    trunc_zero_req.limits.max_changes = 0;
    let trunc_zero_res = run(&trunc_zero_req, b"Foo\n", b"foo\n");
    c.check("semantic_trunc_zero_flags",
        trunc_zero_res.semantic.verdict == SemanticVerdict::Equivalent
            && trunc_zero_res.changes.is_empty()
            && trunc_zero_res.changes_truncated
            && trunc_zero_res.has_more
            && trunc_zero_res.total_changes == Some(1)
            && trunc_zero_res.validate().is_ok(),
        json!({"semantic": trunc_zero_res.semantic, "total": trunc_zero_res.total_changes, "truncated": trunc_zero_res.changes_truncated}));
    cases.push(
        json!({"name": "semantic_truncated_max_changes_zero", "result": to_value(&trunc_zero_res)}),
    );

    // Empty input behavior.
    let empty_res = text_case_checked(&mut c, "empty_both", b"", b"", TextRules::default());
    c.check(
        "empty_both_equivalent",
        empty_res.semantic.verdict == SemanticVerdict::Equivalent && empty_res.changes.is_empty(),
        json!({"semantic": empty_res.semantic}),
    );
    let empty_one_res =
        text_case_checked(&mut c, "empty_one_side", b"", b"a\n", TextRules::default());
    c.check(
        "empty_one_side_different",
        empty_one_res.semantic.verdict == SemanticVerdict::Different
            && empty_one_res
                .changes
                .iter()
                .any(|ch| ch.importance == Importance::Major),
        json!({"semantic": empty_one_res.semantic}),
    );
    cases.push(json!({"name": "empty_inputs", "both_empty": to_value(&empty_res), "one_side_empty": to_value(&empty_one_res)}));

    let (assertions, ok) = c.take();
    let document = json!({
        "header": header("diff-engine.g1.2.text/v1"),
        "gate": "G1.2",
        "run_id": run_id(),
        "task": "T06",
        "case_id": "V06",
        "cases": cases,
        "algorithm_consistency": algorithm_matrix,
        "assertions": assertions,
        "all_assertions_passed": ok,
    });
    (document, ok)
}
