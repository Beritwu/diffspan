//! Integration tests for the T06 text layer (V06): rules, mapping, alignment
//! consistency, strict UTF-8 decoding, budgets, cancellation and the engine's
//! semantic path.

use diff_core::engine::{compare_pair, CompareInputs};
use diff_core::model::*;
use diff_core::text::{
    compare_text, map_normalized_span, LineMapping, TextComparison, TextFailure,
    TEXT_ADAPTER_VERSION,
};
use diff_core::Cancel;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn compare_with(
    left: &[u8],
    right: &[u8],
    rules: &TextRules,
) -> Result<TextComparison, TextFailure> {
    let flag = AtomicBool::new(false);
    compare_text(left, right, rules, &Limits::default(), &flag)
}

fn compare_with_limits(
    left: &[u8],
    right: &[u8],
    rules: &TextRules,
    limits: &Limits,
) -> Result<TextComparison, TextFailure> {
    let flag = AtomicBool::new(false);
    compare_text(left, right, rules, limits, &flag)
}

fn top_importance(changes: &[Change]) -> Option<Importance> {
    if changes.iter().any(|c| c.importance == Importance::Major) {
        Some(Importance::Major)
    } else if changes.is_empty() {
        None
    } else {
        Some(Importance::Minor)
    }
}

fn assert_equivalent_minor_only(res: &TextComparison) {
    assert!(res.equivalent, "expected equivalent: {res:?}");
    assert!(
        !res.changes.is_empty(),
        "expected at least one Minor change for raw difference"
    );
    assert!(
        res.changes
            .iter()
            .all(|c| c.importance == Importance::Minor),
        "expected only Minor changes: {:?}",
        res.changes
    );
}

fn assert_different_with_major(res: &TextComparison) {
    assert!(!res.equivalent, "expected different: {res:?}");
    assert!(
        res.changes
            .iter()
            .any(|c| c.importance == Importance::Major),
        "expected a Major change: {:?}",
        res.changes
    );
}

fn expect_decode_error(err: TextFailure) -> (Side, ByteSpan, String) {
    if let TextFailure::DecodeError {
        side,
        span,
        message,
    } = err
    {
        (side, span, message)
    } else {
        panic!("expected DecodeError, got {err:?}");
    }
}

fn expect_limit_exceeded(err: TextFailure) -> (LimitKind, Option<Side>, Option<ByteSpan>, String) {
    if let TextFailure::LimitExceeded {
        kind,
        side,
        span,
        message,
    } = err
    {
        (kind, side, span, message)
    } else {
        panic!("expected LimitExceeded, got {err:?}");
    }
}

fn assert_mapping_invariants(mapping: &[LineMapping], original_len: usize) {
    for (index, line) in mapping.iter().enumerate() {
        assert_eq!(line.line, index as u64 + 1, "line numbers are 1-based");
        assert!(
            line.original.start <= line.original.end,
            "original span ordered: {line:?}"
        );
        assert!(
            line.original.end <= original_len as u64,
            "original span inside input: {line:?}"
        );
        assert!(
            line.normalized.start <= line.normalized.end,
            "normalized span ordered: {line:?}"
        );
        if index > 0 {
            let previous = &mapping[index - 1];
            assert_eq!(
                previous.normalized.end + 1,
                line.normalized.start,
                "keys are joined by a single separator byte"
            );
            assert!(
                previous.original.end <= line.original.start,
                "line spans are ordered and non-overlapping"
            );
        }
        let mut normalized_cursor = line.normalized.start;
        let mut original_cursor = line.original.start;
        for run in &line.runs {
            assert!(
                run.normalized.start < run.normalized.end,
                "normalized runs are non-empty: {run:?}"
            );
            assert_eq!(
                run.normalized.start, normalized_cursor,
                "runs are ordered and non-overlapping inside the key: {run:?}"
            );
            assert!(
                run.normalized.end <= line.normalized.end,
                "run stays inside the line's key: {run:?}"
            );
            assert!(
                run.original.start >= line.original.start && run.original.end <= line.original.end,
                "run stays inside the line's original bytes: {run:?}"
            );
            assert!(
                run.original.start <= run.original.end,
                "run original span ordered: {run:?}"
            );
            assert!(
                run.original.start >= original_cursor,
                "original runs are ordered and non-overlapping: {run:?}"
            );
            normalized_cursor = run.normalized.end;
            original_cursor = run.original.end;
        }
        assert_eq!(
            normalized_cursor, line.normalized.end,
            "runs cover the whole key: {line:?}"
        );
    }
}

struct CancelAfter {
    polls: AtomicUsize,
    after: usize,
}

impl Cancel for CancelAfter {
    fn is_cancelled(&self) -> bool {
        self.polls.fetch_add(1, Ordering::Relaxed) >= self.after
    }
}

fn semantic_request(rules: TextRules) -> CompareRequest {
    CompareRequest::new(
        "req-text-1",
        "scope.txt",
        CompareMode::Semantic,
        SourceInput::new("left.txt"),
        SourceInput::new("right.txt"),
    )
    .with_text_rules(rules)
}

fn run_engine(request: &CompareRequest, left: &[u8], right: &[u8]) -> CompareResult {
    let flag = AtomicBool::new(false);
    compare_pair(request, CompareInputs { left, right }, &flag as &dyn Cancel)
}

/// One row of the algorithm-consistency sample table: case name, left/right
/// inputs, rules, the expected equivalence flag, and the expected top
/// change importance.
type AlgorithmSample = (
    &'static str,
    &'static [u8],
    &'static [u8],
    TextRules,
    bool,
    Option<Importance>,
);

fn assert_engine_valid(result: &CompareResult) {
    assert_eq!(result.validate(), Ok(()), "validate() failed: {result:?}");
    assert!(!result.applicable, "results are read-only");
}

#[test]
fn case_insensitive_switch_and_mapping() {
    let default_rules = TextRules::default();
    let off = compare_with(b"Foo", b"foo", &default_rules).expect("valid UTF-8");
    assert_different_with_major(&off);
    assert_eq!(off.changes.len(), 1);
    let change = &off.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Major);
    let left = change.left.as_ref().expect("left location");
    let right = change.right.as_ref().expect("right location");
    assert_eq!(left.span, ByteSpan::new(0, 3));
    assert_eq!(right.span, ByteSpan::new(0, 3));
    assert_eq!(left.line, Some(1));
    assert_eq!(right.line, Some(1));

    let rules = TextRules {
        ignore_case: true,
        ..TextRules::default()
    };
    let on = compare_with(b"Foo", b"foo", &rules).expect("valid UTF-8");
    assert_equivalent_minor_only(&on);
    assert_eq!(on.changes.len(), 1);
    let change = &on.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Minor);
    let left = change.left.as_ref().expect("left location");
    let right = change.right.as_ref().expect("right location");
    assert_eq!(left.span, ByteSpan::new(0, 3));
    assert_eq!(right.span, ByteSpan::new(0, 3));
    assert_eq!(left.line, Some(1));

    let mapped = map_normalized_span(&on.left_mapping, ByteSpan::new(0, 3))
        .expect("normalized key maps back");
    assert_eq!(mapped, ByteSpan::new(0, 3));
    assert_eq!(&b"Foo"[mapped.start as usize..mapped.end as usize], b"Foo");
    let mapped_right = map_normalized_span(&on.right_mapping, ByteSpan::new(0, 3))
        .expect("normalized key maps back");
    assert_eq!(mapped_right, ByteSpan::new(0, 3));
}

#[test]
fn line_ending_switch_and_terminator_mapping() {
    let ignoring =
        compare_with(b"a\r\nb\r\n", b"a\nb\n", &TextRules::default()).expect("valid UTF-8");
    assert_equivalent_minor_only(&ignoring);
    assert_eq!(ignoring.changes.len(), 1);
    let change = &ignoring.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    let left = change.left.as_ref().expect("left location");
    let right = change.right.as_ref().expect("right location");
    assert_eq!(left.span, ByteSpan::new(0, 6));
    assert_eq!(right.span, ByteSpan::new(0, 4));
    assert_eq!(left.line, Some(1));
    assert_eq!(left.normalized, Some(ByteSpan::new(0, 3)));
    assert_eq!(right.normalized, Some(ByteSpan::new(0, 3)));

    let strict = TextRules {
        ignore_line_endings: false,
        ..TextRules::default()
    };
    let res = compare_with(b"a\r\nb\r\n", b"a\nb\n", &strict).expect("valid UTF-8");
    assert_different_with_major(&res);

    let left_first = &res.left_mapping[0];
    assert_eq!(left_first.line, 1);
    assert_eq!(left_first.original, ByteSpan::new(0, 3));
    assert_eq!(left_first.normalized, ByteSpan::new(0, 3));
    assert_eq!(
        map_normalized_span(&res.left_mapping, ByteSpan::new(1, 3)),
        Some(ByteSpan::new(1, 3)),
        "terminator marker maps to the original CRLF bytes"
    );
    assert_eq!(&b"a\r\n"[1..3], b"\r\n");

    let right_first = &res.right_mapping[0];
    assert_eq!(right_first.original, ByteSpan::new(0, 2));
    assert_eq!(right_first.normalized, ByteSpan::new(0, 3));
    assert_eq!(
        map_normalized_span(&res.right_mapping, ByteSpan::new(1, 3)),
        Some(ByteSpan::new(1, 2)),
        "terminator marker maps to the original LF byte"
    );
    assert_eq!(&b"a\n"[1..2], b"\n");
}

#[test]
fn whitespace_switches() {
    // All whitespace: "a b" vs "ab".
    let off = compare_with(b"a b", b"ab", &TextRules::default()).expect("valid UTF-8");
    assert_different_with_major(&off);
    let all_on = TextRules {
        ignore_all_whitespace: true,
        ..TextRules::default()
    };
    let on = compare_with(b"a b", b"ab", &all_on).expect("valid UTF-8");
    assert_equivalent_minor_only(&on);

    // Leading whitespace: " a" vs "a".
    let mut leading = TextRules::default();
    assert_different_with_major(&compare_with(b" a", b"a", &leading).expect("valid UTF-8"));
    leading.ignore_leading_whitespace = true;
    assert_equivalent_minor_only(&compare_with(b" a", b"a", &leading).expect("valid UTF-8"));

    // Embedded whitespace: "a  b" vs "a b".
    let mut embedded = TextRules::default();
    assert_different_with_major(&compare_with(b"a  b", b"a b", &embedded).expect("valid UTF-8"));
    embedded.ignore_embedded_whitespace = true;
    let res = compare_with(b"a  b", b"a b", &embedded).expect("valid UTF-8");
    assert_equivalent_minor_only(&res);
    assert_eq!(
        map_normalized_span(&res.left_mapping, ByteSpan::new(1, 2)),
        Some(ByteSpan::new(1, 3)),
        "collapsed space maps back to the whole collapsed run"
    );

    // Trailing whitespace: "a " vs "a".
    let mut trailing = TextRules::default();
    assert_different_with_major(&compare_with(b"a ", b"a", &trailing).expect("valid UTF-8"));
    trailing.ignore_trailing_whitespace = true;
    assert_equivalent_minor_only(&compare_with(b"a ", b"a", &trailing).expect("valid UTF-8"));

    // ignore_all_whitespace overrides the positional toggles.
    let res = compare_with(b" a b ", b"ab", &all_on).expect("valid UTF-8");
    assert_equivalent_minor_only(&res);
}

#[test]
fn regex_replacement_switch_and_mapping() {
    let date_pattern = r"\d{4}-\d{2}-\d{2}";
    let off = compare_with(
        b"date 2026-12-15",
        b"date 2027-01-01",
        &TextRules::default(),
    )
    .expect("valid UTF-8");
    assert_different_with_major(&off);

    let rules = TextRules {
        replacements: vec![RegexReplacement {
            pattern: date_pattern.to_string(),
            replacement: "<DATE>".to_string(),
        }],
        ..TextRules::default()
    };
    let on = compare_with(b"date 2026-12-15", b"date 2027-01-01", &rules).expect("valid UTF-8");
    assert_equivalent_minor_only(&on);
    assert_eq!(on.changes.len(), 1);
    let change = &on.changes[0];
    let left = change.left.as_ref().expect("left location");
    let right = change.right.as_ref().expect("right location");
    assert_eq!(left.span, ByteSpan::new(0, 15));
    assert_eq!(right.span, ByteSpan::new(0, 15));
    assert_eq!(left.normalized, Some(ByteSpan::new(0, 11)));
    assert_eq!(right.normalized, Some(ByteSpan::new(0, 11)));

    assert_eq!(
        map_normalized_span(&on.left_mapping, ByteSpan::new(5, 11)),
        Some(ByteSpan::new(5, 15)),
        "replacement fragment maps back to the matched original interval"
    );
    assert_eq!(&b"date 2026-12-15"[5..15], b"2026-12-15");
    assert_eq!(
        map_normalized_span(&on.left_mapping, ByteSpan::new(6, 10)),
        Some(ByteSpan::new(5, 15))
    );
    assert_eq!(
        map_normalized_span(&on.right_mapping, ByteSpan::new(5, 11)),
        Some(ByteSpan::new(5, 15))
    );

    // Capture-group expansion: "id=42" becomes "id=<42>", which equals the
    // right input that already contains the expanded form.
    let capture_rules = TextRules {
        replacements: vec![RegexReplacement {
            pattern: r"id=(\d+)".to_string(),
            replacement: "id=<$1>".to_string(),
        }],
        ..TextRules::default()
    };
    let expanded = compare_with(b"id=42", b"id=<42>", &capture_rules).expect("valid UTF-8");
    assert_equivalent_minor_only(&expanded);

    let mapping =
        compare_with(b"xx id=42 yy", b"xx id=42 yy", &capture_rules).expect("valid UTF-8");
    assert!(mapping.equivalent);
    assert!(mapping.changes.is_empty());
    let line = &mapping.left_mapping[0];
    assert_eq!(line.original, ByteSpan::new(0, 11));
    assert_eq!(
        line.normalized.len(),
        13,
        "key is `xx id=<42> yy` after capture expansion"
    );
    assert_eq!(
        map_normalized_span(&mapping.left_mapping, ByteSpan::new(3, 10)),
        Some(ByteSpan::new(3, 8)),
        "capture replacement maps back to the original `id=42` match"
    );
    assert_eq!(&b"xx id=42 yy"[3..8], b"id=42");
    assert_eq!(
        map_normalized_span(&mapping.left_mapping, ByteSpan::new(0, 13)),
        Some(ByteSpan::new(0, 11))
    );

    // Replacements are applied in listed order.
    let ordered = TextRules {
        replacements: vec![
            RegexReplacement {
                pattern: "a".to_string(),
                replacement: "b".to_string(),
            },
            RegexReplacement {
                pattern: "b".to_string(),
                replacement: "c".to_string(),
            },
        ],
        ..TextRules::default()
    };
    let res = compare_with(b"a", b"c", &ordered).expect("valid UTF-8");
    assert_equivalent_minor_only(&res);
    let reversed = TextRules {
        replacements: vec![
            RegexReplacement {
                pattern: "b".to_string(),
                replacement: "c".to_string(),
            },
            RegexReplacement {
                pattern: "a".to_string(),
                replacement: "b".to_string(),
            },
        ],
        ..TextRules::default()
    };
    assert_different_with_major(&compare_with(b"a", b"c", &reversed).expect("valid UTF-8"));
}

#[test]
fn invalid_regex_is_invalid_rule() {
    let rules = TextRules {
        replacements: vec![RegexReplacement {
            pattern: "(".to_string(),
            replacement: "x".to_string(),
        }],
        ..TextRules::default()
    };
    let flag = AtomicBool::new(false);
    let err = compare_text(b"a", b"a", &rules, &Limits::default(), &flag).expect_err("bad regex");
    if let TextFailure::InvalidRule { message } = &err {
        assert!(
            message.contains('('),
            "message should include the pattern: {message}"
        );
    } else {
        panic!("expected InvalidRule, got {err:?}");
    }

    // Rule compilation happens before UTF-8 decoding.
    let flag = AtomicBool::new(false);
    let err = compare_text(&[0xFF], &[0xFE], &rules, &Limits::default(), &flag)
        .expect_err("bad regex precedes decode");
    assert!(matches!(err, TextFailure::InvalidRule { .. }), "{err:?}");
}

#[test]
fn algorithm_importance_consistency() {
    let multi_left: &[u8] = b"alpha\nbeta\ngamma\ndelta\nepsilon\n";
    let multi_right: &[u8] = b"alpha\nbeta changed\ngamma\nnew line\nepsilon\n";
    let samples: Vec<AlgorithmSample> = vec![
        (
            "case-off",
            b"Foo",
            b"foo",
            TextRules::default(),
            false,
            Some(Importance::Major),
        ),
        (
            "case-on",
            b"Foo",
            b"foo",
            TextRules {
                ignore_case: true,
                ..TextRules::default()
            },
            true,
            Some(Importance::Minor),
        ),
        (
            "eol-on",
            b"a\r\nb\r\n",
            b"a\nb\n",
            TextRules::default(),
            true,
            Some(Importance::Minor),
        ),
        (
            "eol-off",
            b"a\r\nb\r\n",
            b"a\nb\n",
            TextRules {
                ignore_line_endings: false,
                ..TextRules::default()
            },
            false,
            Some(Importance::Major),
        ),
        (
            "whitespace-off",
            b"a b",
            b"ab",
            TextRules::default(),
            false,
            Some(Importance::Major),
        ),
        (
            "whitespace-on",
            b"a b",
            b"ab",
            TextRules {
                ignore_all_whitespace: true,
                ..TextRules::default()
            },
            true,
            Some(Importance::Minor),
        ),
        (
            "regex-off",
            b"date 2026-12-15",
            b"date 2027-01-01",
            TextRules::default(),
            false,
            Some(Importance::Major),
        ),
        (
            "regex-on",
            b"date 2026-12-15",
            b"date 2027-01-01",
            TextRules {
                replacements: vec![RegexReplacement {
                    pattern: r"\d{4}-\d{2}-\d{2}".to_string(),
                    replacement: "<DATE>".to_string(),
                }],
                ..TextRules::default()
            },
            true,
            Some(Importance::Minor),
        ),
        (
            "multiline",
            multi_left,
            multi_right,
            TextRules::default(),
            false,
            Some(Importance::Major),
        ),
    ];

    let algorithms = [
        TextAlgorithm::Standard,
        TextAlgorithm::Patience,
        TextAlgorithm::Myers,
        TextAlgorithm::MyersMinimal,
        TextAlgorithm::Unaligned,
    ];
    let mut baseline: Option<Vec<(bool, Option<Importance>)>> = None;
    for algorithm in algorithms {
        let mut outcomes = Vec::new();
        for (name, left, right, rules, expect_equivalent, expect_top) in &samples {
            let mut with_algorithm = rules.clone();
            with_algorithm.algorithm = algorithm;
            let res =
                compare_with(left, right, &with_algorithm).expect("sample inputs are valid UTF-8");
            let top = top_importance(&res.changes);
            assert_eq!(
                res.equivalent, *expect_equivalent,
                "equivalence changed for sample `{name}` under {algorithm:?}"
            );
            assert_eq!(
                top, *expect_top,
                "top importance changed for sample `{name}` under {algorithm:?}"
            );
            if *name == "multiline" {
                assert!(!res.equivalent, "multiline must differ under {algorithm:?}");
                assert!(
                    res.changes
                        .iter()
                        .any(|c| c.importance == Importance::Major),
                    "multiline must have a Major change under {algorithm:?}"
                );
            }
            outcomes.push((res.equivalent, top));
        }
        match &baseline {
            None => baseline = Some(outcomes),
            Some(expected) => assert_eq!(
                &outcomes, expected,
                "algorithm {algorithm:?} disagreed with the baseline"
            ),
        }
    }
}

#[test]
fn invalid_utf8_reports_decode_error() {
    let flag = AtomicBool::new(false);
    let err = compare_text(
        &[0xFF],
        &[0xFE],
        &TextRules::default(),
        &Limits::default(),
        &flag,
    )
    .expect_err("invalid UTF-8 must not be compared");
    let (side, span, message) = expect_decode_error(err);
    assert_eq!(side, Side::Left);
    assert_eq!(span, ByteSpan::new(0, 1));
    assert!(!message.is_empty());

    let flag = AtomicBool::new(false);
    let err = compare_text(
        b"a",
        &[0xFF],
        &TextRules::default(),
        &Limits::default(),
        &flag,
    )
    .expect_err("invalid UTF-8 on right");
    let (side, span, _) = expect_decode_error(err);
    assert_eq!(side, Side::Right);
    assert_eq!(span, ByteSpan::new(0, 1));

    let flag = AtomicBool::new(false);
    let err = compare_text(
        b"ok\xff",
        b"ok",
        &TextRules::default(),
        &Limits::default(),
        &flag,
    )
    .expect_err("invalid suffix");
    let (side, span, _) = expect_decode_error(err);
    assert_eq!(side, Side::Left);
    assert_eq!(span, ByteSpan::new(2, 3));

    // Ignore rules must not turn invalid bytes into an equivalent result.
    let lenient = TextRules {
        ignore_case: true,
        ignore_all_whitespace: true,
        ..TextRules::default()
    };
    let flag = AtomicBool::new(false);
    let err = compare_text(&[0xFF], &[0xFF], &lenient, &Limits::default(), &flag)
        .expect_err("lossy equality is forbidden");
    let (side, span, _) = expect_decode_error(err);
    assert_eq!(side, Side::Left);
    assert_eq!(span, ByteSpan::new(0, 1));
}

#[test]
fn decode_item_budget_is_enforced() {
    let limits = Limits {
        decode_item_bytes: 4,
        ..Limits::default()
    };
    let err = compare_with_limits(b"12345\n", b"12345", &TextRules::default(), &limits)
        .expect_err("left line body exceeds budget");
    let (kind, side, span, message) = expect_limit_exceeded(err);
    assert_eq!(kind, LimitKind::DecodeItemBytes);
    assert_eq!(side, Some(Side::Left));
    assert_eq!(span, Some(ByteSpan::new(0, 6)));
    assert!(!message.is_empty());

    // Left side is checked before right side.
    let err = compare_with_limits(b"12345\n", b"123456\n", &TextRules::default(), &limits)
        .expect_err("left checked first");
    let (kind, side, span, _) = expect_limit_exceeded(err);
    assert_eq!(kind, LimitKind::DecodeItemBytes);
    assert_eq!(side, Some(Side::Left));
    assert_eq!(span, Some(ByteSpan::new(0, 6)));

    // Right side budget, with the CRLF terminator included in the span.
    let err = compare_with_limits(b"ok\n", b"12345\r\n", &TextRules::default(), &limits)
        .expect_err("right line body exceeds budget");
    let (kind, side, span, _) = expect_limit_exceeded(err);
    assert_eq!(kind, LimitKind::DecodeItemBytes);
    assert_eq!(side, Some(Side::Right));
    assert_eq!(span, Some(ByteSpan::new(0, 7)));

    // Zero means zero allowance, but an empty body is allowed.
    let zero = Limits {
        decode_item_bytes: 0,
        ..Limits::default()
    };
    let res = compare_with_limits(b"\n", b"", &TextRules::default(), &zero)
        .expect("empty line bodies fit a zero budget");
    assert!(!res.equivalent);
    let err = compare_with_limits(b"a\n", b"", &TextRules::default(), &zero)
        .expect_err("non-empty body exceeds zero budget");
    let (kind, side, span, _) = expect_limit_exceeded(err);
    assert_eq!(kind, LimitKind::DecodeItemBytes);
    assert_eq!(side, Some(Side::Left));
    assert_eq!(span, Some(ByteSpan::new(0, 2)));
}

#[test]
fn pre_cancelled_returns_cancelled() {
    let flag = AtomicBool::new(true);
    let err = compare_text(b"a", b"b", &TextRules::default(), &Limits::default(), &flag)
        .expect_err("pre-cancelled");
    assert_eq!(err, TextFailure::Cancelled);

    // Cancellation is observed before rule compilation and decoding.
    let bad_rules = TextRules {
        replacements: vec![RegexReplacement {
            pattern: "(".to_string(),
            replacement: String::new(),
        }],
        ..TextRules::default()
    };
    let flag = AtomicBool::new(true);
    let err = compare_text(&[0xFF], &[0xFE], &bad_rules, &Limits::default(), &flag)
        .expect_err("pre-cancelled wins");
    assert_eq!(err, TextFailure::Cancelled);
}

#[test]
fn cancellation_is_polled_during_normalization() {
    let text = "line\n".repeat(600);
    let cancel = CancelAfter {
        polls: AtomicUsize::new(0),
        after: 3,
    };
    let err = compare_text(
        text.as_bytes(),
        text.as_bytes(),
        &TextRules::default(),
        &Limits::default(),
        &cancel,
    )
    .expect_err("cancelled after three polls");
    assert_eq!(err, TextFailure::Cancelled);
}

#[test]
fn mapping_runs_invariants_and_empty_lines() {
    let left = b"first line\n\nthird line\n";
    let right = b"first line\n\nthird changed\n";
    let res = compare_with(left, right, &TextRules::default()).expect("valid UTF-8");
    assert!(!res.equivalent);

    assert_mapping_invariants(&res.left_mapping, left.len());
    assert_mapping_invariants(&res.right_mapping, right.len());

    assert_eq!(res.left_mapping.len(), 3);
    assert_eq!(res.left_mapping[0].line, 1);
    assert_eq!(res.left_mapping[1].line, 2);
    assert_eq!(res.left_mapping[2].line, 3);
    assert_eq!(res.left_mapping[0].original, ByteSpan::new(0, 11));
    assert_eq!(res.left_mapping[1].original, ByteSpan::new(11, 12));
    assert_eq!(res.left_mapping[2].original, ByteSpan::new(12, 23));
    assert_eq!(res.left_mapping[0].normalized, ByteSpan::new(0, 10));
    assert_eq!(res.left_mapping[1].normalized, ByteSpan::new(11, 11));
    assert_eq!(res.left_mapping[2].normalized, ByteSpan::new(12, 22));
    assert!(res.left_mapping[1].runs.is_empty());
    assert_eq!(
        map_normalized_span(&res.left_mapping, res.left_mapping[1].normalized),
        None,
        "empty key has no runs and does not panic"
    );

    assert_eq!(res.right_mapping[2].original, ByteSpan::new(12, 26));
    assert_eq!(res.right_mapping[2].normalized, ByteSpan::new(12, 25));

    // Second line of a multi-line input maps back to the second line's bytes.
    let multi = b"first line\nsecond line\n";
    let res = compare_with(multi, multi, &TextRules::default()).expect("valid UTF-8");
    assert_mapping_invariants(&res.left_mapping, multi.len());
    assert_eq!(res.left_mapping[1].original, ByteSpan::new(11, 23));
    assert_eq!(res.left_mapping[1].normalized, ByteSpan::new(11, 22));
    assert_eq!(
        map_normalized_span(&res.left_mapping, res.left_mapping[1].normalized),
        Some(ByteSpan::new(11, 22)),
        "line 2 key maps to line 2 original bytes"
    );
    assert_eq!(&multi[11..22], b"second line");
    // Fine-grained runs keep substring mappings precise inside a line.
    assert_eq!(
        map_normalized_span(&res.left_mapping, ByteSpan::new(18, 22)),
        Some(ByteSpan::new(18, 22))
    );
    assert_eq!(&multi[18..22], b"line");
}

#[test]
fn engine_semantic_mode_equivalence_and_limits() {
    // Rule-ignored difference: equivalent with one Minor change.
    let rules = TextRules {
        ignore_case: true,
        ..TextRules::default()
    };
    let request = semantic_request(rules.clone());
    let result = run_engine(&request, b"Foo\n", b"foo\n");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.bytes.coverage, CoverageState::Complete);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.semantic.basis, Basis::TextRules);
    assert_eq!(result.semantic.coverage, CoverageState::Complete);
    assert_eq!(
        result.adapter_version.as_deref(),
        Some(TEXT_ADAPTER_VERSION)
    );
    assert_eq!(result.changes.len(), 1);
    assert_eq!(result.changes[0].importance, Importance::Minor);
    assert_eq!(result.total_changes, Some(1));
    assert!(!result.changes_truncated);
    assert!(!result.has_more);
    assert!(result.fallback_reason.is_none());
    assert!(result.errors.is_empty());

    // Identical raw bytes: equivalent with no changes.
    let request = semantic_request(rules.clone());
    let result = run_engine(&request, b"Foo\n", b"Foo\n");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.semantic.basis, Basis::TextRules);
    assert!(result.changes.is_empty());
    assert_eq!(result.total_changes, Some(0));

    // max_changes = 0 truncates a Major change.
    let limits = Limits {
        max_changes: 0,
        ..Limits::default()
    };
    let request = semantic_request(TextRules::default()).with_limits(limits.clone());
    let result = run_engine(&request, b"a\n", b"b\n");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
    assert!(result.changes.is_empty());
    assert!(result.changes_truncated);
    assert!(result.has_more);
    assert_eq!(result.total_changes, Some(1));

    // max_changes = 0 truncates a Minor change too.
    let request = semantic_request(rules).with_limits(limits);
    let result = run_engine(&request, b"Foo\n", b"foo\n");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert!(result.changes.is_empty());
    assert!(result.changes_truncated);
    assert!(result.has_more);
    assert_eq!(result.total_changes, Some(1));

    // Empty vs empty: equivalent, no changes.
    let request = semantic_request(TextRules::default());
    let result = run_engine(&request, b"", b"");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert!(result.changes.is_empty());
    assert_eq!(result.total_changes, Some(0));

    // Empty vs non-empty: different with a Major RightOnly change.
    let request = semantic_request(TextRules::default());
    let result = run_engine(&request, b"", b"x\n");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(result.changes.len(), 1);
    let change = &result.changes[0];
    assert_eq!(change.kind, ChangeKind::RightOnly);
    assert_eq!(change.importance, Importance::Major);
    assert!(change.left.is_none());
    let right = change.right.as_ref().expect("right location");
    assert_eq!(right.span, ByteSpan::new(0, 2));
    assert_eq!(right.line, Some(1));
}

#[test]
fn engine_decode_error_fallback_and_failure() {
    // Fallback allowed (default): Completed, bytes kept, semantic Unknown.
    let request = semantic_request(TextRules::default());
    let result = run_engine(&request, &[0xFF], &[0xFE]);
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.bytes.coverage, CoverageState::Complete);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.fallback_reason, Some(FallbackReason::DecodeError));
    assert!(result.errors.iter().any(|error| {
        error.code == ErrorCode::DecodeError
            && error.side == Some(Side::Left)
            && error.span == Some(ByteSpan::new(0, 1))
    }));

    // Fallback disabled: Failed, semantic Unknown, bytes still Different.
    let mut request = semantic_request(TextRules::default());
    request.fallbacks.allow_byte_fallback_on_decode_error = false;
    let result = run_engine(&request, &[0xFF], &[0xFE]);
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert!(result.fallback_reason.is_none());
    assert!(result
        .errors
        .iter()
        .any(|error| error.code == ErrorCode::DecodeError));
}

#[test]
fn engine_cancelled_invalid_rule_and_decode_budget() {
    // Pre-cancelled engine call.
    let request = semantic_request(TextRules::default());
    let flag = AtomicBool::new(true);
    let result = compare_pair(
        &request,
        CompareInputs {
            left: b"a\n",
            right: b"b\n",
        },
        &flag as &dyn Cancel,
    );
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Cancelled);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.coverage.reason, Some(GapReason::Cancelled));

    // Invalid rule.
    let bad_rules = TextRules {
        replacements: vec![RegexReplacement {
            pattern: "(".to_string(),
            replacement: "x".to_string(),
        }],
        ..TextRules::default()
    };
    let request = semantic_request(bad_rules);
    let result = run_engine(&request, b"a\n", b"b\n");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert!(result
        .errors
        .iter()
        .any(|error| error.code == ErrorCode::InvalidRule));

    // Decode-item budget exceeded.
    let limits = Limits {
        decode_item_bytes: 4,
        ..Limits::default()
    };
    let request = semantic_request(TextRules::default()).with_limits(limits);
    let result = run_engine(&request, b"12345\n", b"12345");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert!(result.errors.iter().any(|error| {
        error.code == ErrorCode::LimitExceeded
            && error.limit == Some(LimitKind::DecodeItemBytes)
            && error.side == Some(Side::Left)
            && error.span == Some(ByteSpan::new(0, 6))
    }));
}

#[test]
fn mapping_runs_stay_monotonic_under_rule_chains() {
    // Trigger A: an empty-matching rule applied after an expanding replacement.
    let rules_a = TextRules {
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
    let res_a = compare_with(b"ab", b"ab", &rules_a).expect("valid UTF-8");
    assert!(res_a.equivalent);
    assert_mapping_invariants(&res_a.left_mapping, 2);
    assert_mapping_invariants(&res_a.right_mapping, 2);

    // Trigger B: a later rule matches across the boundary of a previous replacement.
    let rules_b = TextRules {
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
    let res_b = compare_with(b"xy", b"xy", &rules_b).expect("valid UTF-8");
    assert!(res_b.equivalent);
    assert_mapping_invariants(&res_b.left_mapping, 2);

    // Empty-match regex alone still terminates and yields valid monotonic runs.
    let rules_c = TextRules {
        replacements: vec![RegexReplacement {
            pattern: "a*".to_string(),
            replacement: "y".to_string(),
        }],
        ..TextRules::default()
    };
    let res_c = compare_with(b"bab", b"bab", &rules_c).expect("valid UTF-8");
    assert!(res_c.equivalent);
    assert_mapping_invariants(&res_c.left_mapping, 3);

    // Combined case/whitespace/regex transformations also keep the invariants.
    let rules_d = TextRules {
        ignore_case: true,
        ignore_embedded_whitespace: true,
        replacements: vec![RegexReplacement {
            pattern: "\\d+".to_string(),
            replacement: "#".to_string(),
        }],
        ..TextRules::default()
    };
    let input_d = b"Foo  123 BAR\n  baz 45\n";
    let res_d = compare_with(input_d, input_d, &rules_d).expect("valid UTF-8");
    assert!(res_d.equivalent);
    assert_mapping_invariants(&res_d.left_mapping, input_d.len());
    for line in &res_d.left_mapping {
        for run in &line.runs {
            assert!(run.original.end <= input_d.len() as u64);
        }
        let mapped = map_normalized_span(&res_d.left_mapping, line.normalized)
            .expect("every non-empty key maps back to original bytes");
        assert!(mapped.start <= mapped.end && mapped.end <= input_d.len() as u64);
    }
}

#[test]
fn truncated_utf8_error_span_covers_incomplete_sequence() {
    let err = compare_with(&[0xE4, 0xB8], b"x", &TextRules::default()).expect_err("invalid");
    let (side, span, _) = expect_decode_error(err);
    assert_eq!(side, Side::Left);
    assert_eq!(
        span,
        ByteSpan::new(0, 2),
        "incomplete trailing sequence span covers both bytes"
    );

    let err = compare_with(b"x", &[0xF0, 0x9F, 0x98], &TextRules::default()).expect_err("invalid");
    let (side, span, _) = expect_decode_error(err);
    assert_eq!(side, Side::Right);
    assert_eq!(span, ByteSpan::new(0, 3));

    // 0xE4 0xB8 0x41 is valid GB18030 ("涓A"), while 0xE4 0xB8 0x01 is invalid
    // in UTF-8/GB18030, preserving the non-EOF truncated UTF-8 ByteSpan::new(0, 2) case.
    let err = compare_with(&[0xE4, 0xB8, 0x01], b"x", &TextRules::default()).expect_err("invalid");
    let (side, span, _) = expect_decode_error(err);
    assert_eq!(side, Side::Left);
    assert_eq!(span, ByteSpan::new(0, 2));
}

#[test]
fn control_characters_do_not_collide_with_ending_markers() {
    let strict = TextRules {
        ignore_line_endings: false,
        ..TextRules::default()
    };

    // A body containing the marker bytes with no terminator must not compare
    // equal to a plain body terminated by LF.
    let res = compare_with(b"x\x01\x03", b"x\n", &strict).expect("valid UTF-8");
    assert_different_with_major(&res);

    // Explicit CRLF vs LF with strict line endings is a Major difference.
    let res = compare_with(b"x\r\n", b"x\n", &strict).expect("valid UTF-8");
    assert_different_with_major(&res);

    // The exact same shape as the collision probe, but with marker bytes that
    // differ only in the body.
    let res = compare_with(b"x\x01\x02", b"x\x01\x03", &strict).expect("valid UTF-8");
    assert_different_with_major(&res);

    // Control characters in the body are significant on their own.
    let res = compare_with(b"x\x01", b"x", &strict).expect("valid UTF-8");
    assert_different_with_major(&res);

    // Identical raw content (control characters and terminator) is equivalent
    // and yields no changes.
    let same = b"x\x01\x03\n";
    let res = compare_with(same, same, &strict).expect("valid UTF-8");
    assert!(
        res.equivalent,
        "identical content must be equivalent: {res:?}"
    );
    assert!(
        res.changes.is_empty(),
        "identical raw bytes yield no changes: {:?}",
        res.changes
    );

    // Exhaustive probe: every body of length <= 2 over {a, \x01..\x05} plus a
    // selected length-3 subset, each combined with every terminator kind.
    // Keys are injective in (normalized body, terminator kind), so two
    // different candidates can never be Equivalent and a candidate always
    // equals itself.
    let alphabet = ['a', '\u{1}', '\u{2}', '\u{3}', '\u{4}', '\u{5}'];
    let mut bodies: Vec<String> = vec![String::new()];
    for &a in &alphabet {
        bodies.push(a.to_string());
    }
    for &a in &alphabet {
        for &b in &alphabet {
            let mut body = String::new();
            body.push(a);
            body.push(b);
            bodies.push(body);
        }
    }
    let triples = [
        "aaa",
        "aa\u{1}",
        "a\u{1}a",
        "\u{1}aa",
        "a\u{1}\u{2}",
        "a\u{1}\u{3}",
        "a\u{1}\u{4}",
        "a\u{1}\u{5}",
        "\u{1}\u{2}\u{3}",
        "\u{1}\u{3}\u{5}",
        "\u{1}\u{5}a",
        "a\u{2}\u{3}",
        "a\u{3}\u{4}",
        "a\u{4}\u{5}",
        "\u{2}\u{3}\u{4}",
        "\u{5}\u{1}\u{3}",
    ];
    for triple in triples {
        bodies.push(triple.to_string());
    }
    let terminators = ["", "\n", "\r\n", "\r"];
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    for body in &bodies {
        for terminator in terminators {
            let mut raw: Vec<u8> = Vec::with_capacity(body.len() + terminator.len());
            raw.extend_from_slice(body.as_bytes());
            raw.extend_from_slice(terminator.as_bytes());
            candidates.push(raw);
        }
    }

    for candidate in &candidates {
        let res = compare_with(candidate, candidate, &strict).expect("valid UTF-8");
        assert!(
            res.equivalent,
            "candidate {candidate:?} must equal itself: {res:?}"
        );
        assert!(
            res.changes.is_empty(),
            "identical candidate {candidate:?} yields no changes: {:?}",
            res.changes
        );
    }

    let started = Instant::now();
    let mut pairs = 0usize;
    for (i, left) in candidates.iter().enumerate() {
        for right in &candidates[i + 1..] {
            pairs += 1;
            assert_ne!(left, right, "candidates are built distinct");
            let res = compare_with(left, right, &strict).expect("valid UTF-8");
            assert!(
                !res.equivalent,
                "distinct candidates {left:?} and {right:?} must not collide: {res:?}"
            );
            assert!(
                res.changes
                    .iter()
                    .any(|c| c.importance == Importance::Major),
                "distinct candidates {left:?} and {right:?} need a Major change: {:?}",
                res.changes
            );
        }
    }
    let elapsed = started.elapsed();
    assert!(
        pairs > 20_000,
        "exhaustive probe should cover a meaningful number of pairs, got {pairs}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "exhaustive probe of {pairs} pairs took {elapsed:?}"
    );
}

struct SleepOnPoll {
    calls: AtomicUsize,
    sleep_on: usize,
    sleep_ms: u64,
    cancel_after_sleep: bool,
}

impl SleepOnPoll {
    fn new(sleep_on: usize, sleep_ms: u64, cancel_after_sleep: bool) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            sleep_on,
            sleep_ms,
            cancel_after_sleep,
        }
    }
}

impl Cancel for SleepOnPoll {
    fn is_cancelled(&self) -> bool {
        let call = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
        if call == self.sleep_on {
            std::thread::sleep(Duration::from_millis(self.sleep_ms));
            return self.cancel_after_sleep;
        }
        self.cancel_after_sleep && call > self.sleep_on
    }
}

#[test]
fn nonzero_time_budget_mid_run_interrupt_is_limit_exceeded() {
    let limits = Limits {
        time_ms: 5,
        ..Limits::default()
    };
    let left: &[u8] = b"alpha\nbeta\n";
    let right: &[u8] = b"alpha\ngamma\n";

    // Semantic mode. The custom Cancel sleeps past the 5 ms deadline on its
    // second poll (after the engine pre-check and DeadlineCancel creation), so
    // the engine observes an expired wall-clock deadline deterministically.
    // Run twice to show the outcome is stable.
    for _ in 0..2 {
        let request = semantic_request(TextRules::default()).with_limits(limits.clone());
        let cancel = SleepOnPoll::new(2, 20, false);
        let result = compare_pair(&request, CompareInputs { left, right }, &cancel);
        assert_engine_valid(&result);
        assert_eq!(result.state, RunState::Failed, "{result:?}");
        assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
        assert_eq!(result.bytes.basis, Basis::None);
        assert_eq!(result.bytes.coverage, CoverageState::None);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(result.semantic.basis, Basis::None);
        assert_eq!(result.semantic.coverage, CoverageState::None);
        assert_eq!(result.coverage.state, CoverageState::None);
        assert_eq!(result.coverage.reason, Some(GapReason::LimitExceeded));
        assert!(result.changes.is_empty(), "{:?}", result.changes);
        assert_eq!(result.total_changes, None);
        assert!(
            result.errors.iter().any(|error| {
                error.code == ErrorCode::LimitExceeded
                    && error.limit == Some(LimitKind::Time)
                    && error.side.is_none()
                    && error.span.is_none()
            }),
            "expected a Time LimitExceeded error: {:?}",
            result.errors
        );
    }

    // Exact mode enforces the same wall-clock budget.
    let request = CompareRequest::new(
        "req-text-time-exact",
        "scope.txt",
        CompareMode::Exact,
        SourceInput::new("left.txt"),
        SourceInput::new("right.txt"),
    )
    .with_limits(limits);
    let cancel = SleepOnPoll::new(2, 20, false);
    let result = compare_pair(&request, CompareInputs { left, right }, &cancel);
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Failed, "{result:?}");
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.bytes.basis, Basis::None);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.semantic.basis, Basis::None);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::LimitExceeded));
    assert!(result.changes.is_empty(), "{:?}", result.changes);
    assert_eq!(result.total_changes, None);
    assert!(
        result.errors.iter().any(|error| {
            error.code == ErrorCode::LimitExceeded && error.limit == Some(LimitKind::Time)
        }),
        "expected a Time LimitExceeded error: {:?}",
        result.errors
    );
}

#[test]
fn user_cancel_takes_priority_over_expired_deadline() {
    let limits = Limits {
        time_ms: 5,
        ..Limits::default()
    };
    let request = semantic_request(TextRules::default()).with_limits(limits);

    // The custom Cancel sleeps past the deadline and reports cancellation on
    // its second poll; the engine must report caller cancellation, not timeout.
    let cancel = SleepOnPoll::new(2, 20, true);
    let result = compare_pair(
        &request,
        CompareInputs {
            left: b"alpha\nbeta\n",
            right: b"alpha\ngamma\n",
        },
        &cancel,
    );
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Cancelled, "{result:?}");
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.bytes.basis, Basis::None);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.semantic.basis, Basis::None);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::Cancelled));
    assert!(result.changes.is_empty(), "{:?}", result.changes);
    assert_eq!(result.total_changes, None);
    assert!(
        result.errors.is_empty(),
        "caller cancellation is not an error: {:?}",
        result.errors
    );
}

#[test]
fn semantic_adapter_invoked_flag_tracks_dispatch() {
    let left: &[u8] = b"alpha\nbeta\n";
    let right: &[u8] = b"alpha\ngamma\n";

    // Completed semantic request reaches the adapter.
    let semantic = semantic_request(TextRules::default());
    let done = run_engine(&semantic, left, right);
    assert_engine_valid(&done);
    assert!(done.semantic_adapter_invoked, "{done:?}");
    assert_eq!(done.state, RunState::Completed);

    // Pre-cancelled semantic request never reaches the adapter.
    let cancelled_flag = AtomicBool::new(true);
    let pre = compare_pair(
        &semantic,
        CompareInputs { left, right },
        &cancelled_flag as &dyn Cancel,
    );
    assert_engine_valid(&pre);
    assert_eq!(pre.state, RunState::Cancelled);
    assert!(!pre.semantic_adapter_invoked, "{pre:?}");

    // Read-budget rejection happens before the adapter.
    let budget_limits = Limits {
        read_bytes: 2,
        ..Limits::default()
    };
    let budget_request = semantic_request(TextRules::default()).with_limits(budget_limits);
    let budget = run_engine(&budget_request, left, right);
    assert_engine_valid(&budget);
    assert_eq!(budget.state, RunState::Failed);
    assert!(!budget.semantic_adapter_invoked, "{budget:?}");

    // Exact and Quick requests never dispatch a semantic adapter.
    let mut exact = semantic.clone();
    exact.mode = CompareMode::Exact;
    let exact_result = run_engine(&exact, left, right);
    assert_engine_valid(&exact_result);
    assert!(!exact_result.semantic_adapter_invoked, "{exact_result:?}");
    let mut quick = semantic.clone();
    quick.mode = CompareMode::Quick;
    let quick_result = run_engine(&quick, left, right);
    assert_engine_valid(&quick_result);
    assert!(!quick_result.semantic_adapter_invoked, "{quick_result:?}");

    // Deadline expiry inside the adapter still records the dispatch. Poll 1 is
    // the engine precheck, polls 2-3 are byte verification, poll 4 is the
    // adapter entry check where the deadline is crossed.
    let time_limits = Limits {
        time_ms: 5,
        ..Limits::default()
    };
    let timed_request = semantic_request(TextRules::default()).with_limits(time_limits);
    let timed_cancel = SleepOnPoll::new(4, 20, false);
    let timed = compare_pair(&timed_request, CompareInputs { left, right }, &timed_cancel);
    assert_engine_valid(&timed);
    assert_eq!(timed.state, RunState::Failed, "{timed:?}");
    assert_eq!(timed.coverage.reason, Some(GapReason::LimitExceeded));
    assert!(
        timed.semantic_adapter_invoked,
        "adapter entered before deadline expiry: {timed:?}"
    );

    // Caller cancellation inside the adapter also records the dispatch.
    let cancel_inside = SleepOnPoll::new(4, 20, true);
    let cancelled_inside = compare_pair(&semantic, CompareInputs { left, right }, &cancel_inside);
    assert_engine_valid(&cancelled_inside);
    assert_eq!(cancelled_inside.state, RunState::Cancelled);
    assert!(
        cancelled_inside.semantic_adapter_invoked,
        "adapter entered before caller cancellation: {cancelled_inside:?}"
    );
}

// ---------------------------------------------------------------------------
// Round-3 audit regressions (AUD-007, AUD-019/016, AUD-020, AUD-023, AUD-030).
// ---------------------------------------------------------------------------

/// Build a 1,000-line text where `line` (1-based) is the only differing line.
/// Every line has the shape `line <n>` plus a LF terminator, so line 500 is
/// `line 500\n` (9 bytes).
fn thousand_line_text(different_line: u64, case: bool) -> Vec<u8> {
    let mut text = Vec::with_capacity(9_000);
    for n in 1..=1000u64 {
        let body = if n == different_line && case {
            format!("LINE {n}")
        } else {
            format!("line {n}")
        };
        text.extend_from_slice(body.as_bytes());
        text.push(b'\n');
    }
    text
}

#[test]
fn identical_text_fast_path_returns_equivalent() {
    // AUD-007: identical bytes return Equivalent with no changes and no
    // mappings, even under rules that would transform the lines.
    let rules = TextRules {
        ignore_case: true,
        ignore_all_whitespace: true,
        ..TextRules::default()
    };
    let text = b"Foo Bar\nbaz\n";
    let res = compare_with(text, text, &rules).expect("identical input is valid");
    assert!(res.equivalent, "identical input must be equivalent");
    assert!(
        res.changes.is_empty(),
        "identical input yields no changes: {:?}",
        res.changes
    );
    assert_eq!(
        res.left_mapping.len(),
        2,
        "direct compare_text preserves line mappings"
    );
    assert_eq!(res.right_mapping, res.left_mapping);

    // Engine-level: the fast path still reports Equivalent, invokes the
    // adapter and reports total_changes = Some(0).
    let request = semantic_request(TextRules::default());
    let result = run_engine(&request, text, text);
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.semantic.basis, Basis::TextRules);
    assert!(result.semantic_adapter_invoked, "{result:?}");
    assert_eq!(result.total_changes, Some(0));
    assert!(result.changes.is_empty());
    assert!(result.bytes.verdict == BytesVerdict::Same);
}

#[test]
fn identical_text_fast_path_still_validates() {
    // AUD-007: the fast path never skips validation. An invalid regex is
    // still reported as InvalidRule even when both inputs are identical.
    let bad_rules = TextRules {
        replacements: vec![RegexReplacement {
            pattern: "(".to_string(),
            replacement: "x".to_string(),
        }],
        ..TextRules::default()
    };
    let flag = AtomicBool::new(false);
    let err = compare_text(b"a\n", b"a\n", &bad_rules, &Limits::default(), &flag)
        .expect_err("invalid regex is invalid even for identical input");
    assert!(matches!(err, TextFailure::InvalidRule { .. }), "{err:?}");

    // Bad UTF-8 on identical input still fails with DecodeError.
    let flag = AtomicBool::new(false);
    let err = compare_text(
        &[0xFF],
        &[0xFF],
        &TextRules::default(),
        &Limits::default(),
        &flag,
    )
    .expect_err("invalid UTF-8 fails even when identical");
    let (side, span, _) = expect_decode_error(err);
    assert_eq!(side, Side::Left);
    assert_eq!(span, ByteSpan::new(0, 1));

    // A line body over the decode budget fails even when identical.
    let limits = Limits {
        decode_item_bytes: 4,
        ..Limits::default()
    };
    let flag = AtomicBool::new(false);
    let err = compare_text(
        b"12345\n",
        b"12345\n",
        &TextRules::default(),
        &limits,
        &flag,
    )
    .expect_err("decode budget enforced on identical input");
    let (kind, side, span, _) = expect_limit_exceeded(err);
    assert_eq!(kind, LimitKind::DecodeItemBytes);
    assert_eq!(side, Some(Side::Left));
    assert_eq!(span, Some(ByteSpan::new(0, 6)));

    // Engine-level: identical input over the decode budget fails with the
    // decode-item limit rather than reporting equivalence.
    let request = semantic_request(TextRules::default()).with_limits(limits);
    let result = run_engine(&request, b"12345\n", b"12345\n");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert!(result.errors.iter().any(|error| {
        error.code == ErrorCode::LimitExceeded && error.limit == Some(LimitKind::DecodeItemBytes)
    }));
}

#[test]
fn chained_regex_expansion_is_budget_limited() {
    // AUD-020: a rule chain that amplifies a line past decode_item_bytes
    // must fail with LimitExceeded instead of allocating without bound.
    // Each replacement doubles the line, so after three steps a 1-byte body
    // is 8 characters, far past the budget of 4.
    let rules = TextRules {
        replacements: vec![
            RegexReplacement {
                pattern: "a".to_string(),
                replacement: "aa".to_string(),
            },
            RegexReplacement {
                pattern: "a".to_string(),
                replacement: "aa".to_string(),
            },
            RegexReplacement {
                pattern: "a".to_string(),
                replacement: "aa".to_string(),
            },
        ],
        ..TextRules::default()
    };
    let limits = Limits {
        decode_item_bytes: 4,
        ..Limits::default()
    };
    let flag = AtomicBool::new(false);
    let err = compare_text(b"a\n", b"a\n", &rules, &limits, &flag)
        .expect_err("chained expansion exceeds decode budget");
    let (kind, side, span, message) = expect_limit_exceeded(err);
    assert_eq!(kind, LimitKind::DecodeItemBytes);
    assert_eq!(side, Some(Side::Left));
    assert_eq!(span, Some(ByteSpan::new(0, 2)), "raw line span reported");
    assert!(message.contains("decode_item_bytes"), "{message}");

    // Engine-level: the failure surfaces as a Failed result with the
    // decode-item limit error.
    let request = semantic_request(rules).with_limits(limits);
    let result = run_engine(&request, b"a\n", b"a\n");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Failed);
    assert!(result.errors.iter().any(|error| {
        error.code == ErrorCode::LimitExceeded
            && error.limit == Some(LimitKind::DecodeItemBytes)
            && error.side == Some(Side::Left)
    }));

    // A budget that fits the final expansion does not fail: one doubling
    // step turns 1 character into 2, which fits a budget of 4.
    let single = TextRules {
        replacements: vec![RegexReplacement {
            pattern: "a".to_string(),
            replacement: "aa".to_string(),
        }],
        ..TextRules::default()
    };
    let fits = Limits {
        decode_item_bytes: 4,
        ..Limits::default()
    };
    let res = compare_text(b"a\n", b"a\n", &single, &fits, &flag).expect("budget fits");
    assert!(res.equivalent);
}

#[test]
fn same_hunk_minor_change_is_located_per_line() {
    // AUD-023: a 1,000-line text where only line 500 differs in case must
    // report one Minor change located at line 500 with its exact span, not
    // one giant change covering the whole aligned hunk.
    let left = thousand_line_text(500, false);
    let right = thousand_line_text(500, true);
    let rules = TextRules {
        ignore_case: true,
        ..TextRules::default()
    };
    let res = compare_with(&left, &right, &rules).expect("valid UTF-8");
    assert!(res.equivalent, "case-only diff is equivalent: {res:?}");
    assert_eq!(
        res.changes.len(),
        1,
        "exactly one Minor change for the single differing line: {:?}",
        res.changes
    );
    let change = &res.changes[0];
    assert_eq!(change.importance, Importance::Minor);
    assert_eq!(change.kind, ChangeKind::Changed);

    // Line 500 starts after lines 1..=499: lines 1..=9 are 7 bytes each
    // ("line N\n"), lines 10..=99 are 8 bytes each ("line NN\n"), and lines
    // 100..=499 are 9 bytes each ("line NNN\n"), so the offset is
    // 9*7 + 90*8 + 400*9 = 4383. "LINE 500\n" is 9 bytes, so the span is
    // [4383, 4392).
    let expected_start = 9 * 7 + 90 * 8 + 400 * 9;
    let expected_end = expected_start + 9;
    let left_loc = change.left.as_ref().expect("left location");
    let right_loc = change.right.as_ref().expect("right location");
    assert_eq!(
        left_loc.line,
        Some(500),
        "change must be located at line 500, got {left_loc:?}"
    );
    assert_eq!(
        left_loc.span,
        ByteSpan::new(expected_start as u64, expected_end as u64)
    );
    assert_eq!(right_loc.line, Some(500));
    assert_eq!(
        right_loc.span,
        ByteSpan::new(expected_start as u64, expected_end as u64)
    );

    // The raw slice at the reported span is exactly the differing line.
    assert_eq!(
        &left[left_loc.span.start as usize..left_loc.span.end as usize],
        b"line 500\n"
    );
    assert_eq!(
        &right[right_loc.span.start as usize..right_loc.span.end as usize],
        b"LINE 500\n"
    );

    // Two separated differing lines produce two separate Minor changes.
    let left2 = thousand_line_text(500, false);
    let mut right2 = thousand_line_text(500, true);
    // Replace line 900 too. Line 900 starts after lines 1..=899: lines
    // 1..=9 are 7 bytes each, lines 10..=99 are 8 bytes each, and lines
    // 100..=899 are 9 bytes each (800 lines), so the offset is
    // 9*7 + 90*8 + 800*9 = 7983 and "LINE 900\n" is 9 bytes long.
    let start900 = 9 * 7 + 90 * 8 + 800 * 9;
    right2.splice(start900..start900 + 9, b"LINE 900\n".iter().copied());
    let res2 = compare_with(&left2, &right2, &rules).expect("valid UTF-8");
    assert!(res2.equivalent);
    assert_eq!(res2.changes.len(), 2, "two runs: {:?}", res2.changes);
    assert_eq!(res2.changes[0].left.as_ref().unwrap().line, Some(500));
    assert_eq!(res2.changes[1].left.as_ref().unwrap().line, Some(900));

    // Without the rule, the same input is a Major difference (control).
    let strict = compare_with(&left, &right, &TextRules::default()).expect("valid UTF-8");
    assert!(!strict.equivalent);
    assert!(strict
        .changes
        .iter()
        .any(|c| c.importance == Importance::Major));
}

#[test]
fn maximal_time_budget_never_panics() {
    // AUD-030: time_ms = u64::MAX must not overflow the platform Instant
    // arithmetic. The deadline becomes unreachable (no deadline), so the
    // comparison completes normally.
    let limits = Limits {
        time_ms: u64::MAX,
        ..Limits::default()
    };
    let request = semantic_request(TextRules::default()).with_limits(limits);
    let result = run_engine(&request, b"alpha\nbeta\n", b"alpha\ngamma\n");
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Completed, "{result:?}");
    assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
    assert!(result.errors.is_empty(), "{:?}", result.errors);

    // Identical input with the maximal budget also completes.
    let same = run_engine(&request, b"alpha\n", b"alpha\n");
    assert_engine_valid(&same);
    assert_eq!(same.state, RunState::Completed, "{same:?}");
    assert_eq!(same.semantic.verdict, SemanticVerdict::Equivalent);
}

#[test]
fn mixed_minor_and_major_differences_are_different() {
    // AUD-019 / Mutant M02: a text containing BOTH a Minor (case-only,
    // rule-explained) difference and a Major (content) difference must be
    // reported as Different, never Equivalent.
    let left: &[u8] = b"Foo\nbar\nbaz\n";
    let right: &[u8] = b"foo\nbar\nQUX\n";
    let rules = TextRules {
        ignore_case: true,
        ..TextRules::default()
    };
    let res = compare_with(left, right, &rules).expect("valid UTF-8");
    assert!(
        !res.equivalent,
        "a Major difference must make the verdict Different: {res:?}"
    );
    assert!(
        res.changes
            .iter()
            .any(|c| c.importance == Importance::Major),
        "expected a Major change: {:?}",
        res.changes
    );
    assert!(
        res.changes
            .iter()
            .any(|c| c.importance == Importance::Minor),
        "expected the rule-explained Minor change: {:?}",
        res.changes
    );

    // Engine-level: the semantic verdict is Different even though one of the
    // changes is Minor.
    let request = semantic_request(rules.clone());
    let result = run_engine(&request, left, right);
    assert_engine_valid(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
    assert!(result
        .changes
        .iter()
        .any(|c| c.importance == Importance::Major));

    // Case-only difference alone stays Equivalent (control).
    let case_only = compare_with(b"Foo\nbar\n", b"foo\nbar\n", &rules).expect("valid UTF-8");
    assert!(case_only.equivalent);
}

#[test]
fn cancellation_is_polled_during_same_hunk_scan() {
    // AUD-019: the per-line scan of a Same hunk polls cancellation, so a
    // large rule-ignored difference stops promptly.
    let left = thousand_line_text(500, false);
    let right = thousand_line_text(500, true);
    let rules = TextRules {
        ignore_case: true,
        ..TextRules::default()
    };
    let cancel = CancelAfter {
        polls: AtomicUsize::new(0),
        after: 3,
    };
    let err = compare_text(&left, &right, &rules, &Limits::default(), &cancel)
        .expect_err("cancelled during the Same-hunk scan");
    assert_eq!(err, TextFailure::Cancelled);
}
