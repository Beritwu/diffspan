//! Integration tests for the canonical change-facts consumer surface of
//! `diff_sdk::change_facts`.
//!
//! These tests exercise only the public API (`diff_sdk`, the re-exported
//! `diff_core` types, `serde_json`, `std`) with no feature gates, so the file
//! compiles and passes identically with `--all-features` and with
//! `--no-default-features`.
//!
//! Coverage:
//!
//! * A real `diff_sdk::compare` response bridges into a verifiable
//!   [`ChangeFactsEnvelope`] that survives a full `WithSourcesAndRules` replay.
//! * A `LocatorPairReport` preserves non-BMP record keys and duplicate-key
//!   preservation tokens, and a single-key mutation is detected by replay.
//! * Independent replay detects single-byte side mutations, side swaps, rule
//!   changes, and covered-field swaps.
//! * Preview truncation, partial coverage, and cancellation never promote to a
//!   full-recomputation claim.
//! * Absolute host paths in locators are refused by the builder, and leaked
//!   diagnostics are sanitized so no secret survives in `relative_diagnostics`.
//! * Replay modes cleanly separate summary-only validation from full
//!   recomputation.

use diff_core::ContentRevision;
use diff_sdk::change_facts::{
    build_facts_envelope, facts_from_compare_response, facts_from_locator_report, is_machine_code,
    sanitize_diagnostic, verify_facts_replay, ChangeFactsEnvelope, FactsInput, LocatorRef,
    ReplayMode, ReplayVerdict, FACTS_SCHEMA_VERSION, REDACTED_ABSOLUTE_PATH_CODE,
};
use diff_sdk::locators::{ByteSpan, CoverageScope, LocatorPairReport, SourceLocator};
use diff_sdk::{
    compare, ByteInput, CompareInput, CompareMode, CompareOutcome, CompareRequest, SdkRequest,
    SourceInput,
};

const ALGO: &str = "compare-all/1";
const LEFT: &[u8] = b"alpha\nbeta\n";
const RIGHT: &[u8] = b"alpha\ngamma\n";
const RULES: &[u8] = b"rules v1";

/// Re-encode a non-BMP key as its duplicate-preservation tokens so repeated
/// keys stay positionally distinct (mirrors the engine's dedup convention).
fn dup_tokens(key: &str, total: usize) -> String {
    format!("{}#{total}", key)
}

fn sdk_request() -> SdkRequest {
    SdkRequest {
        format: None,
        request: CompareRequest::new(
            "consumer-bridge-1",
            "data/demo.txt",
            CompareMode::Semantic,
            SourceInput::new("left/demo.txt"),
            SourceInput::new("right/demo.txt"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8(std::str::from_utf8(LEFT).unwrap()),
            right: ByteInput::utf8(std::str::from_utf8(RIGHT).unwrap()),
        },
    }
}

fn base_input() -> FactsInput {
    FactsInput {
        algorithm_version: ALGO.to_string(),
        left_bytes: LEFT.to_vec(),
        right_bytes: RIGHT.to_vec(),
        rule_bytes: RULES.to_vec(),
        covered_full: true,
        missing_pages: 0,
        cancelled: false,
        known_rule_version: true,
        locators: vec![LocatorRef {
            rel_path: "data/left.txt".to_string(),
            start: 0,
            end: 6,
            key: Some("row-1".to_string()),
        }],
        diagnostics: vec!["column total changed by 1".to_string()],
        error_codes: vec!["E1001".to_string()],
    }
}

fn source_locator(rel_path: &str, span: (u64, u64), record_key: Option<String>) -> SourceLocator {
    SourceLocator {
        input_revision: ContentRevision::of_bytes(LEFT),
        rel_path: rel_path.to_string(),
        byte_span: ByteSpan {
            start: span.0,
            end: span.1,
        },
        line_span: None,
        record_key,
        scope: CoverageScope::FullObject,
    }
}

fn locator_report(
    coverage: CoverageScope,
    diffs: Vec<(Option<SourceLocator>, Option<SourceLocator>, String)>,
) -> LocatorPairReport {
    LocatorPairReport {
        coverage,
        verified_equal: None,
        full_revision_left: ContentRevision::of_bytes(LEFT),
        full_revision_right: ContentRevision::of_bytes(RIGHT),
        diffs,
    }
}

fn tamper_field(verdict: &ReplayVerdict) -> Option<&str> {
    match verdict {
        ReplayVerdict::TamperDetected { field } => Some(field),
        _ => None,
    }
}

/// Role: consumer. A real `diff_sdk::compare` result must bridge through
/// `facts_from_compare_response` into an envelope that verifies under full
/// recomputation with the exact side and rule bytes used to produce it.
#[test]
fn consumer_bridges_compare_response_into_verifiable_facts_envelope() {
    let response = compare(&sdk_request());
    assert!(
        matches!(&response.outcome, CompareOutcome::Pair { .. }),
        "inline text pair must produce a Pair outcome"
    );
    let env = facts_from_compare_response(&response, LEFT, RIGHT, RULES)
        .expect("compare response bridges into a valid envelope");
    assert_eq!(env.schema_version, FACTS_SCHEMA_VERSION);
    assert_eq!(env.left_revision, ContentRevision::of_bytes(LEFT));
    assert_eq!(env.right_revision, ContentRevision::of_bytes(RIGHT));
    assert_eq!(env.rule_digest, ContentRevision::of_bytes(RULES));
    assert!(
        env.covered_full,
        "completed full comparison must cover everything"
    );
    assert!(!env.cancelled);
    assert!(
        !env.locators.is_empty(),
        "located change must produce a locator"
    );
    assert_eq!(
        verify_facts_replay(
            &env,
            ReplayMode::WithSourcesAndRules,
            Some(LEFT),
            Some(RIGHT),
            Some(RULES)
        ),
        ReplayVerdict::VerifiedFullRecomputation
    );
    // The wire form must round-trip without losing any field.
    let json = serde_json::to_string(&env).unwrap();
    let decoded: ChangeFactsEnvelope = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, env);
}

/// Role: source_location. Non-BMP record keys and duplicate-key preservation
/// tokens survive the locator-report bridge verbatim, and a single-key
/// mutation is caught by replay as an `output_digest` mismatch.
#[test]
fn source_locator_report_preserves_non_bmp_and_duplicate_keys_in_facts() {
    let left_loc = source_locator("data/keys.txt", (6, 11), Some("🔑".to_string()));
    let dup_a = source_locator("data/keys.txt", (11, 16), Some(dup_tokens("dup", 1)));
    let dup_b = source_locator("data/keys.txt", (16, 21), Some(dup_tokens("dup", 2)));
    let report = locator_report(
        CoverageScope::FullObject,
        vec![
            (Some(left_loc), None, "key row differs".to_string()),
            (Some(dup_a), None, "dup row #1 differs".to_string()),
            (Some(dup_b), None, "dup row #2 differs".to_string()),
        ],
    );
    let env = facts_from_locator_report(ALGO, &report, LEFT, RIGHT, RULES, &[], &[])
        .expect("locator report bridges into a valid envelope");
    assert_eq!(env.schema_version, FACTS_SCHEMA_VERSION);
    assert_eq!(env.locators.len(), 3);
    // Non-BMP key preserved verbatim (4 UTF-16 code units / 1 code point).
    assert_eq!(env.locators[0].key.as_deref(), Some("🔑"));
    // Duplicate keys keep their positional preservation tokens.
    assert_eq!(env.locators[1].key.as_deref(), Some("dup#1"));
    assert_eq!(env.locators[2].key.as_deref(), Some("dup#2"));
    assert_eq!(
        verify_facts_replay(
            &env,
            ReplayMode::WithSourcesAndRules,
            Some(LEFT),
            Some(RIGHT),
            Some(RULES)
        ),
        ReplayVerdict::VerifiedFullRecomputation
    );
    // Single-key mutation: flip one character of the non-BMP key. Mutating a
    // covered field invalidates the self-digest, so replay reports it.
    let mut tampered = env.clone();
    let key = tampered.locators[0].key.as_mut().unwrap();
    let mut chars = key.chars();
    let first = chars.next().unwrap();
    let replacement = if first == '\u{1F511}' {
        '\u{1F512}'
    } else {
        '\u{1F511}'
    };
    key.replace_range(0..first.len_utf8(), &replacement.to_string());
    assert_eq!(
        tamper_field(&verify_facts_replay(
            &tampered,
            ReplayMode::SummaryOnly,
            None,
            None,
            None,
        )),
        Some("output_digest")
    );
    // A rebuilt envelope carrying a mutated key yields a different digest.
    let rebuilt = facts_from_locator_report(
        ALGO,
        &locator_report(
            CoverageScope::FullObject,
            vec![(
                Some(source_locator(
                    "data/keys.txt",
                    (6, 11),
                    Some(replacement.to_string()),
                )),
                None,
                "key row differs".to_string(),
            )],
        ),
        LEFT,
        RIGHT,
        RULES,
        &[],
        &[],
    )
    .unwrap();
    assert_ne!(rebuilt.output_digest, env.output_digest);
}

/// Role: independent_replay. Every covered input — both sides, the rule set,
/// and envelope fields — must fail replay with a machine-readable field name
/// when it no longer matches the recorded revision.
#[test]
fn independent_replay_detects_single_byte_side_swap_and_rule_changes() {
    let env = build_facts_envelope(&base_input()).unwrap();
    // Single-byte mutation inside the left source.
    let mut left = LEFT.to_vec();
    left[6] = b'B';
    assert_eq!(
        tamper_field(&verify_facts_replay(
            &env,
            ReplayMode::WithSources,
            Some(&left),
            Some(RIGHT),
            None
        )),
        Some("left_revision")
    );
    // Single-byte mutation inside the right source.
    let mut right = RIGHT.to_vec();
    right[6] = b'G';
    assert_eq!(
        tamper_field(&verify_facts_replay(
            &env,
            ReplayMode::WithSources,
            Some(LEFT),
            Some(&right),
            None
        )),
        Some("right_revision")
    );
    // Rule mutation under WithSourcesAndRules.
    assert_eq!(
        tamper_field(&verify_facts_replay(
            &env,
            ReplayMode::WithSourcesAndRules,
            Some(LEFT),
            Some(RIGHT),
            Some(b"rules v2")
        )),
        Some("rule_digest")
    );
    // Side swap: feeding swapped input bytes against an untampered envelope
    // catches `left_revision` mismatch immediately; tampering revisions in the
    // envelope without re-hashing is caught by `output_digest`.
    assert_eq!(
        tamper_field(&verify_facts_replay(
            &env,
            ReplayMode::WithSources,
            Some(RIGHT),
            Some(LEFT),
            None
        )),
        Some("left_revision")
    );
    // Covered-field tamper: changing a covered field alters the canonical
    // encoding, so the self-digest no longer matches.
    let mut field_tamper = env.clone();
    field_tamper.missing_pages = 1;
    assert_eq!(
        tamper_field(&verify_facts_replay(
            &field_tamper,
            ReplayMode::SummaryOnly,
            None,
            None,
            None
        )),
        Some("output_digest")
    );
}

/// Role: missing_page. Preview-truncated reports, partial coverage, and
/// cancellation must block a full-recomputation claim with a machine-readable
/// reason instead of silently verifying.
#[test]
fn missing_pages_preview_and_cancel_block_full_recomputation_claim() {
    // Preview-truncated locator report: truncated tail forces non-zero
    // missing pages and blocks the claim.
    let preview = locator_report(
        CoverageScope::PreviewLines {
            limit_lines: 1,
            truncated_tail: true,
        },
        vec![(
            Some(source_locator("data/demo.txt", (0, 6), None)),
            None,
            "line 1 differs".to_string(),
        )],
    );
    let env = facts_from_locator_report(ALGO, &preview, LEFT, RIGHT, RULES, &[], &[])
        .expect("preview report bridges cleanly");
    assert!(!env.covered_full);
    assert_eq!(env.missing_pages, 1);
    assert!(matches!(
        verify_facts_replay(
            &env,
            ReplayMode::WithSourcesAndRules,
            Some(LEFT),
            Some(RIGHT),
            Some(RULES)
        ),
        ReplayVerdict::CannotClaimFullRecomputation { reason } if reason == "missing_pages"
    ));
    // Partial coverage with zero missing pages: still blocks, as
    // `partial_coverage`, even when every byte is supplied.
    let partial = FactsInput {
        covered_full: false,
        missing_pages: 0,
        ..base_input()
    };
    let env = build_facts_envelope(&partial).unwrap();
    assert!(matches!(
        verify_facts_replay(
            &env,
            ReplayMode::WithSourcesAndRules,
            Some(LEFT),
            Some(RIGHT),
            Some(RULES)
        ),
        ReplayVerdict::CannotClaimFullRecomputation { reason } if reason == "partial_coverage"
    ));
    // Cancelled run: the builder accepts `cancelled` only with partial
    // coverage; the verifier then blocks with `cancelled_run`.
    let cancelled = FactsInput {
        covered_full: false,
        cancelled: true,
        ..base_input()
    };
    let env = build_facts_envelope(&cancelled).unwrap();
    assert!(env.cancelled);
    let verdict = verify_facts_replay(
        &env,
        ReplayMode::WithSourcesAndRules,
        Some(LEFT),
        Some(RIGHT),
        Some(RULES),
    );
    assert!(!matches!(verdict, ReplayVerdict::VerifiedFullRecomputation));
    assert!(matches!(
        verdict,
        ReplayVerdict::CannotClaimFullRecomputation { reason } if reason == "cancelled_run"
    ));
    // Unknown rule version: the builder refuses it outright, so no envelope
    // with an unknown rule version can ever claim full recomputation.
    let unknown = FactsInput {
        known_rule_version: false,
        ..base_input()
    };
    assert_eq!(
        build_facts_envelope(&unknown).unwrap_err(),
        "unknown_rule_version"
    );
    // And a fully-covering envelope never claims full recomputation under
    // SummaryOnly, whatever the supplied material.
    let full = build_facts_envelope(&base_input()).unwrap();
    assert!(matches!(
        verify_facts_replay(
            &full,
            ReplayMode::SummaryOnly,
            Some(LEFT),
            Some(RIGHT),
            Some(RULES)
        ),
        ReplayVerdict::SummaryValidOnly
    ));
}

/// Role: failure. Absolute host paths in locator refs are refused by the
/// builder; leaked diagnostics are sanitized so no secret survives; and
/// non-machine error codes never reach the envelope.
#[test]
fn disclosure_guard_blocks_abs_paths_and_sanitizes_leaked_diagnostics() {
    // Absolute Windows path in a locator ref: refused at build time.
    let mut input = base_input();
    input.locators = vec![LocatorRef {
        rel_path: "C:\\Users\\alice\\secret.txt".to_string(),
        start: 0,
        end: 1,
        key: None,
    }];
    assert_eq!(
        build_facts_envelope(&input).unwrap_err(),
        "absolute_path_in_locator"
    );
    // Absolute Unix home path: also refused.
    let mut input = base_input();
    input.locators = vec![LocatorRef {
        rel_path: "/Users/alice/secret.txt".to_string(),
        start: 0,
        end: 1,
        key: None,
    }];
    assert_eq!(
        build_facts_envelope(&input).unwrap_err(),
        "absolute_path_in_locator"
    );
    // Non-machine error code: refused rather than published.
    let mut input = base_input();
    input.error_codes = vec!["failed at C:\\x.csv".to_string()];
    assert_eq!(
        build_facts_envelope(&input).unwrap_err(),
        "non_machine_error_code"
    );
    assert!(!is_machine_code("failed at C:\\x.csv"));
    assert!(is_machine_code("decode_error"));
    // Diagnostics carrying secrets are sanitized, never propagated raw.
    let mut input = base_input();
    input.diagnostics = vec![
        "token API_TOKEN=xyz123 leaked".to_string(),
        "cannot open C:\\secret\\a.csv".to_string(),
    ];
    let env = build_facts_envelope(&input).unwrap();
    assert_eq!(
        env.relative_diagnostics[0],
        "token [REDACTED_SECRET] leaked"
    );
    assert_eq!(
        env.relative_diagnostics[1],
        format!("cannot open {REDACTED_ABSOLUTE_PATH_CODE}")
    );
    for line in &env.relative_diagnostics {
        assert!(!line.contains("xyz123"));
        assert!(!line.contains("alice"));
        assert!(!line.contains("C:\\") && !line.contains("c:/"));
    }
    // The sanitizer flags both leak classes directly.
    assert!(sanitize_diagnostic("API_TOKEN=xyz123").was_redacted);
    assert!(sanitize_diagnostic("see C:\\secret\\a.csv now").was_redacted);
}

/// Role: sdk. Replay modes must separate summary-only validation from full
/// recomputation: withholding material downgrades cleanly, never over-claims,
/// and never under-claims a verified full recomputation when everything is
/// supplied.
#[test]
fn sdk_replay_modes_separate_summary_only_from_full_recomputation() {
    let env = build_facts_envelope(&base_input()).unwrap();
    // SummaryOnly validates self-consistency but recomputes nothing.
    assert!(matches!(
        verify_facts_replay(&env, ReplayMode::SummaryOnly, None, None, None),
        ReplayVerdict::SummaryValidOnly
    ));
    assert!(matches!(
        verify_facts_replay(
            &env,
            ReplayMode::SummaryOnly,
            Some(LEFT),
            Some(RIGHT),
            Some(RULES)
        ),
        ReplayVerdict::SummaryValidOnly
    ));
    // WithSources with sources supplied verifies fully; rules are not part of
    // this mode, so withholding them is irrelevant here.
    assert_eq!(
        verify_facts_replay(&env, ReplayMode::WithSources, Some(LEFT), Some(RIGHT), None),
        ReplayVerdict::VerifiedFullRecomputation
    );
    // WithSources without sources downgrades to summary-only.
    assert!(matches!(
        verify_facts_replay(&env, ReplayMode::WithSources, None, Some(RIGHT), None),
        ReplayVerdict::SummaryValidOnly
    ));
    // WithSourcesAndRules with every material supplied verifies fully.
    assert_eq!(
        verify_facts_replay(
            &env,
            ReplayMode::WithSourcesAndRules,
            Some(LEFT),
            Some(RIGHT),
            Some(RULES)
        ),
        ReplayVerdict::VerifiedFullRecomputation
    );
    // WithSourcesAndRules with withheld rule bytes downgrades to summary-only.
    assert!(matches!(
        verify_facts_replay(
            &env,
            ReplayMode::WithSourcesAndRules,
            Some(LEFT),
            Some(RIGHT),
            None
        ),
        ReplayVerdict::SummaryValidOnly
    ));
    // No mode ever returns VerifiedFullRecomputation for an inconsistent
    // envelope: a tampered field fails self-consistency first.
    let mut tampered = env.clone();
    tampered.covered_full = false;
    for mode in [
        ReplayMode::SummaryOnly,
        ReplayMode::WithSources,
        ReplayMode::WithSourcesAndRules,
    ] {
        assert!(matches!(
            verify_facts_replay(
                &tampered,
                mode,
                Some(LEFT),
                Some(RIGHT),
                Some(RULES)
            ),
            ReplayVerdict::TamperDetected { field } if field == "output_digest"
        ));
    }
}
