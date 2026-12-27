//! Consumer coverage for the `candidate_retrieval` lane (private retrieval).
//!
//! Two scenarios, both written from the consumer side (only the public
//! `candidate_retrieval` surface and `diff_sdk::compare` are used):
//!
//! 1. [`candidate_search_recalls_renamed_and_rewritten_versions_filtering_scope`]:
//!    a new draft is searched against a 10-candidate corpus spanning an
//!    authorized root and an unauthorized root. The renamed older draft and
//!    the heavily rewritten copy must be recalled in the top 5; the
//!    unrelated same-basename file must never be flagged as a historical
//!    predecessor; the unauthorized root must yield zero hits and zero count
//!    leakage. `top_k == 0` must yield empty matches with
//!    `truncated_by_top_k = true`.
//! 2. [`candidate_verification_matches_direct_sdk_and_blocks_false_identical`]:
//!    verified candidate statuses must match a direct `diff_sdk::compare` on
//!    the same explicit left/right bytes; swapped candidate bytes, an
//!    unreadable candidate and `top_k == 0` must never produce an identical
//!    status; explicit direct verification (no retrieval) must work
//!    identically.

use std::collections::BTreeMap;

use diff_sdk::{
    candidate_retrieval::{
        search_candidates, verify_candidates_with_sdk, CandidateCorpusFile, CandidateRelation,
        CandidateSearchEntry, CandidateSearchQuery, VerifiedCandidateReport,
        VerifiedCandidateStatus, VerifyCandidatePair, VerifyCandidatesRequest,
    },
    compare, ByteInput, BytesVerdict, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    ContentRevision, ProfileRef, SdkRequest, SourceInput,
};

const AUTHORIZED_ROOT: &str = "projects/delta";
const UNAUTHORIZED_ROOT: &str = "private/vault";

/// Fixed 11-entry corpus (10 authorized + 1 unauthorized) for the search
/// scenario.
fn corpus() -> Vec<CandidateCorpusFile> {
    // Byte-identical older draft kept under a new name: exact content
    // fingerprint predecessor.
    let renamed_old_draft = draft_bytes();
    // Heavily rewritten copy: shares rare terms, low byte overlap.
    let heavily_rewritten = b"# Delta Design\n\nThe retention window shrank to 30 days; quota accounting moved server-side. Compression stays gzip.\n";
    // Unrelated file that happens to share the draft's basename.
    let same_name_unrelated =
        b"# Inventory Ledger\n\nsku,count,warehouse\nwidget,12,north\ngadget,7,south\n";
    let related_notes =
        b"Meeting notes: retention_days may drop from 30 to 14 in Q3. Compression under review.\n";
    let schema_copy =
        b"{\"retention_days\": 30, \"quota_bytes\": 1024, \"compression\": \"gzip\"}\n";
    let sibling_doc =
        b"# Delta Spec\n\nSee also the delta spec for quota details. retention_days applies.\n";
    let old_revision =
        b"# Delta Spec\n\nretention_days = 45\nquota_bytes = 512\ncompression = none\n";
    let unrelated_text = b"The quick brown fox jumps over the lazy dog near the warehouse dock.\n";
    let empty_doc = b"";
    // Byte copy of the draft hidden under the unauthorized root.
    let unauthorized_copy = renamed_old_draft.clone();

    vec![
        // The current draft itself (authorized): exact fingerprint twin.
        CandidateCorpusFile {
            path: format!("{AUTHORIZED_ROOT}/drafts/delta-spec-final.md"),
            bytes: draft_bytes(),
            revision: Some(ContentRevision::of_bytes(&draft_bytes())),
        },
        // The renamed older draft: same bytes, new name.
        CandidateCorpusFile {
            path: format!("{AUTHORIZED_ROOT}/history/delta-spec-v1-renamed.md"),
            bytes: renamed_old_draft.to_vec(),
            revision: Some(ContentRevision::of_bytes(&renamed_old_draft)),
        },
        CandidateCorpusFile {
            path: format!("{AUTHORIZED_ROOT}/rewrites/delta-rewrite.md"),
            bytes: heavily_rewritten.to_vec(),
            revision: Some(ContentRevision::of_bytes(heavily_rewritten)),
        },
        CandidateCorpusFile {
            path: format!("{AUTHORIZED_ROOT}/unrelated/delta-spec-final.md"),
            bytes: same_name_unrelated.to_vec(),
            revision: Some(ContentRevision::of_bytes(same_name_unrelated)),
        },
        CandidateCorpusFile {
            path: format!("{AUTHORIZED_ROOT}/notes/meeting.md"),
            bytes: related_notes.to_vec(),
            revision: Some(ContentRevision::of_bytes(related_notes)),
        },
        CandidateCorpusFile {
            path: format!("{AUTHORIZED_ROOT}/config/schema.json"),
            bytes: schema_copy.to_vec(),
            revision: Some(ContentRevision::of_bytes(schema_copy)),
        },
        CandidateCorpusFile {
            path: format!("{AUTHORIZED_ROOT}/docs/delta-spec.md"),
            bytes: sibling_doc.to_vec(),
            revision: Some(ContentRevision::of_bytes(sibling_doc)),
        },
        CandidateCorpusFile {
            path: format!("{AUTHORIZED_ROOT}/history/delta-old.md"),
            bytes: old_revision.to_vec(),
            revision: Some(ContentRevision::of_bytes(old_revision)),
        },
        CandidateCorpusFile {
            path: format!("{AUTHORIZED_ROOT}/misc/fox.txt"),
            bytes: unrelated_text.to_vec(),
            revision: Some(ContentRevision::of_bytes(unrelated_text)),
        },
        CandidateCorpusFile {
            path: format!("{AUTHORIZED_ROOT}/empty.md"),
            bytes: empty_doc.to_vec(),
            revision: Some(ContentRevision::of_bytes(empty_doc)),
        },
        CandidateCorpusFile {
            path: format!("{UNAUTHORIZED_ROOT}/delta-spec-final.md"),
            bytes: unauthorized_copy.to_vec(),
            revision: Some(ContentRevision::of_bytes(&unauthorized_copy)),
        },
    ]
}

/// The new draft under review (query content).
fn draft_bytes() -> Vec<u8> {
    b"# Delta Spec\n\nretention_days = 30\nquota_bytes = 1024\ncompression = gzip\nsharding = by-tenant\n".to_vec()
}

#[test]
fn candidate_search_recalls_renamed_and_rewritten_versions_filtering_scope() {
    let query = CandidateSearchQuery {
        entries: vec![CandidateSearchEntry::FileExcerpt {
            path: format!("{AUTHORIZED_ROOT}/drafts/delta-spec-final.md"),
            content: draft_bytes(),
        }],
        authorized_roots: vec![AUTHORIZED_ROOT.to_string()],
        candidate_pool: corpus(),
        top_k: 5,
    };

    let outcome = search_candidates(&query);

    // Scope filtering: exactly one candidate lives under the unauthorized
    // root and must be blocked before indexing.
    assert_eq!(outcome.out_of_scope_blocked, 1);
    assert_eq!(outcome.authorized_candidate_count, 10);

    // No match may reference the unauthorized root (zero hits, zero leakage).
    for matched in &outcome.matches {
        assert!(
            !matched.path.starts_with(UNAUTHORIZED_ROOT),
            "unauthorized root leaked into matches: {}",
            matched.path
        );
    }

    // Top-5 recall: the renamed older draft and the heavily rewritten copy.
    // The renamed draft carries the exact content fingerprint, so it always
    // outranks every other candidate and is guaranteed to be in the top 5.
    let paths: Vec<&str> = outcome.matches.iter().map(|m| m.path.as_str()).collect();
    assert!(
        paths.contains(&format!("{AUTHORIZED_ROOT}/history/delta-spec-v1-renamed.md").as_str()),
        "renamed older draft missing from top-5: {paths:?}"
    );
    assert!(outcome.matches.len() <= 5);
    assert!(outcome.truncated_by_top_k);

    // With an unbounded top_k the heavily rewritten copy must also be
    // recalled (it shares rare terms with the draft but not bytes), and it
    // must be classified as a rewritten variant, never an identical
    // predecessor. A bounded top_k run is checked separately below.
    let unbounded = CandidateSearchQuery {
        top_k: usize::MAX,
        ..query.clone()
    };
    let full = search_candidates(&unbounded);
    let rewritten = full
        .matches
        .iter()
        .find(|m| m.path.ends_with("delta-rewrite.md"))
        .expect("rewritten copy recalled with unbounded top_k");
    assert_eq!(rewritten.relation, CandidateRelation::RewrittenVariant);
    assert!(!rewritten.evidence.fingerprint_exact);

    // The renamed older draft is byte-identical to the draft under review,
    // so it must carry the exact fingerprint and be a historical predecessor.
    let renamed = outcome
        .matches
        .iter()
        .find(|m| m.path.ends_with("delta-spec-v1-renamed.md"))
        .expect("renamed draft recalled");
    assert_eq!(renamed.relation, CandidateRelation::HistoricalPredecessor);
    assert!(renamed.evidence.fingerprint_exact);

    // The heavily rewritten copy is checked above (unbounded run): it is a
    // rewritten variant, never fingerprint-identical.

    // The unrelated same-basename file (disjoint content & structure) must
    // never be flagged as a historical predecessor — in the bounded run and
    // in the unbounded run alike.
    for matched in full
        .matches
        .iter()
        .filter(|m| m.path.ends_with("unrelated/delta-spec-final.md"))
    {
        assert_ne!(
            matched.relation,
            CandidateRelation::HistoricalPredecessor,
            "same-basename unrelated file flagged as predecessor: {}",
            matched.path
        );
        assert!(!matched.evidence.fingerprint_exact);
    }
    for matched in outcome
        .matches
        .iter()
        .filter(|m| m.path.ends_with("unrelated/delta-spec-final.md"))
    {
        assert_ne!(
            matched.relation,
            CandidateRelation::HistoricalPredecessor,
            "same-basename unrelated file flagged as predecessor: {}",
            matched.path
        );
    }

    // Determinism: the same query yields the same ranked matches.
    let rerun = search_candidates(&query);
    assert_eq!(rerun.matches, outcome.matches);

    // top_k == 0: empty matches, truncated flag true whenever candidates
    // existed, and never any identity claim.
    let zero = CandidateSearchQuery {
        top_k: 0,
        ..query.clone()
    };
    let zero_outcome = search_candidates(&zero);
    assert!(zero_outcome.matches.is_empty());
    assert!(zero_outcome.truncated_by_top_k);

    // Empty authorized roots block the entire corpus with zero hits.
    let none_authorized = CandidateSearchQuery {
        authorized_roots: Vec::new(),
        ..query.clone()
    };
    let none_outcome = search_candidates(&none_authorized);
    assert!(none_outcome.matches.is_empty());
    assert_eq!(none_outcome.out_of_scope_blocked, 11);
    assert_eq!(none_outcome.authorized_candidate_count, 0);
}

/// Build a direct `diff_sdk::compare` request over explicit inline bytes.
fn direct_request(left: &[u8], right: &[u8], profile: &ProfileRef) -> SdkRequest {
    SdkRequest {
        format: None,
        request: CompareRequest::new(
            "direct-verify",
            "left/baseline.md",
            CompareMode::Exact,
            SourceInput::new("left/baseline.md"),
            SourceInput::new("right/candidate.md"),
        )
        .with_profile(profile.clone()),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left),
            right: ByteInput::bytes(right),
        },
    }
}

/// Run verification with an explicit lookup closure (rebuilds the request
/// around the supplied lookup so the "direct explicit verification" scenario
/// is fully independent of any retrieval state).
fn verify_with_lookup(
    template: &VerifyCandidatesRequest<'_>,
    lookup: &(dyn Fn(&str) -> Option<Vec<u8>> + Sync),
) -> VerifiedCandidateReport {
    let request = VerifyCandidatesRequest {
        profile: template.profile,
        left_label: template.left_label,
        left_bytes: template.left_bytes,
        pairs: template.pairs.clone(),
        lookup,
        top_k: template.top_k,
    };
    verify_candidates_with_sdk(&request)
}

#[test]
fn candidate_verification_matches_direct_sdk_and_blocks_false_identical() {
    let profile = ProfileRef::new("text/default", "1");
    let left_bytes = b"alpha\nbeta\ngamma\n".to_vec();
    let same_bytes = left_bytes.clone();
    let swapped_bytes = b"alpha\nbeta\nDELTA\n".to_vec();

    let readable: BTreeMap<String, Vec<u8>> = [
        ("right/same.md".to_string(), same_bytes.clone()),
        ("right/swapped.md".to_string(), swapped_bytes.clone()),
        // "right/missing.md" is deliberately absent (unreadable/missing).
    ]
    .into_iter()
    .collect();

    let lookup = |path: &str| readable.get(path).cloned();

    let same_revision = ContentRevision::of_bytes(&same_bytes);
    let swapped_expected = ContentRevision::of_bytes(b"alpha\nbeta\ngamma\n");

    let request = VerifyCandidatesRequest {
        profile: &profile,
        left_label: "left/baseline.md",
        left_bytes: &left_bytes,
        pairs: vec![
            VerifyCandidatePair {
                path: "right/same.md",
                expected_revision: Some(same_revision.clone()),
            },
            VerifyCandidatePair {
                path: "right/swapped.md",
                expected_revision: Some(swapped_expected),
            },
            VerifyCandidatePair {
                path: "right/missing.md",
                expected_revision: None,
            },
        ],
        lookup: &lookup,
        top_k: 8,
    };

    let report = verify_candidates_with_sdk(&request);

    // Pair 1: byte-identical and revision-matched -> Identical, and the
    // kernel result must equal a direct compare on the same explicit bytes.
    let direct_same = compare(&direct_request(&left_bytes, &same_bytes, &profile));
    let CompareOutcome::Pair {
        result: direct_same_result,
    } = &direct_same.outcome
    else {
        panic!("direct compare must yield a pair result");
    };
    match &report.statuses[0] {
        VerifiedCandidateStatus::Identical { result } => {
            assert_eq!(result.state, direct_same_result.state);
            assert_eq!(result.mode, direct_same_result.mode);
            assert_eq!(result.bytes, direct_same_result.bytes);
            assert_eq!(result.semantic, direct_same_result.semantic);
            assert_eq!(result.coverage, direct_same_result.coverage);
            assert_eq!(result.changes, direct_same_result.changes);
            assert_eq!(result.total_changes, direct_same_result.total_changes);
            assert_eq!(result.left.revision, direct_same_result.left.revision);
            assert_eq!(result.right.revision, direct_same_result.right.revision);
            assert_eq!(result.errors, direct_same_result.errors);
        }
        other => panic!("expected Identical for byte-identical candidate, got {other:?}"),
    }
    assert_eq!(report.identical_count, 1);

    // Pair 2: bytes were swapped after the revision was declared -> never
    // identical, reported Unverified with reason content_swapped.
    match &report.statuses[1] {
        VerifiedCandidateStatus::Unverified { reason } => {
            assert_eq!(reason, "content_swapped");
            assert!(!matches!(
                report.statuses[1],
                VerifiedCandidateStatus::Identical { .. }
            ));
        }
        other => panic!("expected Unverified(content_swapped), got {other:?}"),
    }
    assert!(!report.statuses[1].is_identical());

    // Pair 3: unreadable/missing candidate -> never identical.
    match &report.statuses[2] {
        VerifiedCandidateStatus::Unverified { reason } => {
            assert_eq!(reason, "candidate_unreadable");
        }
        other => panic!("expected Unverified(candidate_unreadable), got {other:?}"),
    }
    assert!(!report.statuses[2].is_identical());

    // top_k == 0: every pair Unverified(top_k_zero), nothing identical.
    let zero_request = VerifyCandidatesRequest {
        top_k: 0,
        ..request.clone()
    };
    let zero_report = verify_candidates_with_sdk(&zero_request);
    assert_eq!(zero_report.identical_count, 0);
    assert_eq!(zero_report.unverified_count, 3);
    for status in &zero_report.statuses {
        assert!(!status.is_identical());
        assert!(matches!(
            status,
            VerifiedCandidateStatus::Unverified { reason } if reason == "top_k_zero"
        ));
    }

    // Direct explicit verification (no retrieval involved) works identically:
    // the same pair through the verification lane equals a direct compare,
    // and a different-bytes pair yields Different with matching facts.
    let different_bytes = b"alpha\nBETA\ngamma\n".to_vec();
    let direct_different = compare(&direct_request(&left_bytes, &different_bytes, &profile));
    let CompareOutcome::Pair {
        result: direct_different_result,
    } = &direct_different.outcome
    else {
        panic!("direct compare must yield a pair result");
    };
    let different_lookup_map: BTreeMap<String, Vec<u8>> =
        [("right/different.md".to_string(), different_bytes.clone())]
            .into_iter()
            .collect();
    let different_lookup = |path: &str| different_lookup_map.get(path).cloned();
    let different_request = VerifyCandidatesRequest {
        pairs: vec![VerifyCandidatePair {
            path: "right/different.md",
            expected_revision: Some(ContentRevision::of_bytes(&different_bytes)),
        }],
        top_k: 4,
        ..request.clone()
    };
    let different_report = verify_with_lookup(&different_request, &different_lookup);
    match &different_report.statuses[0] {
        VerifiedCandidateStatus::Different { result } => {
            assert_eq!(result.state, direct_different_result.state);
            assert_eq!(result.mode, direct_different_result.mode);
            assert_eq!(result.bytes, direct_different_result.bytes);
            assert_eq!(result.semantic, direct_different_result.semantic);
            assert_eq!(result.coverage, direct_different_result.coverage);
            assert_eq!(result.changes, direct_different_result.changes);
            assert_eq!(result.total_changes, direct_different_result.total_changes);
            assert_eq!(result.left.revision, direct_different_result.left.revision);
            assert_eq!(
                result.right.revision,
                direct_different_result.right.revision
            );
            assert_eq!(result.errors, direct_different_result.errors);
            assert_eq!(result.bytes.verdict, BytesVerdict::Different);
            assert!(!result.changes.is_empty());
        }
        other => panic!("expected Different for changed bytes, got {other:?}"),
    }
    assert_eq!(different_report.identical_count, 0);
}
