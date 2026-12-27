//! Consumer-side coverage for the offline BM25 index and its generational
//! store (`diff_sdk::bm25_index`), fed by the real upstream producer
//! (`diff_sdk::searchable_segments::extract_searchable_segments`).
//!
//! Coverage:
//!
//! * Positive: offline build + search for the identifier `retention_days`,
//!   the CJK run `保留期限` and the exact numeric literal `90`; pre-marked
//!   segment hits, stable tie-order, zero model calls, serde round-trip, and
//!   identical results against the full-rebuild path when the incremental
//!   cache is off.
//! * Failure: a missed event plus a duplicate delivery reconciles to the
//!   fresh full build; a simulated crash at the staging switch falls back to
//!   the previous verified generation; a scope revoked before pagination
//!   makes every stale cursor fail closed with zero leaked segments.

#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_sdk::bm25_index::{
    ApplyStatus, Bm25Document, Bm25Index, Bm25Segment, IndexConfig, IndexGenerationStore,
    SearchRejection, UpdateEvent, INDEX_PARSER_VERSION,
};
use diff_sdk::searchable_segments::SegmentInput;

fn rev(id: &str) -> ContentRevision {
    ContentRevision(format!("blake3:{id}"))
}

/// Build a fully-authorized text entry whose whole source buffer is one
/// complete byte range (mirrors the upstream consumer fixtures).
fn text_entry(id: &str, scope: &str, path: &str, text: &str, field: &str) -> SegmentInput {
    SegmentInput {
        segment_id: id.to_string(),
        scope_id: scope.to_string(),
        object_path: path.to_string(),
        revision: rev(id),
        parser_version: "text/1".to_string(),
        source_text: text.to_string(),
        missing_ranges: vec![],
        byte_ranges: vec![(0, text.len())],
        line: Some(1),
        column: Some("1".to_string()),
        field_name: Some(field.to_string()),
    }
}

/// Index-time segment for one document. The term list mirrors the index's
/// tokenizer contract (identifier runs, snake_case parts, CJK unigrams and
/// bigrams, numeric literals, field name), computed here with `std` only so
/// the test stays independent of the module under test.
fn event_segments(doc_id: &str, path: &str, text: &str, field: &str) -> Vec<Bm25Segment> {
    let mut terms: Vec<String> = Vec::new();
    let push = |term: &str, terms: &mut Vec<String>| {
        if !term.is_empty() && !terms.iter().any(|existing| existing == term) {
            terms.push(term.to_string());
        }
    };
    let mut run = String::new();
    let mut raw_run = String::new();
    let mut cjk: Vec<char> = Vec::new();
    let mut digits = String::new();
    let flush = |run: &mut String,
                 raw_run: &mut String,
                 cjk: &mut Vec<char>,
                 digits: &mut String,
                 terms: &mut Vec<String>| {
        if run.len() >= 2 {
            push(run, terms);
            if run.contains('_') {
                for part in run.split('_') {
                    if part.len() >= 2 {
                        push(part, terms);
                    }
                }
            }
            let mut part = String::new();
            let mut prev_lower = false;
            for ch in raw_run.chars() {
                if ch == '_' {
                    if part.len() >= 2 {
                        push(&part, terms);
                    }
                    part.clear();
                    prev_lower = false;
                    continue;
                }
                if ch.is_ascii_uppercase() && prev_lower && !part.is_empty() {
                    if part.len() >= 2 {
                        push(&part, terms);
                    }
                    part.clear();
                }
                part.push(ch.to_ascii_lowercase());
                prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
            }
            if part.len() >= 2 {
                push(&part, terms);
            }
        }
        run.clear();
        raw_run.clear();
        if !cjk.is_empty() {
            for ch in cjk.iter() {
                push(&ch.to_string(), terms);
            }
            for window in cjk.windows(2) {
                let bigram: String = window.iter().collect();
                push(&bigram, terms);
            }
            cjk.clear();
        }
        if !digits.is_empty() {
            push(digits, terms);
            digits.clear();
        }
    };
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            if !run.is_empty() || !cjk.is_empty() {
                flush(&mut run, &mut raw_run, &mut cjk, &mut digits, &mut terms);
            }
            digits.push(ch);
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            if !digits.is_empty() || !cjk.is_empty() {
                flush(&mut run, &mut raw_run, &mut cjk, &mut digits, &mut terms);
            }
            run.push(ch.to_ascii_lowercase());
            raw_run.push(ch);
        } else if ('\u{4E00}'..='\u{9FFF}').contains(&ch) {
            if !run.is_empty() || !digits.is_empty() {
                flush(&mut run, &mut raw_run, &mut cjk, &mut digits, &mut terms);
            }
            cjk.push(ch);
        } else {
            flush(&mut run, &mut raw_run, &mut cjk, &mut digits, &mut terms);
        }
    }
    flush(&mut run, &mut raw_run, &mut cjk, &mut digits, &mut terms);
    for part in field.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')) {
        if part.len() >= 2 {
            push(&part.to_ascii_lowercase(), &mut terms);
        }
    }
    terms.sort();
    terms.dedup();
    vec![Bm25Segment {
        segment_id: doc_id.to_string(),
        object_path: path.to_string(),
        field_name: Some(field.to_string()),
        terms,
        authorized_raw_text: Some(text.to_string()),
    }]
}

fn added(doc_id: &str, scope: &str, path: &str, text: &str, field: &str) -> UpdateEvent {
    UpdateEvent::Added {
        document: Bm25Document {
            doc_id: doc_id.to_string(),
            scope_id: scope.to_string(),
            revision: rev(doc_id),
        },
        segments: event_segments(doc_id, path, text, field),
    }
}

/// Positive consumer scenario: offline build, identifier/CJK/numeric search,
/// stable tie-order, zero model calls, and incremental == full rebuild.
#[test]
fn consumer_builds_offline_bm25_finds_identifiers_cjk_values_with_zero_models() {
    // --- Corpus: identifier doc, CJK doc, numeric doc, out-of-scope doc ---
    let inputs = vec![
        text_entry(
            "seg-code",
            "scope-a",
            "src/policy.rs",
            "const retentionDays: u32 = 90;",
            "retention_days",
        ),
        text_entry(
            "seg-cn",
            "scope-a",
            "docs/cn.txt",
            "合同保留期限 90 天",
            "term",
        ),
        text_entry(
            "seg-num",
            "scope-a",
            "records/policy.txt",
            "retention 90",
            "record",
        ),
        text_entry(
            "seg-secret",
            "scope-out",
            "secret/out.txt",
            "retention_days 90 保留期限",
            "term",
        ),
    ];
    let config = IndexConfig::new("rules/1", 90);
    let index = Bm25Index::build(&inputs, config.clone());

    // Zero model calls, everywhere: build, search, scoring.
    assert_eq!(index.model_calls_performed(), 0);
    assert_eq!(index.parser_version(), INDEX_PARSER_VERSION);
    assert_eq!(index.generation(), 0);
    assert_eq!(index.rule_version(), "rules/1");
    assert_eq!(index.retention_days(), 90);
    // The unauthorized `secret/` doc is never indexed at all (excluded upstream).
    assert_eq!(index.doc_ids(), vec!["seg-cn", "seg-code", "seg-num"]);

    // --- Identifier search: pre-marked segment hits ---
    let identifier = index
        .search(&["scope-a"], "retention_days", None, 10)
        .into_result()
        .expect("search accepted");
    assert!(identifier
        .hits
        .iter()
        .any(|hit| hit.segment_id == "seg-code" && hit.scope_id == "scope-a"));
    assert!(identifier.hits.iter().all(|hit| hit.scope_id == "scope-a"));
    assert!(identifier.hits.iter().all(|hit| hit.score > 0.0));

    // camelCase sub-terms are indexed too: `retentionDays` matches `retention`.
    let camel = index
        .search(&["scope-a"], "retention", None, 10)
        .into_result()
        .expect("search accepted");
    assert!(camel.hits.iter().any(|hit| hit.segment_id == "seg-code"));

    // --- CJK unigram/bigram search: `保留期限` ---
    let cjk = index
        .search(&["scope-a"], "保留期限", None, 10)
        .into_result()
        .expect("search accepted");
    assert!(cjk.hits.iter().any(|hit| hit.segment_id == "seg-cn"));
    assert!(cjk.hits.iter().all(|hit| hit.scope_id == "scope-a"));

    // --- Exact numeric literal search: `90` ---
    let numeric = index
        .search(&["scope-a"], "90", None, 10)
        .into_result()
        .expect("search accepted");
    assert!(numeric.hits.iter().any(|hit| hit.segment_id == "seg-num"));
    assert!(numeric.hits.iter().any(|hit| hit.segment_id == "seg-cn"));
    assert!(numeric.hits.iter().any(|hit| hit.segment_id == "seg-code"));

    // --- Stable tie-order: equal-score hits never reorder ---
    // seg-a and seg-b carry the exact same term set in the same scope, so
    // their BM25 scores are exactly equal; the (scope_id, doc_id, segment_id)
    // tie-break must put seg-a first, deterministically, across reruns.
    let tie_inputs = vec![
        text_entry("seg-b", "scope-a", "docs/b.txt", "alpha beta", "record"),
        text_entry("seg-a", "scope-a", "docs/a.txt", "alpha beta", "record"),
    ];
    let tie_index = Bm25Index::build(&tie_inputs, config.clone());
    let tie = tie_index
        .search(&["scope-a"], "alpha", None, 10)
        .into_result()
        .expect("search accepted");
    let tie_ids: Vec<&str> = tie.hits.iter().map(|hit| hit.segment_id.as_str()).collect();
    assert_eq!(tie_ids, vec!["seg-a", "seg-b"]);
    assert_eq!(
        tie.hits[0].score, tie.hits[1].score,
        "tie must score equally"
    );
    let tie_again = tie_index
        .search(&["scope-a"], "alpha", None, 10)
        .into_result()
        .expect("search accepted");
    assert_eq!(tie_again.hits, tie.hits);

    // --- Out-of-scope documents are never scored or leaked ---
    let empty_scopes = index
        .search(&[], "retention_days", None, 10)
        .into_result()
        .expect("search accepted");
    assert!(empty_scopes.hits.is_empty());
    assert_eq!(empty_scopes.total_hits, 0);
    let out_of_scope = index
        .search(&["scope-out"], "retention_days", None, 10)
        .into_result()
        .expect("search accepted");
    assert!(out_of_scope.hits.is_empty());
    assert_eq!(out_of_scope.total_hits, 0);
    // Scoring an out-of-scope doc directly returns 0.0 (never scored).
    assert_eq!(
        index.bm25_score(&["scope-out"], "seg-secret", "seg-secret", "retention_days"),
        0.0
    );
    assert!(index.bm25_score(&["scope-a"], "seg-code", "seg-code", "retention_days") > 0.0);

    // --- Serde round-trip: the whole generation is pure data ---
    let json = serde_json::to_string(&index).expect("index serializes");
    let decoded: Bm25Index = serde_json::from_str(&json).expect("index deserializes");
    assert_eq!(decoded, index);

    // --- Incremental path off: full rebuild is item-for-item identical ---
    let mut store = IndexGenerationStore::new(config.clone());
    assert_eq!(
        store.apply(&[
            added(
                "seg-code",
                "scope-a",
                "src/policy.rs",
                "const retentionDays: u32 = 90;",
                "retention_days"
            ),
            added(
                "seg-cn",
                "scope-a",
                "docs/cn.txt",
                "合同保留期限 90 天",
                "term"
            ),
            added(
                "seg-num",
                "scope-a",
                "records/policy.txt",
                "retention 90",
                "record"
            ),
        ]),
        ApplyStatus::Committed
    );
    assert_eq!(store.generation(), 1);
    let incremental = store
        .active()
        .expect("committed generation")
        .search(&["scope-a"], "retention_days", None, 10)
        .into_result()
        .expect("search accepted");
    // The incremental index and the fresh full build agree item-for-item:
    // same doc ids, same terms per doc, same search results.
    let fresh = Bm25Index::build(&inputs, config.clone());
    assert_eq!(store.verified_doc_ids(), fresh.doc_ids());
    let incremental_terms: Vec<Vec<String>> = store
        .active()
        .expect("committed generation")
        .doc_ids()
        .iter()
        .map(|doc_id| store.active().expect("active").doc_terms(doc_id))
        .collect();
    let fresh_terms: Vec<Vec<String>> = fresh
        .doc_ids()
        .iter()
        .map(|doc_id| fresh.doc_terms(doc_id))
        .collect();
    assert_eq!(incremental_terms, fresh_terms);
    let fresh_search = fresh
        .search(&["scope-a"], "retention_days", None, 10)
        .into_result()
        .expect("search accepted");
    assert_eq!(incremental.hits, fresh_search.hits);
    assert_eq!(incremental.total_hits, fresh_search.total_hits);
    assert_eq!(store.active().expect("active").model_calls_performed(), 0);
}

/// Failure/privacy scenario: missed event + duplicate delivery reconciles to
/// the fresh full build; a crash at the staging switch falls back cleanly; a
/// revoked scope makes stale cursors fail closed with zero leaks.
#[test]
fn missed_event_duplicate_crash_switch_and_revoked_cursor_fail_closed() {
    let config = IndexConfig::new("rules/1", 90);
    let mut store = IndexGenerationStore::new(config.clone());

    // --- Baseline generation ---
    assert_eq!(
        store.apply(&[
            added(
                "doc-1",
                "scope-a",
                "docs/a.txt",
                "retention_days 30",
                "record"
            ),
            added("doc-2", "scope-b", "docs/b.txt", "保留期限 90", "term"),
        ]),
        ApplyStatus::Committed
    );
    assert_eq!(store.generation(), 1);

    // --- Missed event + duplicate delivery ---
    // doc-3 was missed by the event stream; a duplicate re-delivery of
    // doc-1 arrives afterwards. Both are applied in one batch: the store
    // reconciles by full-document replace, so the result is identical to a
    // fresh full build of the same document set.
    assert_eq!(
        store.apply(&[
            added(
                "doc-3",
                "scope-a",
                "docs/c.txt",
                "retentionDays 90 保留期限",
                "record"
            ),
            added(
                "doc-1",
                "scope-a",
                "docs/a.txt",
                "retention_days 30",
                "record"
            ), // duplicate
        ]),
        ApplyStatus::Committed
    );
    assert_eq!(store.generation(), 2);
    assert_eq!(
        store.verified_doc_ids(),
        vec!["doc-1", "doc-2", "doc-3"],
        "reconciled doc set matches the fresh full build"
    );

    // The reconciled index is item-for-item the fresh full build: same doc
    // ids, same terms per doc, same search results.
    let reconciled = store.active().expect("committed generation");
    let fresh_inputs = vec![
        text_entry(
            "doc-1",
            "scope-a",
            "docs/a.txt",
            "retention_days 30",
            "record",
        ),
        text_entry("doc-2", "scope-b", "docs/b.txt", "保留期限 90", "term"),
        text_entry(
            "doc-3",
            "scope-a",
            "docs/c.txt",
            "retentionDays 90 保留期限",
            "record",
        ),
    ];
    let fresh = Bm25Index::build(&fresh_inputs, config.clone());
    assert_eq!(reconciled.doc_ids(), fresh.doc_ids());
    for doc_id in fresh.doc_ids() {
        assert_eq!(reconciled.doc_terms(doc_id), fresh.doc_terms(doc_id));
    }
    let reconciled_search = reconciled
        .search(&["scope-a"], "retention_days", None, 10)
        .into_result()
        .expect("search accepted");
    let fresh_search = fresh
        .search(&["scope-a"], "retention_days", None, 10)
        .into_result()
        .expect("search accepted");
    assert_eq!(reconciled_search.hits, fresh_search.hits);
    assert_eq!(reconciled_search.total_hits, fresh_search.total_hits);

    // --- Simulated crash at the staging switch ---
    // A crash armed before the next commit: the staged generation is
    // abandoned, the store falls back to the previous verified generation
    // and is marked stale.
    store.simulate_crash_at_switch();
    assert!(store.crash_armed());
    assert_eq!(
        store.apply(&[added(
            "doc-4",
            "scope-a",
            "docs/d.txt",
            "expired content 30",
            "record"
        )]),
        ApplyStatus::NoChange
    );
    assert!(store.stale(), "crash must mark the store stale");
    assert!(!store.crash_armed(), "crash flag is consumed by the switch");
    // Fallback: generation did not advance; doc-4 was never committed.
    assert_eq!(store.generation(), 2);
    assert!(!store.active().expect("active").doc_ids().contains(&"doc-4"));

    // A fresh full rebuild reproduces the verified generation item-for-item.
    let rebuilt = store.rebuild_from_scratch().expect("rebuildable");
    let active_ids = store.active().expect("active").doc_ids();
    assert_eq!(rebuilt.doc_ids(), active_ids);
    for doc_id in &active_ids {
        assert_eq!(
            rebuilt.doc_terms(doc_id),
            store.active().expect("active").doc_terms(doc_id)
        );
    }
    // Reconciling the stale store commits the rebuilt generation.
    let reconciled_index = store.reconcile_after_crash().expect("reconciled");
    assert!(!store.stale());
    assert_eq!(store.generation(), 3);
    assert_eq!(
        reconciled_index.doc_ids(),
        store.active().expect("active").doc_ids()
    );

    // --- Scope revocation before pagination: stale cursors fail closed ---
    // Revoke scope-b (doc-2 leaves the index) at generation 3.
    assert_eq!(
        store.apply(&[UpdateEvent::RevokedScope {
            scope_id: "scope-b".to_string(),
        }]),
        ApplyStatus::Committed
    );
    assert_eq!(store.generation(), 4);
    let active = store.active().expect("active");
    assert!(!active.doc_ids().contains(&"doc-2"));
    assert!(!store.scope_present("scope-b"));

    // A cursor issued at generation 3 is used after the revocation: the
    // search must reject the stale cursor and leak zero segments.
    let stale_cursor = 3u64;
    let revoked_search = active.search(&["scope-a", "scope-b"], "保留期限", Some(stale_cursor), 10);
    match revoked_search.rejection() {
        Some(SearchRejection::StaleCursorRejected {
            cursor_gen,
            active_gen,
        }) => {
            assert_eq!(*cursor_gen, stale_cursor);
            assert_eq!(*active_gen, 4);
        }
        other => panic!("stale cursor must be rejected, got {other:?}"),
    }
    // Searching the revoked scope with the current cursor returns nothing:
    // zero scored segments, zero leaked hits.
    let post_revocation = active
        .search(&["scope-b"], "保留期限", Some(4), 10)
        .into_result()
        .expect("search accepted");
    assert!(post_revocation.hits.is_empty());
    assert_eq!(post_revocation.total_hits, 0);
    // And the surviving scope still works with its current cursor.
    let surviving = active
        .search(&["scope-a"], "retention_days", Some(4), 10)
        .into_result()
        .expect("search accepted");
    assert!(!surviving.hits.is_empty());
    assert!(surviving.hits.iter().all(|hit| hit.scope_id == "scope-a"));
    assert_eq!(surviving.next_cursor_gen, 4);
}
