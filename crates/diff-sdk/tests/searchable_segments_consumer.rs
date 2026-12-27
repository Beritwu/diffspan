//! Consumer-side coverage for scope-protected searchable segment extraction
//! and change-event indexing (`diff_sdk::searchable_segments`).
//!
//! These tests exercise the public API only: they build raw parse entries,
//! run extraction with an explicit authorization scope list, and drive the
//! deduplicating change-event index through ingest/query.

use diff_core::ContentRevision;
use diff_sdk::searchable_segments::{
    extract_searchable_segments, ChangeEventIndex, ChangeEventKind, EventQuery, IndexedChangeEvent,
    SegmentInput,
};

/// Build a fully-authorized text entry whose whole source buffer is one
/// complete byte range.
fn text_entry(id: &str, scope: &str, path: &str, text: &str, field: &str) -> SegmentInput {
    SegmentInput {
        segment_id: id.to_string(),
        scope_id: scope.to_string(),
        object_path: path.to_string(),
        revision: ContentRevision(format!("blake3:{id}")),
        parser_version: "text/1".to_string(),
        source_text: text.to_string(),
        missing_ranges: vec![],
        byte_ranges: vec![(0, text.len())],
        line: Some(1),
        column: Some("1".to_string()),
        field_name: Some(field.to_string()),
    }
}

fn event(id: &str, object: &str, before: &str, after: &str, key: &str) -> IndexedChangeEvent {
    IndexedChangeEvent {
        event_id: id.to_string(),
        source_object_id: object.to_string(),
        logical_path: "policy/retention.txt".to_string(),
        before_rev: Some(ContentRevision("blake3:before".to_string())),
        after_rev: Some(ContentRevision("blake3:after".to_string())),
        before_value_or_ref: Some(before.to_string()),
        after_value_or_ref: Some(after.to_string()),
        kind: ChangeEventKind::Modified,
        time_basis: "ingest".to_string(),
        related_terms: vec!["retention".to_string()],
        rule_version: "rules/1".to_string(),
        rule_equivalence_key: key.to_string(),
        review_status: "pending".to_string(),
        gaps: vec![],
        superseded_missing_original: false,
    }
}

/// Positive consumer scenario: byte-exact authorized fragments, derived-term
/// attribution, replay deduplication, direction distinction, same-name
/// distinct objects and rule-equivalence matches.
#[test]
fn consumer_extracts_authorized_segments_byte_exact_and_dedups_change_events() {
    // --- Chinese UTF-8 fragment ("保留期限") ---
    let chinese = "合同保留期限 90 天";
    let mut entries = vec![text_entry(
        "seg-cn",
        "scope-a",
        "docs/cn.txt",
        chinese,
        "term",
    )];

    // --- Rust identifier fragment (retention_days) ---
    let code = "const retention_days: u32 = 90;";
    entries.push(text_entry(
        "seg-code",
        "scope-a",
        "src/policy.rs",
        code,
        "retention_days",
    ));

    // --- Same filename in two distinct authorized directories ---
    entries.push(text_entry(
        "seg-policy-a",
        "scope-a",
        "archive/policy.txt",
        "alpha",
        "record",
    ));
    entries.push(text_entry(
        "seg-policy-b",
        "scope-a",
        "backup/policy.txt",
        "beta",
        "record",
    ));

    let result = extract_searchable_segments(&["scope-a"], &entries);

    // Every authorized entry survives with exact byte-range reconstruction.
    assert_eq!(result.authorized_total_count, 4);
    assert_eq!(result.segments.len(), 4);

    // Byte-exact UTF-8 slice at byte_start..byte_end, including CJK.
    let cn = &result.segments[0];
    let cn_text = cn.authorized_raw_text.as_deref().expect("authorized text");
    assert_eq!(cn_text, chinese);
    let source_bytes = chinese.as_bytes();
    let located = &source_bytes[cn.location.byte_start..cn.location.byte_end];
    assert_eq!(located, cn_text.as_bytes());
    assert!(!cn.missing_piece_gap);
    // Derived-term attribution: raw text term and derived tokens keep their origin.
    assert!(cn
        .derived_terms
        .iter()
        .any(|(term, kind)| term == "term" && kind == "source"));
    assert!(cn
        .derived_terms
        .iter()
        .any(|(term, kind)| term == "保留期限" && kind == "derived"));

    // Identifier fragment: identifier word derived, field name kept as source.
    let code_seg = &result.segments[1];
    assert_eq!(code_seg.authorized_raw_text.as_deref(), Some(code));
    assert!(code_seg
        .derived_terms
        .iter()
        .any(|(term, kind)| term == "retention_days" && kind == "derived"));
    assert!(code_seg
        .derived_terms
        .iter()
        .any(|(term, kind)| term == "retention_days" && kind == "source"));

    // Same filename, distinct directories -> two distinct segments.
    let policy_segments: Vec<_> = result
        .segments
        .iter()
        .filter(|s| s.object_path.ends_with("policy.txt"))
        .collect();
    assert_eq!(policy_segments.len(), 2);
    assert_eq!(policy_segments[0].segment_id, "seg-policy-a");
    assert_eq!(policy_segments[1].segment_id, "seg-policy-b");
    assert_ne!(
        policy_segments[0].object_path,
        policy_segments[1].object_path
    );

    // --- Change-event index: dedup, direction, same-name objects, equivalence ---
    let mut index = ChangeEventIndex::new();
    assert!(index.ingest(event("evt-1", "obj-1", "30", "90", "key-days")));
    // Replay of the same event id is rejected; only one event is recorded.
    assert!(!index.ingest(event("evt-1", "obj-1", "30", "90", "key-days")));
    assert_eq!(index.len(), 1);

    // Reverse transition is a distinct event, not a replay.
    assert!(index.ingest(event("evt-2", "obj-1", "90", "30", "key-days-reverse")));

    // Same file name under a distinct source object.
    assert!(index.ingest(event("evt-3", "obj-2", "30", "90", "key-days")));

    // Rule-equivalence match: both forward events share the equivalence key.
    let forward = index.query(&EventQuery {
        before_value: Some("30".to_string()),
        after_value: Some("90".to_string()),
        ..EventQuery::default()
    });
    assert_eq!(forward.len(), 2);
    assert_eq!(forward[0].event_id, "evt-1");
    assert_eq!(forward[1].event_id, "evt-3");
    // ...and direction is never inverted: the reverse event does not match.
    assert!(forward.iter().all(|e| e.event_id != "evt-2"));

    // Reverse query matches only the reverse event.
    let reverse = index.query(&EventQuery {
        before_value: Some("90".to_string()),
        after_value: Some("30".to_string()),
        ..EventQuery::default()
    });
    assert_eq!(reverse.len(), 1);
    assert_eq!(reverse[0].event_id, "evt-2");

    // Same file name across distinct source objects stays separated.
    let obj_one = index.query(&EventQuery {
        source_object_id: Some("obj-1".to_string()),
        file_name: Some("retention.txt".to_string()),
        ..EventQuery::default()
    });
    assert_eq!(obj_one.len(), 2);
    assert!(obj_one.iter().all(|e| e.source_object_id == "obj-1"));

    // Rule-equivalence key narrows to the forward events of obj-1.
    let keyed = index.query(&EventQuery {
        source_object_id: Some("obj-1".to_string()),
        rule_equivalence_key: Some("key-days".to_string()),
        ..EventQuery::default()
    });
    assert_eq!(keyed.len(), 1);
    assert_eq!(keyed[0].event_id, "evt-1");
}

/// Failure/privacy scenario: unauthorized directories never surface and never
/// inflate the authorized count; missing byte ranges flag a gap and never
/// fabricate raw text; superseded originals strip old unavailable text while
/// surviving references and explicit gaps remain.
#[test]
fn unauthorized_dirs_and_missing_pieces_hide_counts_and_never_fabricate_text() {
    let mut entries = vec![
        // Unauthorized directory: excluded completely.
        text_entry(
            "seg-secret",
            "scope-a",
            "secret/keys.txt",
            "TOPSECRET",
            "key",
        ),
        // Authorized scope but object path inside the unauthorized tree.
        text_entry(
            "seg-secret-nested",
            "scope-a",
            "secret/sub/inner.txt",
            "X",
            "key",
        ),
        // Gapped fragment: declared missing byte range.
        {
            let mut gapped = text_entry("seg-gapped", "scope-a", "docs/gap.txt", "abcdef", "part");
            gapped.missing_ranges = vec![(3, 6)];
            gapped
        },
    ];
    // Structurally broken fragment: declared range outside the source buffer.
    let mut broken = text_entry("seg-broken", "scope-a", "docs/broken.txt", "ab", "part");
    broken.byte_ranges = vec![(0, 99)];
    entries.push(broken);

    // Empty authorization: everything is out of scope.
    let nothing = extract_searchable_segments(&[], &entries);
    assert!(nothing.segments.is_empty());
    assert_eq!(nothing.authorized_total_count, 0);

    // Scope authorized, but unauthorized directories still never surface as
    // authorized content and never increment the count.
    let result = extract_searchable_segments(&["scope-a"], &entries);
    assert_eq!(result.authorized_total_count, 0);
    assert!(result
        .segments
        .iter()
        .all(|s| s.authorized_raw_text.is_none()));
    // No segment ever carries unauthorized text.
    for segment in &result.segments {
        if let Some(text) = segment.authorized_raw_text.as_deref() {
            assert!(
                !text.contains("TOPSECRET") && text != "X",
                "unauthorized text leaked into {segment_id:?}",
                segment_id = segment.segment_id
            );
        }
    }
    // The unauthorized scope's entry is excluded completely (not even a stub).
    assert!(result.segments.iter().all(|s| s.scope_id == "scope-a"));

    // Missing byte ranges emit explicit gaps and never fabricate raw text.
    let gapped = result
        .segments
        .iter()
        .find(|s| s.segment_id == "seg-gapped")
        .expect("gapped entry recorded");
    assert!(gapped.missing_piece_gap);
    assert_eq!(gapped.authorized_raw_text, None);

    let broken_seg = result
        .segments
        .iter()
        .find(|s| s.segment_id == "seg-broken")
        .expect("broken entry recorded");
    assert!(broken_seg.missing_piece_gap);
    assert_eq!(broken_seg.authorized_raw_text, None);

    // Superseded original: old unavailable text is stripped from queries,
    // surviving authorized references and explicit gaps are returned.
    let mut index = ChangeEventIndex::new();
    let lost = IndexedChangeEvent {
        event_id: "evt-lost".to_string(),
        source_object_id: "obj-1".to_string(),
        logical_path: "policy/retention.txt".to_string(),
        before_rev: None,
        after_rev: Some(ContentRevision("blake3:after".to_string())),
        before_value_or_ref: None,
        after_value_or_ref: Some("ref://vault/snapshot-7".to_string()),
        kind: ChangeEventKind::Modified,
        time_basis: "ingest".to_string(),
        related_terms: vec!["retention".to_string()],
        rule_version: "rules/1".to_string(),
        rule_equivalence_key: "key-days".to_string(),
        review_status: "pending".to_string(),
        gaps: vec!["original-before-object-superseded".to_string()],
        superseded_missing_original: true,
    };
    assert!(index.ingest(lost));
    // Old unavailable value never matches, even though the caller knows it.
    let leaked = index.query(&EventQuery {
        before_value: Some("30".to_string()),
        ..EventQuery::default()
    });
    assert!(leaked.is_empty());
    // Surviving authorized reference and explicit gap are still returned.
    let surviving = index.query(&EventQuery {
        after_value: Some("ref://vault/snapshot-7".to_string()),
        ..EventQuery::default()
    });
    assert_eq!(surviving.len(), 1);
    assert_eq!(
        surviving[0].after_value_or_ref.as_deref(),
        Some("ref://vault/snapshot-7")
    );
    assert!(!surviving[0].gaps.is_empty());
}
