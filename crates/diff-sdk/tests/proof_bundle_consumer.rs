//! Consumer-side integration tests for the offline proof bundle and the
//! unified field-level masking policy (`diff_sdk::proof_bundle`).
//!
//! These tests exercise only the public API (`diff_sdk`, the re-exported
//! `diff_core` types, `serde_json`, `std`) with no feature gates, so the file
//! compiles and passes identically with `--all-features` and with
//! `--no-default-features`.
//!
//! Coverage:
//!
//! * `consumer_verifies_proof_bundle_separating_integrity_and_recomputability`
//!   — an offline verify passes a clean sealed bundle; a swapped attachment,
//!   a missing rule version, a wrong digest, and duplicate attachment ids all
//!   fail integrity; withheld originals keep `integrity_ok == true` while
//!   `recomputable_ok == false`.
//! * `field_masking_hides_sensitive_markers_across_all_surfaces_preserving_ref`
//!   — sentinel secrets pre-seeded across paths, columns, nested fields,
//!   errors, filenames, and cache diagnostics leave zero occurrences in the
//!   exported bundle, summary, or logs, while the `authorized_ref_token`
//!   stays intact.

use diff_core::ContentRevision;
use diff_sdk::proof_bundle::{
    assemble_proof_bundle, export_masked_view, mask_json_value, mask_value, verify_proof_bundle,
    MaskingPolicy, ProofAttachment, ProofBundle, BUNDLE_SCHEMA_VERSION, REDACTION_PLACEHOLDER,
};
use serde_json::{json, Value};

const SENTINEL: &str = "SENTINEL-DO-NOT-PUBLISH-9f3a";
const REF_TOKEN: &str = "ref:opaque-locator-0001";

fn attachment(id: &str, path: &str, body: &[u8], shareable: bool) -> ProofAttachment {
    ProofAttachment {
        attachment_id: id.to_string(),
        logical_path: path.to_string(),
        digest: ContentRevision::of_bytes(body),
        authorized_to_share: shareable,
    }
}

fn clean_bundle() -> ProofBundle {
    let mut bundle = ProofBundle {
        engine_revision: "engine-rev-2026.12".to_string(),
        input_digest: ContentRevision::of_bytes(b"alpha\nbeta\n"),
        rule_version: "csv-rules/1".to_string(),
        effective_rule_digest: ContentRevision::of_bytes(b"rules v1"),
        left_locators: vec!["data/left.csv".to_string()],
        right_locators: vec!["data/right.csv".to_string()],
        coverage_complete: true,
        errors: Vec::new(),
        attachments: vec![
            attachment("att-left", "evidence/left.csv", b"alpha\n", true),
            attachment("att-right", "evidence/right.csv", b"beta\n", false),
        ],
        shareable_redacted_summary: format!(
            "compare {SENTINEL} finished; see {REF_TOKEN} for details"
        ),
        recomputable_origin_refs: vec![format!("origin://{SENTINEL}")],
        bundle_integrity_digest: ContentRevision(String::new()),
    };
    bundle = assemble_proof_bundle(&bundle);
    bundle
}

fn masking_policy() -> MaskingPolicy {
    MaskingPolicy {
        sensitive_markers: vec![
            SENTINEL.to_string(),
            "do-not-publish".to_string(),
            "client-secret".to_string(),
        ],
        authorized_ref_token: REF_TOKEN.to_string(),
    }
}

fn assert_no_sentinel(text: &str) {
    assert!(
        !text.contains(SENTINEL),
        "sentinel leaked into exported surface: {text}"
    );
}

#[test]
fn consumer_verifies_proof_bundle_separating_integrity_and_recomputability() {
    // The clean sealed bundle verifies on both axes with originals available.
    let clean = clean_bundle();
    let verdict = verify_proof_bundle(&clean, true);
    assert!(verdict.integrity_ok, "{:?}", verdict.integrity_failures);
    assert!(verdict.recomputable_ok, "{:?}", verdict.recompute_blockers);
    assert!(verdict.integrity_failures.is_empty());
    assert!(verdict.recompute_blockers.is_empty());

    // Failure 1: a swapped attachment (same id, different bytes/digest)
    // breaks the integrity seal because the attachment ledger is covered.
    let mut swapped = clean.clone();
    swapped.attachments[0] = attachment("att-left", "evidence/left.csv", b"tampered\n", true);
    let verdict = verify_proof_bundle(&swapped, true);
    assert!(!verdict.integrity_ok);
    assert!(!verdict.recomputable_ok);
    assert!(verdict
        .integrity_failures
        .iter()
        .any(|reason| reason == "integrity_digest_mismatch"));

    // Failure 2: a missing rule version fails integrity even though every
    // digest and the seal are otherwise intact.
    let mut missing_rule = clean.clone();
    missing_rule.rule_version = String::new();
    let verdict = verify_proof_bundle(&missing_rule, true);
    assert!(!verdict.integrity_ok);
    assert!(verdict
        .integrity_failures
        .iter()
        .any(|reason| reason == "missing_rule_version"));

    // Failure 3: a wrong revision/digest (attachment sealed but its declared
    // digest replaced with an unrelated one) fails integrity.
    let mut wrong_digest = clean.clone();
    wrong_digest.attachments[1].digest = ContentRevision::of_bytes(b"some other evidence");
    let verdict = verify_proof_bundle(&wrong_digest, true);
    assert!(!verdict.integrity_ok);
    assert!(verdict
        .integrity_failures
        .iter()
        .any(|reason| reason == "integrity_digest_mismatch"));

    // Failure 4: duplicate attachment ids fail integrity.
    let mut duplicated = clean.clone();
    duplicated.attachments.push(attachment(
        "att-left",
        "evidence/left-again.csv",
        b"alpha\n",
        true,
    ));
    let verdict = verify_proof_bundle(&duplicated, true);
    assert!(!verdict.integrity_ok);
    assert!(verdict
        .integrity_failures
        .iter()
        .any(|reason| reason == "duplicate_attachment_id:att-left"));

    // Withheld originals: a sealed, well-formed bundle keeps integrity but
    // can never support a recomputable claim.
    let withheld = verify_proof_bundle(&clean, false);
    assert!(withheld.integrity_ok, "{:?}", withheld.integrity_failures);
    assert!(!withheld.recomputable_ok);
    assert!(withheld
        .recompute_blockers
        .iter()
        .any(|reason| reason == "originals_unavailable"));

    // Coverage and error preconditions also block recomputability even on a freshly sealed bundle.
    let mut partial = clean_bundle();
    partial.coverage_complete = false;
    let partial = assemble_proof_bundle(&partial);
    let verdict = verify_proof_bundle(&partial, true);
    assert!(verdict.integrity_ok);
    assert!(!verdict.recomputable_ok);
    assert!(verdict
        .recompute_blockers
        .iter()
        .any(|reason| reason == "incomplete_coverage"));

    let mut with_errors = clean_bundle();
    with_errors.errors.push("page_3_decode_failed".to_string());
    let with_errors = assemble_proof_bundle(&with_errors);
    let verdict = verify_proof_bundle(&with_errors, true);
    assert!(verdict.integrity_ok);
    assert!(!verdict.recomputable_ok);
    assert!(verdict
        .recompute_blockers
        .iter()
        .any(|reason| reason == "recorded_errors"));

    // The bundle round-trips through serde without changing its verdict.
    let text = serde_json::to_string(&clean).unwrap();
    let decoded: ProofBundle = serde_json::from_str(&text).unwrap();
    assert_eq!(decoded, clean);
    let verdict = verify_proof_bundle(&decoded, true);
    assert!(verdict.integrity_ok && verdict.recomputable_ok);
    // The canonical encoding version is part of the digest buffer.
    assert!(!BUNDLE_SCHEMA_VERSION.is_empty());
}

#[test]
fn field_masking_hides_sensitive_markers_across_all_surfaces_preserving_ref() {
    let policy = masking_policy();

    // Failure surface 1: mask_value over plain strings, including an
    // adjacent-marker/adjacent-token mix and a marker inside the token region.
    let raw = format!("row {SENTINEL} col=secret {REF_TOKEN} tail client-secret end");
    let masked = mask_value(&policy, &raw);
    assert_no_sentinel(&masked);
    assert!(masked.contains(REDACTION_PLACEHOLDER));
    assert!(masked.contains(REF_TOKEN), "ref token lost: {masked}");
    assert!(!masked.contains("client-secret"));

    // Failure surface 2: an authorized ref token that also contains a
    // sensitive marker is preserved whole — the token is checked first at
    // every position, so privileged resolution never breaks.
    let tricky_policy = MaskingPolicy {
        sensitive_markers: vec!["secret".to_string(), SENTINEL.to_string()],
        authorized_ref_token: "ref:secret-locator".to_string(),
    };
    let tricky = mask_value(
        &tricky_policy,
        &format!("before ref:secret-locator after {SENTINEL}"),
    );
    assert_eq!(
        tricky,
        format!("before ref:secret-locator after {REDACTION_PLACEHOLDER}")
    );

    // Pre-seed sentinels across every export surface: paths, columns,
    // nested fields, errors, filenames, cache diagnostics, and the shareable
    // summary.
    let mut bundle = ProofBundle {
        engine_revision: "engine-rev-2026.12".to_string(),
        input_digest: ContentRevision::of_bytes(b"alpha\nbeta\n"),
        rule_version: format!("csv-rules/1 {SENTINEL}"),
        effective_rule_digest: ContentRevision::of_bytes(b"rules v1"),
        left_locators: vec![format!("data/{SENTINEL}-column.csv")],
        right_locators: vec![format!("data/{SENTINEL}-right.csv")],
        coverage_complete: true,
        errors: vec![format!("decode failed for {SENTINEL} field")],
        attachments: vec![
            attachment(
                &format!("att-{SENTINEL}"),
                &format!("evidence/{SENTINEL}-report.csv"),
                b"alpha\n",
                true,
            ),
            attachment(
                "att-clean",
                &format!("evidence/{REF_TOKEN}.csv"),
                b"beta\n",
                false,
            ),
        ],
        shareable_redacted_summary: format!(
            "summary {SENTINEL} with nested {{\"field\": \"{SENTINEL}\"}} ref {REF_TOKEN}"
        ),
        recomputable_origin_refs: vec![format!("origin://{SENTINEL}")],
        bundle_integrity_digest: ContentRevision(String::new()),
    };
    bundle = assemble_proof_bundle(&bundle);

    // Export: every string surface of the bundle is masked recursively,
    // including nested JSON carried inside the shareable summary text and
    // the serialized cache/diagnostic payload below.
    let exported = export_masked_view(&policy, &bundle);
    let exported_text = serde_json::to_string(&exported).unwrap();
    assert_no_sentinel(&exported_text);
    assert!(exported_text.contains(REDACTION_PLACEHOLDER));
    // The authorized dereference token survives the export verbatim.
    assert!(exported_text.contains(REF_TOKEN));

    // Nested JSON (cache entries and debug payloads) is masked key and value.
    let cache_entry: Value = json!({
        "path": format!("cache/{SENTINEL}.json"),
        "column": format!("col/{SENTINEL}"),
        "nested": { "value": format!("deep {SENTINEL}"), "ref": REF_TOKEN },
        "debug_log": format!("TRACE {SENTINEL} resolved {REF_TOKEN}"),
    });
    let masked_cache = mask_json_value(&policy, &cache_entry);
    let masked_cache_text = serde_json::to_string(&masked_cache).unwrap();
    assert_no_sentinel(&masked_cache_text);
    assert!(masked_cache_text.contains(REF_TOKEN));

    // The masked view must not accidentally re-seal or verify as the original:
    // masking changes covered fields, so the sealed digest no longer matches.
    let masked_bundle: ProofBundle = serde_json::from_value(exported).unwrap();
    let verdict = verify_proof_bundle(&masked_bundle, true);
    assert!(
        !verdict.integrity_ok,
        "masked view must not verify as sealed"
    );

    // Re-exporting the masked view is idempotent: no new leaks, token intact.
    let re_exported = export_masked_view(&policy, &masked_bundle);
    let re_exported_text = serde_json::to_string(&re_exported).unwrap();
    assert_no_sentinel(&re_exported_text);
    assert!(re_exported_text.contains(REF_TOKEN));
}
