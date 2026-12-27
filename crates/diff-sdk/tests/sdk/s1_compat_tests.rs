//! S1 / compatibility / fixture / status-mapping SDK tests.
//!
//! Included from `tests/sdk/main.rs` as `mod s1_compat_tests;`.

use super::*;
use diff_sdk::wire::{self, JsonlSession};
use diff_sdk::{ContentRevision, CsvRules, QuickVerdict};

fn read_file_json(rel: &str) -> (Vec<u8>, Value) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    let bytes =
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let text = String::from_utf8(bytes.clone())
        .unwrap_or_else(|error| panic!("{} must be UTF-8: {error}", path.display()));
    let value: Value = serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("{} must parse as JSON: {error}", path.display()));
    (bytes, value)
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (slot, &word) in w[..16].iter_mut().zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(word);
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7)
                ^ w[index - 15].rotate_right(18)
                ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17)
                ^ w[index - 2].rotate_right(19)
                ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (&k_word, &w_word) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_word)
                .wrapping_add(w_word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut out = String::with_capacity(64);
    for word in state {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

fn csv_request_tolerance(
    id: &str,
    lhs: &str,
    rhs: &str,
    tolerance: &str,
    rule_revision: &str,
) -> SdkRequest {
    let rules = CsvRules::decimal_score("id", "score", tolerance);
    let request = CompareRequest::new(
        id,
        format!("{id}.csv"),
        CompareMode::Semantic,
        SourceInput::new("left/review.csv"),
        SourceInput::new("right/review.csv"),
    )
    .with_csv_rules(rules)
    .with_profile(ProfileRef::new("csv-score", rule_revision));
    SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8(lhs),
            right: ByteInput::utf8(rhs),
        },
    }
}

#[test]
fn capabilities_limitations_and_qualified_descriptions() {
    let caps = capabilities();
    let value = serde_json::to_value(&caps).expect("capabilities serialize");
    let again = serde_json::to_value(capabilities()).expect("capabilities serialize again");
    assert_eq!(
        value, again,
        "capabilities including limitations must be deterministic"
    );

    let limitations = value["limitations"]
        .as_object()
        .expect("capabilities.limitations map");
    for key in [
        "read_only_operation",
        "directory_read_only",
        "directory_quick_snapshot_io",
        "content_hash_skipped",
        "directory_budget_scope",
        "sdk_file_reads",
        "batch_partial_semantics",
        "determinism_scope",
    ] {
        let text = limitations
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("limitations.{key} present as string"));
        assert!(!text.trim().is_empty(), "limitations.{key} nonempty");
    }
    let lower = |key: &str| {
        limitations
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase()
    };

    let quick_io = lower("directory_quick_snapshot_io");
    assert!(quick_io.contains("quick"), "{quick_io}");
    assert!(quick_io.contains("read_bytes"), "{quick_io}");
    assert!(quick_io.contains("hash"), "{quick_io}");
    assert!(quick_io.contains("64 kib"), "{quick_io}");
    assert!(quick_io.contains("not bounded"), "{quick_io}");
    assert!(
        quick_io.contains("cancel") && quick_io.contains("time_ms"),
        "{quick_io}"
    );

    let skipped = lower("content_hash_skipped");
    assert!(skipped.contains("content_hash_skipped"), "{skipped}");
    assert!(skipped.contains("no content digest"), "{skipped}");
    assert!(skipped.contains("read_only=false"), "{skipped}");
    assert!(skipped.contains("same-size"), "{skipped}");
    assert!(skipped.contains("stale"), "{skipped}");
    assert!(skipped.contains("entry.is_link"), "{skipped}");
    assert!(skipped.contains("file link"), "{skipped}");
    assert!(skipped.contains("unreadable"), "{skipped}");
    assert!(skipped.contains("not limit_exceeded"), "{skipped}");
    assert!(skipped.contains("limit_exceeded"), "{skipped}");
    assert!(skipped.contains("force read_only=false"), "{skipped}");

    let budget_scope = lower("directory_budget_scope");
    assert!(
        budget_scope.contains("per paired file") || budget_scope.contains("per file"),
        "{budget_scope}"
    );
    assert!(budget_scope.contains("not"), "{budget_scope}");
    assert!(budget_scope.contains("aggregate"), "{budget_scope}");

    let file_reads = lower("sdk_file_reads");
    assert!(file_reads.contains("std::fs::read"), "{file_reads}");
    assert!(file_reads.contains("before"), "{file_reads}");
    assert!(file_reads.contains("read_bytes"), "{file_reads}");

    let operation = lower("read_only_operation");
    assert!(operation.contains("no writes"), "{operation}");
    assert!(operation.contains("not proof"), "{operation}");

    let dir_read_only = lower("directory_read_only");
    assert!(dir_read_only.contains("snapshot"), "{dir_read_only}");
    assert!(dir_read_only.contains("partial"), "{dir_read_only}");
    assert!(dir_read_only.contains("false"), "{dir_read_only}");
    assert!(dir_read_only.contains("write"), "{dir_read_only}");
    assert!(
        dir_read_only.contains("locked/refused regular files"),
        "{dir_read_only}"
    );
    assert!(dir_read_only.contains("directory links"), "{dir_read_only}");
    assert!(dir_read_only.contains("file links"), "{dir_read_only}");

    let batch_semantics = lower("batch_partial_semantics");
    assert!(batch_semantics.contains("partial"), "{batch_semantics}");
    assert!(batch_semantics.contains("succeeded"), "{batch_semantics}");
    assert!(batch_semantics.contains("error_count"), "{batch_semantics}");
    assert!(
        batch_semantics.contains("batchresponse.succeeded"),
        "{batch_semantics}"
    );
    assert!(
        batch_semantics.contains("no error_count"),
        "{batch_semantics}"
    );
    assert!(
        batch_semantics.contains("only a jsonl finished"),
        "{batch_semantics}"
    );
    assert!(
        batch_semantics.contains("item.response.status"),
        "{batch_semantics}"
    );
    assert!(
        batch_semantics.contains("outcome.kind"),
        "{batch_semantics}"
    );
    assert!(
        batch_semantics.contains("no top-level errors"),
        "{batch_semantics}"
    );
    assert!(
        batch_semantics.contains("outcome.result.errors"),
        "{batch_semantics}"
    );
    assert!(
        batch_semantics.contains("outcome.report.request_errors"),
        "{batch_semantics}"
    );
    assert!(
        batch_semantics.contains("outcome.report.scan_issues"),
        "{batch_semantics}"
    );
    assert!(
        batch_semantics.contains("outcome.error"),
        "{batch_semantics}"
    );

    assert!(
        lower("determinism_scope").contains("deterministic"),
        "{}",
        lower("determinism_scope")
    );

    // Qualified quick-mode, limits, and locating descriptions.
    let quick_mode = value["modes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mode| mode["id"] == json!("quick"))
        .expect("quick mode capability")["description"]
        .as_str()
        .unwrap()
        .to_lowercase();
    assert!(quick_mode.contains("metadata-only"), "{quick_mode}");
    assert!(quick_mode.contains("snapshot"), "{quick_mode}");
    assert!(quick_mode.contains("read_bytes"), "{quick_mode}");
    assert!(quick_mode.contains("64 kib"), "{quick_mode}");
    assert!(
        quick_mode.contains("core single-pair comparison kernel"),
        "{quick_mode}"
    );
    assert!(quick_mode.contains("std::fs::read"), "{quick_mode}");
    assert!(
        quick_mode.contains("limitations.sdk_file_reads"),
        "{quick_mode}"
    );
    assert!(
        quick_mode.contains("never proves content equality"),
        "{quick_mode}"
    );

    let read_unit = value["limits"]["units"]["read_bytes"]
        .as_str()
        .unwrap()
        .to_lowercase();
    assert!(
        read_unit.contains("single pair") || read_unit.contains("per paired file"),
        "{read_unit}"
    );
    assert!(read_unit.contains("per paired file"), "{read_unit}");
    assert!(read_unit.contains("std::fs::read"), "{read_unit}");
    assert!(
        read_unit.contains("input bytes") || read_unit.contains("read_bytes"),
        "{read_unit}"
    );
    assert!(
        read_unit.contains("not") || read_unit.contains("never"),
        "{read_unit}"
    );
    assert!(read_unit.contains("aggregate"), "{read_unit}");

    let time_unit = value["limits"]["units"]["time_ms"]
        .as_str()
        .unwrap()
        .to_lowercase();
    assert!(time_unit.contains("per paired file"), "{time_unit}");
    assert!(time_unit.contains("snapshot"), "{time_unit}");
    assert!(time_unit.contains("time_ms"), "{time_unit}");

    let dir_snapshot = value["locating"]["directory_snapshot"]
        .as_str()
        .unwrap()
        .to_lowercase();
    assert!(
        dir_snapshot.contains("content_hash_skipped"),
        "{dir_snapshot}"
    );
    assert!(dir_snapshot.contains("read_only=false"), "{dir_snapshot}");
    assert!(
        dir_snapshot.contains("not a guarantee") || dir_snapshot.contains("not guarantee"),
        "{dir_snapshot}"
    );
}

#[test]
fn old_schema_precedence_over_unknown_or_conflicting_format() {
    for (label, format) in [
        ("unknown-json", Some("json")),
        ("unknown-yaml", Some("yaml")),
        ("conflict-bytes", Some("bytes")),
    ] {
        let mut req = text_request(
            &format!("old-schema-{label}"),
            "alpha\n",
            "beta\n",
            TextRules::default(),
        );
        req.request.schema_version = "draft-1".to_owned();
        req.format = format.map(str::to_owned);
        let response = compare(&req);
        assert_response_invariants(&response);
        assert_eq!(
            response.request_id.as_deref(),
            Some(format!("old-schema-{label}").as_str())
        );
        assert_eq!(response.status, ResponseStatus::Failed);
        let error = expect_error(&response);
        assert_eq!(
            error.code,
            SdkErrorCode::InvalidRequest,
            "{label}: old schema must fail validation before format resolution"
        );
        assert_ne!(error.code, SdkErrorCode::UnsupportedFormat);

        let json_text = serde_json::to_value(&req).unwrap().to_string();
        let decoded = wire::compare_json(&json_text);
        assert!(decoded.framing_ok, "{label}: valid JSON framing");
        assert_eq!(decoded.value, response);
        assert_eq!(
            expect_error(&decoded.value).code,
            SdkErrorCode::InvalidRequest
        );
    }
}

#[test]
fn empty_request_id_items_are_invalid_request_not_duplicates() {
    let empty_a = text_request("", "alpha\n", "alpha\n", TextRules::default());
    let empty_b = text_request("", "beta\n", "beta\n", TextRules::default());
    let unique = text_request("nonempty-id", "same\n", "same\n", TextRules::default());

    let response = batch(&[empty_a.clone(), empty_b.clone(), unique.clone()]);
    assert_eq!(response.total, 3);
    assert_eq!(response.succeeded, 1);
    assert_eq!(response.failed, 2);
    assert!(response.errors.is_empty());
    for item in &response.responses[..2] {
        assert_eq!(item.status, ResponseStatus::Failed);
        assert_eq!(
            item.request_id, None,
            "unusable empty request_id yields None"
        );
        let error = expect_error(item);
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);
        assert_ne!(error.code, SdkErrorCode::DuplicateRequestId);
        assert!(item.read_only && !item.applicable);
    }
    assert_eq!(response.responses[2].status, ResponseStatus::Completed);
    let unique_result = expect_pair(&response.responses[2]);
    assert_eq!(unique_result.validate(), Ok(()));

    // Same behavior through JSON batch.
    let values: Vec<Value> = [&empty_a, &empty_b, &unique]
        .iter()
        .map(|req| serde_json::to_value(*req).unwrap())
        .collect();
    let envelope = json!({"schema_version": SCHEMA_VERSION, "requests": values});
    let decoded = wire::batch_json(&envelope.to_string());
    assert!(decoded.framing_ok);
    assert_eq!(decoded.value.total, 3);
    assert_eq!(decoded.value.succeeded, 1);
    assert_eq!(decoded.value.failed, 2);
    assert_eq!(decoded.value.responses, response.responses);

    // Same behavior through JSONL: each empty-id line executes separately.
    let mut session = JsonlSession::new();
    for (index, req) in [&empty_a, &empty_b, &unique].iter().enumerate() {
        let line = serde_json::to_string(*req).unwrap();
        let outcome = session.process_line(&line);
        assert!(outcome.framing_ok, "line {index} frames validly");
        assert_eq!(outcome.events.len(), 3, "line {index} three events");
        let values: Vec<Value> = outcome
            .events
            .iter()
            .map(|event| serde_json::to_value(event).unwrap())
            .collect();
        if index < 2 {
            assert_eq!(values[0]["request_id"], Value::Null);
        } else {
            assert_eq!(values[0]["request_id"], json!("nonempty-id"));
        }
        assert_eq!(values[2]["framing_ok"], json!(true));
        let item_response = &values[1]["response"];
        if index < 2 {
            assert_eq!(item_response["request_id"], Value::Null);
            assert_eq!(item_response["status"], json!("failed"));
            assert_eq!(item_response["outcome"]["kind"], json!("error"));
            assert_eq!(
                item_response["outcome"]["error"]["code"],
                json!("invalid_request")
            );
            assert_ne!(
                item_response["outcome"]["error"]["code"],
                json!("duplicate_request_id")
            );
        } else {
            assert_eq!(
                *item_response,
                serde_json::to_value(compare(&unique)).unwrap()
            );
        }
    }
}

#[test]
fn legacy_diff_engine_1_request_and_result_compatibility() {
    // Old text request: omits options, fallbacks, and most text rule fields.
    let old_text_request = json!({
        "format": "text",
        "request": {
            "schema_version": SCHEMA_VERSION,
            "request_id": "legacy-text-1",
            "scope": "legacy.txt",
            "left": {"locator": "left/legacy.txt"},
            "right": {"locator": "right/legacy.txt"},
            "mode": "semantic",
            "profile": {"id": "text/default", "rule_revision": "1"},
            "rules": {"text": {"ignore_case": true}},
            "limits": {
                "read_bytes": 67108864u64,
                "decode_item_bytes": 4194304u64,
                "return_bytes": 4194304u64,
                "max_changes": 10000u64,
                "time_ms": 60000u64
            }
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": "Alpha\n"},
            "right": {"encoding": "utf8", "data": "alpha\n"}
        }
    });
    let old_text: SdkRequest =
        serde_json::from_value(old_text_request.clone()).expect("old request deserializes");
    assert!(old_text.request.options.include_changes, "options default");
    assert!(
        old_text
            .request
            .fallbacks
            .allow_byte_fallback_on_decode_error,
        "fallbacks default"
    );
    assert!(old_text.request.rules.text.ignore_case);
    assert!(
        old_text.request.rules.text.ignore_line_endings,
        "TextRules default field"
    );
    assert!(old_text.request.rules.text.replacements.is_empty());
    assert_eq!(
        old_text.request.rules.text.algorithm,
        diff_sdk::TextAlgorithm::Standard
    );

    let text_response = compare(&old_text);
    assert_response_invariants(&text_response);
    assert_eq!(text_response.status, ResponseStatus::Completed);
    let text_result = expect_pair(&text_response);
    assert_eq!(text_result.validate(), Ok(()));
    assert_eq!(text_result.scope, "legacy.txt");
    assert_eq!(text_result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(text_result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(text_result.semantic.basis, Basis::TextRules);
    assert!(!text_result.changes.is_empty());
    let decoded_legacy = wire::compare_json(&old_text_request.to_string());
    assert!(decoded_legacy.framing_ok);
    assert_eq!(decoded_legacy.value, text_response);
    // Direct kernel equality for the legacy request.
    let direct_text = diff_sdk::compare_pair(
        &old_text.request,
        diff_sdk::CompareInputs {
            left: b"Alpha\n",
            right: b"alpha\n",
        },
        &NeverCancel,
    );
    assert_eq!(text_result, &direct_text);

    // Old CSV request: omits options, fallbacks, and optional CSV rule fields.
    let old_csv_request = json!({
        "request": {
            "schema_version": SCHEMA_VERSION,
            "request_id": "legacy-csv-1",
            "scope": "legacy.csv",
            "left": {"locator": "left/legacy.csv"},
            "right": {"locator": "right/legacy.csv"},
            "mode": "semantic",
            "profile": {"id": "csv-score", "rule_revision": "1"},
            "rules": {
                "csv": {
                    "key": "id",
                    "column": "score",
                    "absolute_tolerance": "0.05"
                }
            },
            "limits": {
                "read_bytes": 67108864u64,
                "decode_item_bytes": 4194304u64,
                "return_bytes": 4194304u64,
                "max_changes": 10000u64,
                "time_ms": 60000u64
            }
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": WITHIN_LHS},
            "right": {"encoding": "utf8", "data": BOUNDARY_RHS}
        }
    });
    let old_csv: SdkRequest =
        serde_json::from_value(old_csv_request.clone()).expect("old CSV request deserializes");
    let csv_rules = old_csv
        .request
        .rules
        .csv
        .as_ref()
        .expect("csv rules present");
    assert_eq!(csv_rules.key, "id");
    assert_eq!(csv_rules.column, "score");
    assert_eq!(csv_rules.key_type, CsvKeyType::Text);
    assert_eq!(csv_rules.order, CsvRowOrder::Unordered);
    assert_eq!(csv_rules.value_type, CsvColumnType::Decimal);
    assert_eq!(csv_rules.duplicate_keys, DuplicateKeyPolicy::Ambiguous);
    assert_eq!(csv_rules.delimiter, None);
    assert!(old_csv.request.rules.text.ignore_line_endings);
    let csv_response = compare(&old_csv);
    assert_response_invariants(&csv_response);
    assert_eq!(csv_response.status, ResponseStatus::Completed);
    let csv_result = expect_pair(&csv_response);
    assert_eq!(csv_result.validate(), Ok(()));
    assert_eq!(csv_result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(csv_result.semantic.basis, Basis::CsvCells);
    assert_eq!(csv_result.changes.len(), 1);
    assert_eq!(csv_result.changes[0].importance, Importance::Minor);
    let decoded_csv = wire::compare_json(&old_csv_request.to_string());
    assert!(decoded_csv.framing_ok);
    assert_eq!(decoded_csv.value, csv_response);

    // Old CompareResult JSON missing type_fallbacks and semantic_adapter_invoked.
    let current_result = expect_pair(&compare(&text_request(
        "legacy-result-1",
        "alpha\n",
        "beta\n",
        TextRules::default(),
    )))
    .clone();
    assert!(
        current_result.semantic_adapter_invoked,
        "current semantic result records adapter invocation"
    );
    let mut old_result_json = serde_json::to_value(&current_result).unwrap();
    let object = old_result_json.as_object_mut().unwrap();
    object.remove("type_fallbacks");
    object.remove("semantic_adapter_invoked");
    let old_result: CompareResult =
        serde_json::from_value(old_result_json).expect("old CompareResult deserializes");
    assert!(
        old_result.type_fallbacks.is_empty(),
        "absent type_fallbacks defaults to empty"
    );
    assert!(
        !old_result.semantic_adapter_invoked,
        "absent semantic_adapter_invoked defaults to false"
    );
    assert_eq!(old_result.validate(), Ok(()));
    assert_eq!(old_result.schema_version, SCHEMA_VERSION);
    assert_eq!(old_result.request_id, current_result.request_id);
    assert_eq!(old_result.state, current_result.state);
    assert_eq!(old_result.bytes, current_result.bytes);
    assert_eq!(old_result.semantic, current_result.semantic);
    assert_eq!(old_result.changes, current_result.changes);
    assert!(!old_result.applicable);
}

#[test]
fn csv_003_rule_swap_and_canonical_review_fixture_equality() {
    // Read the canonical fixture and verify our constants are exact.
    let (review_bytes, review) = read_file_json("../../fixtures/review.json");
    assert!(
        !review_bytes.windows(2).any(|pair| pair == b"\r\n"),
        "canonical review.json must use LF line endings"
    );
    assert_eq!(review["mtime_seconds"], json!(REVIEW_MTIME));
    let profile = &review["profile"];
    assert_eq!(profile["id"], json!("csv-score"));
    assert_eq!(profile["revision"], json!("1"));
    assert_eq!(profile["key"], json!("id"));
    assert_eq!(profile["key_type"], json!("text"));
    assert_eq!(profile["order"], json!("unordered"));
    assert_eq!(profile["column"], json!("score"));
    assert_eq!(profile["type"], json!("decimal"));
    assert_eq!(profile["absolute_tolerance"], json!("0.05"));
    assert_eq!(profile["duplicate_keys"], json!("ambiguous"));

    // Local canonical constants: expected SHA-256 digests for the review
    // sample inputs (no dependency on preparation-only external fixtures).
    const WITHIN_LHS_SHA256: &str =
        "02060a5d8c2d852a977cf41dc390e79f7716eb228a4903795f4de8b870e51bcc";
    const WITHIN_RHS_SHA256: &str =
        "82c7b2c8004fd8956d575809635282ed59eb69e04b1a4e0426fd855785fb7d25";
    const BOUNDARY_RHS_SHA256: &str =
        "1ed1353f25eed1b8dd8c5e6027a66b5d29b1a6ce77adb77b0676645b7c7b4e5f";
    const OUTSIDE_RHS_SHA256: &str =
        "c2bb716bd35ad7ff15529cf28eaf84e9ec1ad4343135a1ed7050650c3f8fba9e";
    assert_eq!(sha256_hex(WITHIN_LHS.as_bytes()), WITHIN_LHS_SHA256);
    assert_eq!(sha256_hex(WITHIN_RHS.as_bytes()), WITHIN_RHS_SHA256);
    assert_eq!(sha256_hex(BOUNDARY_RHS.as_bytes()), BOUNDARY_RHS_SHA256);
    assert_eq!(sha256_hex(OUTSIDE_RHS.as_bytes()), OUTSIDE_RHS_SHA256);
    // All review.json cases use the same canonical left input.
    for case in review["cases"].as_array().expect("review cases") {
        assert_eq!(case["lhs"], json!(WITHIN_LHS));
    }

    // Local constants: 0.05 tolerance (profile) and 0.03 rule-swap expectations.
    const RULE_005_TOLERANCE: &str = "0.05";
    const RULE_003_TOLERANCE: &str = "0.03";
    const RULE_003_EXPECTED_SEMANTIC: &str = "different";
    const RULE_003_EXPECTED_IMPORTANCE: &str = "major";
    assert_eq!(profile["absolute_tolerance"], json!(RULE_005_TOLERANCE));
    assert_eq!(RULE_005_TOLERANCE, "0.05");
    assert_eq!(RULE_003_TOLERANCE, "0.03");
    assert_eq!(RULE_003_EXPECTED_SEMANTIC, "different");
    assert_eq!(RULE_003_EXPECTED_IMPORTANCE, "major");
    let expected_003_verdict = if RULE_003_EXPECTED_SEMANTIC == "different" {
        SemanticVerdict::Different
    } else {
        SemanticVerdict::Equivalent
    };
    let expected_003_importance = if RULE_003_EXPECTED_IMPORTANCE == "major" {
        Importance::Major
    } else {
        Importance::Minor
    };
    assert_eq!(expected_003_verdict, SemanticVerdict::Different);
    assert_eq!(expected_003_importance, Importance::Major);

    let samples = [
        (
            "within",
            WITHIN_RHS,
            "10.04",
            SemanticVerdict::Equivalent,
            Importance::Minor,
        ),
        (
            "boundary",
            BOUNDARY_RHS,
            "10.05",
            SemanticVerdict::Equivalent,
            Importance::Minor,
        ),
        (
            "outside",
            OUTSIDE_RHS,
            "10.06",
            SemanticVerdict::Different,
            Importance::Major,
        ),
    ];
    let cases = review["cases"].as_array().expect("review cases");
    assert_eq!(cases.len(), 3);
    for (id, rhs, expected_right, expected_verdict_005, expected_importance_005) in samples {
        let case = cases
            .iter()
            .find(|case| case["request_id"] == json!(id))
            .unwrap_or_else(|| panic!("review case {id}"));
        assert_eq!(case["scope"], json!(format!("{id}.csv")));
        assert_eq!(case["mode"], json!("semantic"));
        assert_eq!(case["lhs"], json!(WITHIN_LHS));
        assert_eq!(case["rhs"], json!(rhs));
        let expected = &case["expected"];
        assert_eq!(expected["bytes"]["basis"], json!("bytewise"));
        assert_eq!(expected["bytes"]["verdict"], json!("different"));
        assert_eq!(expected["semantic"]["basis"], json!("csv_cells"));
        assert_eq!(expected["semantic"]["verdict"], json!(expected_verdict_005));
        assert_eq!(expected["coverage"], json!("complete"));
        assert_eq!(expected["applicable"], json!(false));
        let expected_changes = expected["changes"].as_array().expect("expected changes");
        assert_eq!(expected_changes.len(), 1);
        let expected_change = &expected_changes[0];
        assert_eq!(expected_change["row_key"], json!("1"));
        assert_eq!(expected_change["column"], json!("score"));
        assert_eq!(expected_change["left_value"], json!("10.00"));
        assert_eq!(expected_change["right_value"], json!(expected_right));
        assert_eq!(expected_change["left_record"], json!(1));
        assert_eq!(expected_change["right_record"], json!(2));
        assert_eq!(expected_change["left_span"], json!([11, 16]));
        assert_eq!(expected_change["right_span"], json!([19, 24]));
        assert_eq!(
            expected_change["importance"],
            json!(expected_importance_005)
        );

        // SDK result matches the canonical review.json expected fields.
        let response = compare(&csv_request(id, WITHIN_LHS, rhs));
        let result = expect_pair(&response);
        assert_eq!(result.validate(), Ok(()));
        assert_eq!(result.profile_id, "csv-score");
        assert_eq!(result.rule_revision, "1");
        assert_eq!(result.bytes.basis, Basis::Bytewise);
        assert_eq!(result.bytes.verdict, BytesVerdict::Different);
        assert_eq!(result.semantic.basis, Basis::CsvCells);
        assert_eq!(result.semantic.verdict, expected_verdict_005);
        assert_eq!(result.coverage.state, CoverageState::Complete);
        assert!(!result.applicable);
        assert_eq!(result.changes.len(), 1);
        let change = &result.changes[0];
        assert_eq!(change.row_key.as_deref(), Some("1"));
        assert_eq!(change.column.as_deref(), Some("score"));
        assert_eq!(change.left_value.as_deref(), Some("10.00"));
        assert_eq!(change.right_value.as_deref(), Some(expected_right));
        assert_eq!(change.left_record, Some(1));
        assert_eq!(change.right_record, Some(2));
        assert_eq!(change.importance, expected_importance_005);
        assert_eq!(
            change.left.as_ref().map(|l| l.span),
            Some(ByteSpan::new(11, 16))
        );
        assert_eq!(
            change.right.as_ref().map(|r| r.span),
            Some(ByteSpan::new(19, 24))
        );
        let result_json = serde_json::to_value(result).unwrap();
        assert_eq!(result_json["bytes"]["basis"], expected["bytes"]["basis"]);
        assert_eq!(
            result_json["bytes"]["verdict"],
            expected["bytes"]["verdict"]
        );
        assert_eq!(
            result_json["semantic"]["basis"],
            expected["semantic"]["basis"]
        );
        assert_eq!(
            result_json["semantic"]["verdict"],
            expected["semantic"]["verdict"]
        );
        assert_eq!(result_json["coverage"]["state"], expected["coverage"]);
        assert_eq!(result_json["applicable"], expected["applicable"]);
        assert_eq!(
            result_json["changes"][0]["row_key"],
            expected_change["row_key"]
        );
        assert_eq!(
            result_json["changes"][0]["column"],
            expected_change["column"]
        );
        assert_eq!(
            result_json["changes"][0]["left_value"],
            expected_change["left_value"]
        );
        assert_eq!(
            result_json["changes"][0]["right_value"],
            expected_change["right_value"]
        );
        assert_eq!(
            result_json["changes"][0]["left_record"],
            expected_change["left_record"]
        );
        assert_eq!(
            result_json["changes"][0]["right_record"],
            expected_change["right_record"]
        );
        assert_eq!(
            result_json["changes"][0]["left"]["span"],
            json!({"start": expected_change["left_span"][0], "end": expected_change["left_span"][1]})
        );
        assert_eq!(
            result_json["changes"][0]["right"]["span"],
            json!({"start": expected_change["right_span"][0], "end": expected_change["right_span"][1]})
        );
        assert_eq!(
            result_json["changes"][0]["importance"],
            expected_change["importance"]
        );

        // Rule swap to absolute_tolerance 0.03: all three become different/major.
        let swapped = csv_request_tolerance(id, WITHIN_LHS, rhs, "0.03", "rule-0.03");
        let response_003 = compare(&swapped);
        assert_response_invariants(&response_003);
        assert_eq!(response_003.status, ResponseStatus::Completed);
        let result_003 = expect_pair(&response_003);
        assert_eq!(result_003.validate(), Ok(()));
        assert_eq!(result_003.profile_id, "csv-score");
        assert_eq!(result_003.rule_revision, "rule-0.03");
        assert_eq!(result_003.bytes.basis, Basis::Bytewise);
        assert_eq!(result_003.bytes.verdict, BytesVerdict::Different);
        assert_eq!(result_003.semantic.basis, Basis::CsvCells);
        assert_eq!(result_003.semantic.verdict, expected_003_verdict);
        assert_eq!(result_003.semantic.verdict, SemanticVerdict::Different);
        assert_eq!(result_003.coverage.state, CoverageState::Complete);
        assert_eq!(result_003.changes.len(), 1);
        let change_003 = &result_003.changes[0];
        assert_eq!(change_003.importance, expected_003_importance);
        assert_eq!(change_003.importance, Importance::Major);
        assert_eq!(change_003.row_key.as_deref(), Some("1"));
        assert_eq!(change_003.column.as_deref(), Some("score"));
        assert_eq!(change_003.left_value.as_deref(), Some("10.00"));
        assert_eq!(change_003.right_value.as_deref(), Some(expected_right));
        assert_eq!(change_003.left_record, Some(1));
        assert_eq!(change_003.right_record, Some(2));
        assert_eq!(
            change_003.left.as_ref().map(|l| l.span),
            Some(ByteSpan::new(11, 16))
        );
        assert_eq!(
            change_003.right.as_ref().map(|r| r.span),
            Some(ByteSpan::new(19, 24))
        );
        assert!(!result_003.applicable);
    }
}

#[test]
fn status_mapping_pair_stale_and_pair_time_ms_zero() {
    let mut stale_request = text_request("stale-pair-1", "alpha\n", "beta\n", TextRules::default());
    stale_request.request.left.expected_revision = Some(ContentRevision(
        "blake3:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
    ));
    let response = compare(&stale_request);
    assert_response_invariants(&response);
    assert_eq!(response.request_id.as_deref(), Some("stale-pair-1"));
    assert_eq!(response.status, ResponseStatus::Stale);
    assert!(response.read_only);
    assert!(!response.applicable);
    let result = expect_pair(&response);
    assert_eq!(result.validate(), Ok(()));
    assert_eq!(result.state, RunState::Stale);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::StaleRevision));
    assert!(result.changes.is_empty());
    assert!(result
        .errors
        .iter()
        .any(|error| error.code == ErrorCode::StaleRevision && error.side == Some(Side::Left)));

    // Pair-level limits.time_ms == 0 fails before any mode verdict.
    for (index, mode) in [
        CompareMode::Semantic,
        CompareMode::Exact,
        CompareMode::Quick,
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("pair-time-zero-{index}");
        let mut request = match mode {
            CompareMode::Semantic => text_request(&id, "alpha\n", "beta\n", TextRules::default()),
            CompareMode::Exact | CompareMode::Quick => SdkRequest {
                format: None,
                request: CompareRequest::new(
                    &id,
                    format!("{id}.bin"),
                    mode,
                    SourceInput::new("left.bin"),
                    SourceInput::new("right.bin"),
                ),
                input: CompareInput::Inline {
                    left: ByteInput::utf8("alpha\n"),
                    right: ByteInput::utf8("beta\n"),
                },
            },
        };
        request.request.limits = Limits {
            time_ms: 0,
            ..Limits::default()
        };
        let response = compare(&request);
        assert_response_invariants(&response);
        assert_eq!(response.status, ResponseStatus::Failed, "{mode:?}");
        let result = expect_pair(&response);
        assert_eq!(result.validate(), Ok(()), "{mode:?}");
        assert_eq!(result.state, RunState::Failed, "{mode:?}");
        assert_eq!(result.mode, mode);
        assert_eq!(result.bytes.verdict, BytesVerdict::Unknown, "{mode:?}");
        assert_eq!(
            result.semantic.verdict,
            SemanticVerdict::Unknown,
            "{mode:?}"
        );
        assert_eq!(
            result.coverage.reason,
            Some(GapReason::LimitExceeded),
            "{mode:?}"
        );
        assert!(result.errors.iter().any(|error| {
            error.code == ErrorCode::LimitExceeded && error.limit == Some(LimitKind::Time)
        }));
        assert!(result.changes.is_empty());
        assert!(!result.applicable);
    }

    // Quick metadata match remains metadata-only and never equivalent.
    let mut quick = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "quick-match-sanity",
            "quick.bin",
            CompareMode::Quick,
            SourceInput::new("left.bin").with_metadata(3, Some(REVIEW_MTIME)),
            SourceInput::new("right.bin").with_metadata(3, Some(REVIEW_MTIME)),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8("abc"),
            right: ByteInput::utf8("abd"),
        },
    };
    let quick_response = compare(&quick);
    let quick_result = expect_pair(&quick_response);
    assert_eq!(quick_result.validate(), Ok(()));
    assert_eq!(quick_result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(quick_result.bytes.basis, Basis::Metadata);
    assert_eq!(
        quick_result.metadata.as_ref().map(|m| m.verdict),
        Some(QuickVerdict::MetadataMatch)
    );
    quick.request.request_id.clear();
    assert_eq!(
        expect_error(&compare(&quick)).code,
        SdkErrorCode::InvalidRequest
    );
}
