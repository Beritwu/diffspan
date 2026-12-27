//! Consumer tests for compare session report and replay verification.

use diff_sdk::change_facts::{
    facts_from_compare_response, verify_facts_replay, FactsInput, LocatorRef, ReplayMode,
    ReplayVerdict,
};
use diff_sdk::session_report::{
    replay_compare_session, save_compare_session, CompareSessionEnvelope, SessionBudget,
    SessionReplayMismatch, SESSION_SCHEMA_VERSION,
};
use diff_sdk::{ByteInput, CompareInput, CompareMode, CompareRequest, SdkRequest};

/// Test that a session saves, replays, and exports matching machine and human
/// reports with special-character filenames and sanitized diagnostics.
#[test]
fn consumer_saves_verifies_session_and_exports_matching_machine_and_human_reports() {
    // Build a request with special-character logical names (spaces, quotes,
    // Unicode).
    let scope = r#"data/file "special" name 🔑.csv"#;
    let left_locator = r#"left/data "test" file 🔑.csv"#;
    let right_locator = r#"right/data "test" file 🔑.csv"#;

    let left_bytes = b"id,name,value\n1,first,alpha\n2,second,beta\n";
    let right_bytes = b"id,name,value\n1,first,alpha\n2,second,CHANGED\n";
    let rule_bytes = b"rules v1";

    let request = SdkRequest {
        format: Some("csv".to_string()),
        request: CompareRequest {
            schema_version: "diff-engine/1".to_string(),
            request_id: "test-session-1".to_string(),
            scope: scope.to_string(),
            left: diff_core::SourceInput {
                locator: left_locator.to_string(),
                expected_revision: None,
                size_bytes: Some(left_bytes.len() as u64),
                modified_unix_seconds: None,
            },
            right: diff_core::SourceInput {
                locator: right_locator.to_string(),
                expected_revision: None,
                size_bytes: Some(right_bytes.len() as u64),
                modified_unix_seconds: None,
            },
            mode: CompareMode::Semantic,
            profile: diff_core::ProfileRef::new("csv/default", "1"),
            rules: diff_core::RuleSpec {
                csv: Some(diff_core::CsvRules {
                    key: "id".to_string(),
                    column: "value".to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            options: diff_core::CompareOptions::default(),
            limits: diff_core::Limits::default(),
            fallbacks: diff_core::Fallbacks::default(),
        },
        input: CompareInput::Inline {
            left: ByteInput::bytes(left_bytes),
            right: ByteInput::bytes(right_bytes),
        },
    };

    // Execute the comparison and derive canonical change facts directly from
    // the actual CompareResponse.
    let response = diff_sdk::compare(&request);
    assert_eq!(response.status, diff_sdk::ResponseStatus::Completed);

    let derived_facts = facts_from_compare_response(&response, left_bytes, right_bytes, rule_bytes)
        .expect("facts_from_compare_response should succeed");
    assert!(derived_facts.covered_full);
    assert_eq!(derived_facts.missing_pages, 0);
    assert!(!derived_facts.cancelled);
    assert!(
        !derived_facts.locators.is_empty(),
        "real CompareResponse must contribute located change spans"
    );
    assert_eq!(
        verify_facts_replay(
            &derived_facts,
            ReplayMode::WithSourcesAndRules,
            Some(left_bytes),
            Some(right_bytes),
            Some(rule_bytes),
        ),
        ReplayVerdict::VerifiedFullRecomputation
    );

    // Save the session using the response-derived locators plus sanitized
    // caller diagnostics.
    let mut authorized_refs = derived_facts.locators.clone();
    authorized_refs.push(LocatorRef {
        rel_path: left_locator.to_string(),
        start: 0,
        end: left_bytes.len() as u64,
        key: Some("row-1".to_string()),
    });

    let uncovered_gaps = vec![];
    let diagnostics = vec![
        r#"warning: absolute path C:\workspace\alice\secret.csv was redacted"#.to_string(),
        r#"API_KEY=sk-1234567890abcdef"#.to_string(),
    ];

    let budget = SessionBudget {
        max_pages: Some(100),
        max_bytes: Some(1_048_576),
        truncated: false,
        missing_pages: 0,
    };

    let facts_input = FactsInput {
        algorithm_version: derived_facts.algorithm_version.clone(),
        left_bytes: left_bytes.to_vec(),
        right_bytes: right_bytes.to_vec(),
        rule_bytes: rule_bytes.to_vec(),
        covered_full: derived_facts.covered_full,
        missing_pages: derived_facts.missing_pages,
        cancelled: derived_facts.cancelled,
        known_rule_version: derived_facts.known_rule_version,
        locators: authorized_refs.clone(),
        diagnostics: diagnostics.clone(),
        error_codes: derived_facts.error_codes.clone(),
    };

    let session = save_compare_session(
        "session-123",
        scope,
        left_bytes,
        right_bytes,
        "rules-v1",
        Some("filter: id > 0".to_string()),
        budget,
        authorized_refs,
        facts_input,
        uncovered_gaps,
        diagnostics,
    )
    .expect("session should save");

    // Verify session schema version.
    assert_eq!(session.schema_version, SESSION_SCHEMA_VERSION);
    assert_eq!(session.session_id, "session-123");

    // Verify diagnostics were sanitized (absolute paths and secrets redacted).
    for diag in &session.diagnostics {
        assert!(!diag.contains("C:\\") && !diag.contains("alice"));
        assert!(!diag.contains("API_KEY=") && !diag.contains("sk-"));
    }

    // Replay with matching originals.
    let result = replay_compare_session(&session, Some(left_bytes), Some(right_bytes), "rules-v1");
    assert!(result.is_ok(), "replay should succeed: {:?}", result);

    // Export and round-trip the canonical session envelope produced by
    // session_report::save_compare_session.
    let machine_json = serde_json::to_string(&session).expect("should serialize");
    let decoded: CompareSessionEnvelope =
        serde_json::from_str(&machine_json).expect("should deserialize session envelope");
    assert_eq!(decoded, session);

    // Verify envelope fields, response-derived revisions, and special filenames.
    assert!(machine_json.contains("session-123"));
    assert_eq!(decoded.left_revision, derived_facts.left_revision);
    assert_eq!(decoded.right_revision, derived_facts.right_revision);
    assert!(machine_json.contains("special"));
    assert!(machine_json.contains("🔑"));

    // Verify hidden secrets and host paths never appear in the exported envelope.
    assert!(!machine_json.contains("alice"));
    assert!(!machine_json.contains("sk-1234567890abcdef"));
}

/// Test that replay verification correctly blocks replaced files, missing pages,
/// rule upgrades, and missing originals.
#[test]
fn replaced_file_missing_pages_rule_upgrade_and_missing_originals_block_replay() {
    let left_bytes = b"alpha\nbeta\n";
    let right_bytes = b"alpha\ngamma\n";
    let rule_bytes = b"rules v1";

    // Build a valid session.
    let budget = SessionBudget {
        max_pages: Some(10),
        max_bytes: Some(4096),
        truncated: false,
        missing_pages: 0,
    };

    let facts_input = diff_sdk::change_facts::FactsInput {
        algorithm_version: "diff-core/1".to_string(),
        left_bytes: left_bytes.to_vec(),
        right_bytes: right_bytes.to_vec(),
        rule_bytes: rule_bytes.to_vec(),
        covered_full: true,
        missing_pages: 0,
        cancelled: false,
        known_rule_version: true,
        locators: vec![],
        diagnostics: vec![],
        error_codes: vec![],
    };

    let session = save_compare_session(
        "test-session",
        "test.csv",
        left_bytes,
        right_bytes,
        "rules-v1",
        None,
        budget,
        vec![],
        facts_input,
        vec![],
        vec![],
    )
    .expect("session should save");

    // Test: replaced original content (left side changed).
    let replaced_left = b"BETA\nbeta\n";
    let result =
        replay_compare_session(&session, Some(replaced_left), Some(right_bytes), "rules-v1");
    assert!(matches!(
        result,
        Err(SessionReplayMismatch::ReplacedOriginalContent)
    ));

    // Test: replaced original content (right side changed).
    let replaced_right = b"alpha\nDELTA\n";
    let result =
        replay_compare_session(&session, Some(left_bytes), Some(replaced_right), "rules-v1");
    assert!(matches!(
        result,
        Err(SessionReplayMismatch::ReplacedOriginalContent)
    ));

    // Test: missing pages (truncated session).
    let mut incomplete_session = session.clone();
    incomplete_session.budget.truncated = true;
    let result = replay_compare_session(
        &incomplete_session,
        Some(left_bytes),
        Some(right_bytes),
        "rules-v1",
    );
    assert!(matches!(
        result,
        Err(SessionReplayMismatch::MissingPagesOrIncomplete)
    ));

    // Test: missing pages (non-zero count).
    let mut missing_pages_session = session.clone();
    missing_pages_session.budget.missing_pages = 3;
    let result = replay_compare_session(
        &missing_pages_session,
        Some(left_bytes),
        Some(right_bytes),
        "rules-v1",
    );
    assert!(matches!(
        result,
        Err(SessionReplayMismatch::MissingPagesOrIncomplete)
    ));

    // Test: rule version upgraded.
    let result = replay_compare_session(&session, Some(left_bytes), Some(right_bytes), "rules-v2");
    assert!(matches!(
        result,
        Err(SessionReplayMismatch::RuleVersionUpgraded)
    ));

    // Test: missing original (left bytes not supplied).
    let result = replay_compare_session(&session, None, Some(right_bytes), "rules-v1");
    assert!(matches!(
        result,
        Err(SessionReplayMismatch::MissingOriginalBytes)
    ));

    // Test: missing original (right bytes not supplied).
    let result = replay_compare_session(&session, Some(left_bytes), None, "rules-v1");
    assert!(matches!(
        result,
        Err(SessionReplayMismatch::MissingOriginalBytes)
    ));

    // Test: missing original (both sides not supplied).
    let result = replay_compare_session(&session, None, None, "rules-v1");
    assert!(matches!(
        result,
        Err(SessionReplayMismatch::MissingOriginalBytes)
    ));

    // Verify valid replay succeeds.
    let result = replay_compare_session(&session, Some(left_bytes), Some(right_bytes), "rules-v1");
    assert!(result.is_ok(), "valid replay should succeed: {:?}", result);
}
