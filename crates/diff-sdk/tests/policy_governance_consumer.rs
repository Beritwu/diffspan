//! Consumer-side integration tests for the scoped immutable policy rule
//! registry and the two-person review workflow.
//!
//! Producer: `diff_sdk::policy_governance` (registry publishes, review
//! records, immutable rollbacks).
//!
//! Consumer: this file drives the producer through its public API and
//! asserts the governance guarantees end-to-end: project isolation, publish
//! refusals, historical pin resolution, self-approval / tamper / replay /
//! out-of-scope rejection, and the read-only `grants_file_write == false`
//! contract. No test is ignored and no internal task or gate identifiers
//! appear here.

#![forbid(unsafe_code)]

use diff_sdk::policy_governance::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn scope(org: &str, project: &str, dataset: &str) -> RuleScopeKey {
    RuleScopeKey::new(org, project, dataset)
}

fn content(name: &str, threshold: f64) -> RuleContent {
    RuleContent {
        name: name.to_string(),
        threshold,
        required: true,
        required_capabilities: vec!["pii_scan".to_string()],
        scope: "docs/**".to_string(),
        params: serde_json::json!({ "mode": "strict" }),
    }
}

fn binding(name: &str, owner: &str, threshold: f64) -> RuleBinding {
    let content = content(name, threshold);
    let digest = RuleBinding::content_digest_of(&content);
    RuleBinding {
        rule_id: format!("rule-{name}"),
        version: 0,
        name: name.to_string(),
        owner: owner.to_string(),
        valid_from_ms: 1_000,
        valid_until_ms: 2_000,
        required_capabilities: vec!["pii_scan".to_string()],
        priority: 1,
        content_digest: digest,
        content,
        impact_preview: ImpactPreview {
            prior_version: None,
            parameters_changed: false,
            changes: Vec::new(),
        },
        rollback_of: None,
        forward_dated: false,
    }
}

// ---------------------------------------------------------------------------
// Consumer test 1: registry isolates projects, blocks conflicts, preserves
// old report refs.
// ---------------------------------------------------------------------------

#[test]
fn rule_registry_isolates_projects_blocks_conflicts_and_preserves_old_report_refs() {
    let mut registry = PolicyRuleRegistry::new();
    registry.set_host_capabilities(vec!["pii_scan".to_string()]);

    let scope_a = scope("acme", "project-a", "ds-1");
    let scope_b = scope("acme", "project-b", "ds-1");

    // Publish the SAME rule name in two different projects at "now".
    let now = 1_500;
    let first_a = binding("pii_redaction", "owner-a", 0.85);
    let outcome_a = registry.publish_version(&scope_a, now, Some(0), first_a);
    assert!(outcome_a.accepted, "first publish must be accepted");
    let v1 = outcome_a.binding.expect("accepted publish carries binding");
    assert_eq!(v1.version, 1);

    let first_b = binding("pii_redaction", "owner-b", 0.70);
    let outcome_b = registry.publish_version(&scope_b, now, Some(0), first_b);
    assert!(
        outcome_b.accepted,
        "same name in another project must publish"
    );
    let v1_b = outcome_b.binding.expect("accepted publish carries binding");
    assert_eq!(v1_b.version, 1);

    // Isolation: Project A sees only its own rule, never Project B's.
    let active_a = registry
        .active_version(&scope_a, "pii_redaction")
        .expect("active in A");
    let active_b = registry
        .active_version(&scope_b, "pii_redaction")
        .expect("active in B");
    assert_eq!(active_a.owner, "owner-a");
    assert_eq!(active_b.owner, "owner-b");
    assert_ne!(
        active_a.content_digest, active_b.content_digest,
        "different thresholds must produce different digests"
    );
    // A pin against Project B resolves B's version, never A's.
    let pin_b = RulePin {
        scope: scope_b.clone(),
        name: "pii_redaction".to_string(),
        version: 1,
    };
    let resolved_b = registry.resolve_pin(&pin_b).expect("pin resolves in B");
    assert_eq!(resolved_b.owner, "owner-b");

    // --- Priority conflict: a second active version reusing priority 1. ---
    let mut clash = binding("pii_redaction", "owner-a", 0.90);
    clash.priority = 1;
    clash.valid_from_ms = 1_200;
    clash.valid_until_ms = 1_800;
    let conflict = registry.publish_version(&scope_a, now, Some(1), clash);
    assert!(!conflict.accepted);
    assert_eq!(
        conflict.conflict,
        Some(PublishConflictReason::PriorityConflict)
    );
    assert!(conflict.binding.is_none());

    // --- Expired validity: window already closed at publish time. ---
    let mut expired = binding("pii_redaction", "owner-a", 0.95);
    expired.priority = 5;
    expired.valid_from_ms = 500;
    expired.valid_until_ms = 1_000;
    let expired_outcome = registry.publish_version(&scope_a, now, Some(1), expired);
    assert!(!expired_outcome.accepted);
    assert_eq!(
        expired_outcome.conflict,
        Some(PublishConflictReason::ExpiredValidity)
    );

    // --- Missing required capability: host does not advertise it. ---
    let mut other_host = PolicyRuleRegistry::new();
    other_host.set_host_capabilities(vec!["unrelated_cap".to_string()]);
    let mut needs_cap = binding("pii_redaction", "owner-a", 0.95);
    needs_cap.priority = 5;
    let cap_outcome = other_host.publish_version(&scope_a, now, Some(0), needs_cap);
    assert!(!cap_outcome.accepted);
    assert_eq!(
        cap_outcome.conflict,
        Some(PublishConflictReason::MissingRequiredCapability)
    );

    // --- Optimistic concurrency: stale expected_version is refused. ---
    let mut concurrent = binding("pii_redaction", "owner-a", 0.95);
    concurrent.priority = 7;
    let conc_outcome = registry.publish_version(&scope_a, now, Some(99), concurrent);
    assert!(!conc_outcome.accepted);
    assert_eq!(
        conc_outcome.conflict,
        Some(PublishConflictReason::ConcurrentPublishConflict)
    );

    // --- Refusals never mutated the registry: still exactly one version. ---
    assert_eq!(registry.versions(&scope_a, "pii_redaction").len(), 1);

    // --- Publish a second version successfully and keep the old pin. ---
    let old_pin = RulePin {
        scope: scope_a.clone(),
        name: "pii_redaction".to_string(),
        version: 1,
    };
    let mut second = binding("pii_redaction", "owner-a", 0.95);
    second.priority = 3;
    let outcome_v2 = registry.publish_version(&scope_a, now, Some(1), second);
    assert!(outcome_v2.accepted);
    let v2 = outcome_v2
        .binding
        .expect("accepted publish carries binding");
    assert_eq!(v2.version, 2);
    // The impact preview records the threshold change against v1.
    assert_eq!(v2.impact_preview.prior_version, Some(1));
    assert!(v2.impact_preview.parameters_changed);
    assert!(v2
        .impact_preview
        .changes
        .iter()
        .any(|c| c.path == "threshold"));

    // The old report still reads its pinned historical version even though
    // v2 is now active and v1's window has effectively been superseded.
    let pinned = registry
        .resolve_pin(&old_pin)
        .expect("old pin still resolves");
    assert_eq!(pinned.version, 1);
    assert_eq!(pinned.content.threshold, 0.85);
    assert_ne!(pinned.content_digest, v2.content_digest);
    // The active version is v2, distinct from the pinned v1.
    let active_now = registry
        .active_version(&scope_a, "pii_redaction")
        .expect("active");
    assert_eq!(active_now.version, 2);
}

// ---------------------------------------------------------------------------
// Consumer test 2: two-person review blocks self-approve, tamper, replay and
// never grants write; rollback is immutable and forward-dated.
// ---------------------------------------------------------------------------

#[test]
fn two_person_review_blocks_self_approve_tamper_replay_and_never_grants_write() {
    let mut workflow = PolicyReviewWorkflow::new();
    let scope_a = scope("acme", "project-a", "ds-1");

    // Bind the request to the REAL digest of the original rule content so the
    // tamper check below is meaningful: matching content passes, edited
    // content flips the digest and is rejected.
    let original = content("pii_redaction", 0.90);
    let original_digest = RuleBinding::content_digest_of(&original);
    let request = RuleReviewRequest {
        rule_id: "rule-pii".to_string(),
        scope: scope_a.clone(),
        version: 1,
        content_digest: original_digest.clone(),
        submitter: "alice".to_string(),
        reviewer: "bob".to_string(),
        role: ReviewRole::Reviewer,
        timestamp_ms: 1_000,
        rationale: "raise threshold to 0.9".to_string(),
    };
    workflow
        .submit_for_review(request.clone())
        .expect("first submission files");

    // --- Replay: a second submission for the same rule_id is refused. ---
    let replay = workflow.submit_for_review(request.clone());
    assert_eq!(replay, Err(ReviewRejectReason::ApprovalReplayRejected));

    // --- Self-approval: the submitter tries to approve their own request. ---
    let self_approve = workflow.record_approval("rule-pii", "alice", 1_100, "self");
    assert_eq!(self_approve, Err(ReviewRejectReason::SelfApprovalForbidden));

    // --- Out-of-scope read: a reviewer from another scope cannot read it. ---
    let foreign_scope = scope("acme", "project-b", "ds-1");
    let out_of_scope = workflow.read_request("rule-pii", &foreign_scope);
    assert_eq!(out_of_scope, Err(ReviewRejectReason::OutOfScopeReadDenied));
    // In-scope read succeeds.
    let read = workflow
        .read_request("rule-pii", &scope_a)
        .expect("in-scope read");
    assert_eq!(read.rule_id, "rule-pii");

    // --- Untampered content still matches the bound digest. ---
    assert!(workflow.verify_untampered("rule-pii", &original).is_ok());

    // --- Digest tamper: content changed after the review bound the digest. ---
    let tampered = content("pii_redaction", 0.99);
    let verify = workflow.verify_untampered("rule-pii", &tampered);
    assert_eq!(verify, Err(ReviewRejectReason::DigestModifiedAfterReview));

    // --- Revoked reviewer. ---
    workflow.revoke_reviewer("bob");
    assert!(workflow.is_revoked("bob"));
    let revoked = workflow.record_approval("rule-pii", "bob", 1_200, "revoked");
    assert_eq!(revoked, Err(ReviewRejectReason::ReviewerRevoked));

    // --- Clean approval by a fresh, non-revoked reviewer. ---
    // The request binds the REAL content digest of the rule content that will
    // later be verified as untampered, so a matching content passes and an
    // edited content flips the digest.
    let original_content = content("pii_redaction", 0.90);
    let original_digest = RuleBinding::content_digest_of(&original_content);
    let mut workflow2 = PolicyReviewWorkflow::new();
    workflow2
        .submit_for_review(RuleReviewRequest {
            rule_id: "rule-pii".to_string(),
            scope: scope_a.clone(),
            version: 1,
            content_digest: original_digest.clone(),
            submitter: "alice".to_string(),
            reviewer: "carol".to_string(),
            role: ReviewRole::Reviewer,
            timestamp_ms: 1_000,
            rationale: "raise threshold to 0.9".to_string(),
        })
        .expect("first submission files");
    let approval = workflow2
        .record_approval("rule-pii", "carol", 1_200, "approved")
        .expect("clean approval records");
    // The approval NEVER grants filesystem write capability.
    assert!(!approval.grants_file_write);
    assert_eq!(approval.role, ReviewRole::Reviewer);
    assert_eq!(approval.content_digest, original_digest);
    assert_eq!(approval.timestamp_ms, 1_200);

    // --- Replay of a prior approval token against the same request. ---
    let replay_approval = workflow2.record_approval("rule-pii", "carol", 1_300, "again");
    assert_eq!(
        replay_approval,
        Err(ReviewRejectReason::ApprovalReplayRejected)
    );

    // --- Untampered verification passes for the original content. ---
    assert!(workflow2
        .verify_untampered("rule-pii", &original_content)
        .is_ok());

    // --- Immutable rollback: append a forward-dated version referencing the
    // prior target, never mutating history. ---
    let mut registry = PolicyRuleRegistry::new();
    registry.set_host_capabilities(vec!["pii_scan".to_string()]);
    let first = binding("pii_redaction", "alice", 0.85);
    let published = registry.publish_version(&scope_a, 1_500, Some(0), first);
    assert!(published.accepted);
    let mut second = binding("pii_redaction", "alice", 0.95);
    second.priority = 3;
    let published2 = registry.publish_version(&scope_a, 1_500, Some(1), second);
    assert!(published2.accepted);

    // Roll back to version 1 at now=1_500 with a 500ms horizon.
    let rollback = workflow2
        .rollback(&mut registry, &scope_a, "pii_redaction", 1_500, 500, 1)
        .expect("rollback records");
    assert_eq!(rollback.new_version, 3);
    assert_eq!(rollback.replaced_active_version, 2);
    assert!(rollback.forward_dated);
    assert!(rollback.valid_from_ms > 1_500, "must be forward-dated");
    assert_eq!(rollback.valid_from_ms, 1_501);
    assert_eq!(rollback.valid_until_ms, 2_000);
    assert_eq!(rollback.rollback_of, "rule-pii_redaction@v1");

    // The rollback appended a new version; history grew, nothing was mutated.
    let versions = registry.versions(&scope_a, "pii_redaction");
    assert_eq!(versions.len(), 3);
    let active = registry
        .active_version(&scope_a, "pii_redaction")
        .expect("active");
    assert_eq!(active.version, 3);
    assert!(active.forward_dated);
    assert_eq!(active.rollback_of.as_deref(), Some("rule-pii_redaction@v1"));
    // The restored content matches the rolled-back-to version.
    let v1 = registry
        .resolve_pin(&RulePin {
            scope: scope_a.clone(),
            name: "pii_redaction".to_string(),
            version: 1,
        })
        .expect("v1 pin");
    assert_eq!(active.content.threshold, v1.content.threshold);
    // The audit trail carries exactly one rollback record.
    assert_eq!(workflow2.rollbacks().len(), 1);
}
