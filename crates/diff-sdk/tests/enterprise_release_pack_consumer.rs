//! Consumer coverage for the `enterprise_release_pack` enterprise delivery
//! lane.
//!
//! Two scenarios, both written from the consumer side (only the public
//! `enterprise_release_pack` surface is used):
//!
//! 1. [`local_and_service_ports_agree_and_reject_incompatible_offline_or_overquota`]:
//!    the local SDK port and the service client port return identical
//!    recomputed facts on valid input, while a missing capability, an offline
//!    state, a legacy caller protocol version and a quota overflow each return
//!    an explicit structured rejection with the matching deterministic code.
//! 2. [`release_pack_blocks_unverified_component_and_rejects_membership_substitution`]:
//!    a clean cleared manifest passes, while an unverified-rights component, a
//!    pending-license component, an incompatible client ABI version and an
//!    ordinary membership-as-distribution claim each block delivery cleanly
//!    with zero external system dependencies.

#![forbid(unsafe_code)]

use diff_sdk::enterprise_release_pack::{
    evaluate_client_port_call, evaluate_client_port_parity, evaluate_enterprise_release_pack,
    ClientCompatRequest, ClientPort, DistributionScope, PortRejectionCode, ReleaseComponent,
    RightsStatus,
};

/// Build a valid client port call template on the local SDK port.
fn valid_call(port: ClientPort, request_id: &str) -> ClientCompatRequest {
    ClientCompatRequest {
        port,
        request_id: request_id.to_string(),
        project_scope: "alpha-project".to_string(),
        caller_protocol_version: "diff-sdk/1".to_string(),
        offline: false,
        cancelled: false,
        required_capability: "text-rules/1".to_string(),
        quota_bytes: 1_024,
        left_bytes: b"alpha reconciliation report".to_vec(),
        right_bytes: b"alpha reconciliation report".to_vec(),
        left_revision: None,
        right_revision: None,
    }
}

/// Build a fully cleared release component.
fn cleared_component(component_id: &str) -> ReleaseComponent {
    ReleaseComponent {
        component_id: component_id.to_string(),
        source_revision: format!("blake3:src-{component_id}"),
        dependencies: vec!["diff-core".to_string()],
        signoff_basis: "internal-security-review".to_string(),
        distribution_scope: DistributionScope::PrivateEnterprise,
        abi_version: "diff-abi/1".to_string(),
        rights_status: RightsStatus::Cleared,
        membership_only: false,
    }
}

#[test]
fn local_and_service_ports_agree_and_reject_incompatible_offline_or_overquota() {
    // --- Positive: local SDK and service client ports return identical
    // recomputed facts on the same valid input bytes.
    let template = valid_call(ClientPort::LocalSdk, "req-parity");
    let report = evaluate_client_port_parity(&template);
    assert!(
        report.facts_agree,
        "all ports must agree on identical recomputed facts: {report:?}"
    );
    assert!(
        report.rejections_uniform,
        "no port should reject on a valid call: {report:?}"
    );
    assert_eq!(report.verdicts.len(), 3);
    for verdict in &report.verdicts {
        assert!(
            verdict.is_ok(),
            "port `{}` must produce facts on a valid call: {verdict:?}",
            verdict.port.as_str()
        );
        let facts = verdict.facts.as_ref().expect("facts must be present");
        assert_eq!(facts.request_id, "req-parity");
        assert!(facts.bytes_same, "identical inputs must report bytes_same");
        assert_eq!(facts.verdict, "same");
        assert!(
            facts.left_revision.is_some() && facts.right_revision.is_some(),
            "semantic mode must resolve content revisions: {facts:?}"
        );
    }
    // Every producing port carries the same facts digest.
    let digests: Vec<&str> = report
        .verdicts
        .iter()
        .filter_map(|verdict| verdict.facts.as_ref())
        .map(|facts| facts.facts_digest.as_str())
        .collect();
    assert!(
        digests.windows(2).all(|pair| pair[0] == pair[1]),
        "all producing ports must share one facts digest: {digests:?}"
    );

    // Direct single-port evaluation agrees with the parity report.
    let local = evaluate_client_port_call(&valid_call(ClientPort::LocalSdk, "req-direct"));
    let service = evaluate_client_port_call(&valid_call(ClientPort::ServiceClient, "req-direct"));
    assert_eq!(
        local.facts, service.facts,
        "local and service ports must agree"
    );

    // --- Failure: missing capability is rejected with a structured code.
    let mut missing = valid_call(ClientPort::CAbi, "req-missing-cap");
    missing.required_capability = String::new();
    let verdict = evaluate_client_port_call(&missing);
    assert!(!verdict.produced_facts);
    assert_eq!(
        verdict.rejection_code(),
        Some(PortRejectionCode::MissingCapability)
    );
    assert!(verdict
        .rejection
        .as_ref()
        .unwrap()
        .detail
        .contains("capability"));

    // --- Failure: offline mode refuses the call before any work.
    let mut offline = valid_call(ClientPort::ServiceClient, "req-offline");
    offline.offline = true;
    let verdict = evaluate_client_port_call(&offline);
    assert!(!verdict.produced_facts);
    assert_eq!(verdict.rejection_code(), Some(PortRejectionCode::Offline));
    assert!(verdict
        .rejection
        .as_ref()
        .unwrap()
        .detail
        .contains("offline"));

    // --- Failure: an incompatible legacy caller protocol version is rejected.
    let mut legacy = valid_call(ClientPort::LocalSdk, "req-legacy");
    legacy.caller_protocol_version = "diff-sdk/0".to_string();
    let verdict = evaluate_client_port_call(&legacy);
    assert!(!verdict.produced_facts);
    assert_eq!(
        verdict.rejection_code(),
        Some(PortRejectionCode::IncompatibleCallerVersion)
    );
    assert!(verdict
        .rejection
        .as_ref()
        .unwrap()
        .detail
        .contains("diff-sdk/0"));

    // --- Failure: quota overflow is rejected before the kernel runs.
    let mut overquota = valid_call(ClientPort::LocalSdk, "req-overquota");
    overquota.quota_bytes = 4; // below the declared input size
    let verdict = evaluate_client_port_call(&overquota);
    assert!(!verdict.produced_facts);
    assert_eq!(
        verdict.rejection_code(),
        Some(PortRejectionCode::QuotaExceeded)
    );
    assert!(verdict.rejection.as_ref().unwrap().detail.contains("quota"));

    // --- Cancellation propagates as a deterministic rejection.
    let mut cancelled = valid_call(ClientPort::CAbi, "req-cancelled");
    cancelled.cancelled = true;
    let verdict = evaluate_client_port_call(&cancelled);
    assert!(!verdict.produced_facts);
    assert_eq!(verdict.rejection_code(), Some(PortRejectionCode::Cancelled));

    // --- Project scope isolation: a call bound to another scope never shares
    // facts with the alpha scope (the digest is scope-derived via the kernel
    // request id and scope).
    let mut other_scope = valid_call(ClientPort::LocalSdk, "req-scope-b");
    other_scope.project_scope = "beta-project".to_string();
    let scope_a = evaluate_client_port_call(&valid_call(ClientPort::LocalSdk, "req-scope-a"));
    let scope_b = evaluate_client_port_call(&other_scope);
    assert_ne!(
        scope_a.facts.as_ref().map(|f| &f.request_id),
        scope_b.facts.as_ref().map(|f| &f.request_id),
        "different scopes carry different request identities"
    );
}

#[test]
fn release_pack_blocks_unverified_component_and_rejects_membership_substitution() {
    // --- Positive: a clean cleared manifest passes with no block reasons.
    let clean = vec![
        cleared_component("core-kernel"),
        cleared_component("format-adapters"),
        cleared_component("service-client"),
    ];
    let verdict = evaluate_enterprise_release_pack(&clean);
    assert!(
        verdict.released,
        "a fully cleared pack must pass distribution: {verdict:?}"
    );
    assert!(verdict.blocked_reasons.is_empty());
    assert!(verdict.uncleared_components.is_empty());
    assert!(verdict.incompatible_abi_components.is_empty());
    assert!(!verdict.membership_substitution_attempted);
    assert_eq!(verdict.component_count, 3);

    // --- Failure: an unverified-rights component hard-blocks the pack.
    let mut unverified = cleared_component("analytics-addon");
    unverified.rights_status = RightsStatus::Unverified;
    let verdict =
        evaluate_enterprise_release_pack(&[cleared_component("core-kernel"), unverified.clone()]);
    assert!(!verdict.released, "unverified component must block release");
    assert!(verdict.is_blocked());
    assert_eq!(verdict.uncleared_components, vec!["analytics-addon"]);
    assert!(
        verdict
            .blocked_reasons
            .iter()
            .any(|reason| reason.contains("unverified") && reason.contains("analytics-addon")),
        "blocked reason must cite the unverified component: {verdict:?}"
    );

    // --- Failure: a pending-license component also hard-blocks the pack.
    let mut pending = cleared_component("third-party-bundle");
    pending.rights_status = RightsStatus::PendingLicense;
    let verdict = evaluate_enterprise_release_pack(&[pending.clone()]);
    assert!(!verdict.released);
    assert_eq!(verdict.uncleared_components, vec!["third-party-bundle"]);
    assert!(
        verdict
            .blocked_reasons
            .iter()
            .any(|reason| reason.contains("pending_license")),
        "blocked reason must name the pending-license status: {verdict:?}"
    );

    // --- Failure: an incompatible client ABI version hard-blocks the pack.
    let mut bad_abi = cleared_component("legacy-bridge");
    bad_abi.abi_version = "diff-abi/0".to_string();
    let verdict = evaluate_enterprise_release_pack(&[bad_abi.clone()]);
    assert!(!verdict.released, "incompatible ABI must block release");
    assert_eq!(verdict.incompatible_abi_components, vec!["legacy-bridge"]);
    assert!(
        verdict
            .blocked_reasons
            .iter()
            .any(|reason| reason.contains("diff-abi/0") && reason.contains("legacy-bridge")),
        "blocked reason must cite the incompatible ABI component: {verdict:?}"
    );

    // --- Failure: ordinary membership entitlement never substitutes for
    // commercial distribution clearance. A membership-only component that is
    // itself unverified is blocked, and the blocked reasons cite the
    // unlicensed/unverified component — never the membership claim as a
    // sufficient entitlement.
    let mut membership_only = cleared_component("member-tool");
    membership_only.rights_status = RightsStatus::Unverified;
    membership_only.membership_only = true;
    let verdict = evaluate_enterprise_release_pack(&[membership_only.clone()]);
    assert!(
        !verdict.released,
        "membership-only unverified component must block release"
    );
    assert!(
        verdict.membership_substitution_attempted,
        "the membership substitution attempt must be flagged"
    );
    assert_eq!(verdict.uncleared_components, vec!["member-tool"]);
    // The block cites the component's own unverified status, not membership.
    assert!(
        verdict
            .blocked_reasons
            .iter()
            .any(|reason| reason.contains("unverified") && reason.contains("member-tool")),
        "blocked reason must cite the unverified component itself: {verdict:?}"
    );
    assert!(
        verdict
            .blocked_reasons
            .iter()
            .any(|reason| reason.contains("membership") && reason.contains("never substitutes")),
        "membership must be explicitly rejected as a clearance substitute: {verdict:?}"
    );

    // --- A cleared component that merely carries membership_only=true still
    // passes: membership alone is not a block when rights are cleared.
    let cleared_membership = {
        let mut component = cleared_component("member-core");
        component.membership_only = true;
        component
    };
    let verdict = evaluate_enterprise_release_pack(&[cleared_membership]);
    assert!(
        verdict.released,
        "a cleared component is not blocked by a membership flag alone: {verdict:?}"
    );
    assert!(!verdict.membership_substitution_attempted);
}
