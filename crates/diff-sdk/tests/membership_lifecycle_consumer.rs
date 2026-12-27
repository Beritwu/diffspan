//! Consumer-side integration tests for `diff_sdk::membership_lifecycle`.
//!
//! Trace under test:
//!
//! ```text
//! MembershipLifecycleOrchestrator
//!   -> evaluate_entitlement / sync_lifecycle   (display + notices + fallback)
//!   -> gate_premium_feature / require_premium_access
//!   -> view_historical_report / evaluate_file_restore
//!   -> basic_local_compare -> diff_sdk::compare (local read-only kernel)
//! ```
//!
//! Two consumer scenarios:
//!
//! 1. [`entitlement_journey_handles_single_dual_partner_grants_and_blocks_unauthed_dirs`]:
//!    direct, partner and gift grants across all synthetic origins; dual-origin
//!    combined grants; the offline subscription entrypoint with zero payment
//!    calls; strict dual gating of all four premium features by BOTH active
//!    entitlement and explicit directory authorization; and single-origin
//!    expiry while a partner grant remains active without duplicate purchase
//!    prompts.
//! 2. [`lifecycle_degrades_gracefully_keeps_basic_compare_and_dedups_reactivation_notice`]:
//!    total expiry and verifier unavailability halt premium queries and smart
//!    alerts while basic local `diff_sdk::compare`, already-authorized
//!    historical report viewing and local file-restore capability remain
//!    functional; re-activation restores features and emits no duplicate
//!    restoration notice across repeated reconciliation and repeated cycles.
//!
//! These tests are feature-independent: they run identically under
//! `--all-features` and `--no-default-features`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use diff_sdk::membership_lifecycle::*;
use diff_sdk::{
    ByteInput, CompareInput, CompareMode, CompareOutcome, CompareRequest, ResponseStatus,
    SdkRequest, SourceInput,
};

/// Fixed evaluation start time shared by both scenarios.
const BASE_TIME_MS: u64 = 1_000_000;

/// Build one inline semantic text comparison request for the local fallback.
fn inline_compare_request() -> SdkRequest {
    SdkRequest {
        format: None,
        request: CompareRequest::new(
            "lifecycle-basic-compare",
            "demo.txt",
            CompareMode::Semantic,
            SourceInput::new("left/demo.txt"),
            SourceInput::new("right/demo.txt"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8("alpha\nbeta\n"),
            right: ByteInput::utf8("alpha\ngamma\n"),
        },
    }
}

#[test]
fn entitlement_journey_handles_single_dual_partner_grants_and_blocks_unauthed_dirs() {
    let mut lifecycle = MembershipLifecycleOrchestrator::new();
    assert_eq!(lifecycle.verifier_state(), VerifierState::Available);

    // Offline subscription entrypoint: deterministic local entry with zero
    // payment or network calls.
    let mut entrypoint = offline_subscription_entrypoint("Core Offline Plan");
    assert_eq!(entrypoint.state, OfflineSubscriptionState::Ready);
    assert!(!entrypoint.payment_network_required);
    assert_eq!(entrypoint.real_payment_calls, 0);
    assert_eq!(
        entrypoint.entrypoint_id,
        "offline-subscription-core-offline-plan"
    );
    let offline_grant = entrypoint.activate_offline(BASE_TIME_MS, 60_000);
    assert_eq!(entrypoint.state, OfflineSubscriptionState::Activated);
    assert!(!entrypoint.payment_network_required);
    assert_eq!(entrypoint.real_payment_calls, 0);
    assert_eq!(offline_grant.origin, GrantOrigin::CoreDirect);
    assert_eq!(offline_grant.expires_at_ms, BASE_TIME_MS + 60_000);
    assert!(!offline_grant.is_gift);

    // Direct core grant, partner grant and an active partner gift all start
    // active, forming a multi-origin combined grant.
    lifecycle.add_grant(EntitlementGrant::new(
        "grant-core",
        GrantOrigin::CoreDirect,
        BASE_TIME_MS + 1_000,
    ));
    lifecycle.add_grant(EntitlementGrant::new(
        "grant-alpha",
        GrantOrigin::PartnerAlpha,
        BASE_TIME_MS + 6_000,
    ));
    lifecycle.add_grant(EntitlementGrant::gift(
        "grant-beta-gift",
        GrantOrigin::PartnerBeta,
        BASE_TIME_MS + 8_000,
    ));

    lifecycle.set_directory_authorization(DirectoryAuthorization::authorized("dir-authorized"));
    lifecycle.set_directory_authorization(DirectoryAuthorization::denied("dir-denied"));
    lifecycle.set_directory_authorization(DirectoryAuthorization::missing("dir-explicit-missing"));

    let display = lifecycle.evaluate_entitlement(BASE_TIME_MS);
    assert_eq!(display.schema_version, MEMBERSHIP_LIFECYCLE_SCHEMA_VERSION);
    assert_eq!(
        display.grant_origins,
        vec![
            GrantOrigin::CoreDirect,
            GrantOrigin::PartnerAlpha,
            GrantOrigin::PartnerBeta
        ]
    );
    assert_eq!(
        display.active_origins,
        vec![
            GrantOrigin::CoreDirect,
            GrantOrigin::PartnerAlpha,
            GrantOrigin::PartnerBeta
        ]
    );
    assert!(display.dual_origin_active);
    assert_eq!(display.active_gift_count, 1);
    assert_eq!(display.active_gift_ids, vec!["grant-beta-gift".to_string()]);
    assert_eq!(display.standing, EntitlementStanding::Active);
    assert!(display.entitlement_active);
    assert!(display.grants.iter().all(|g| g.state == GrantState::Active));
    assert!(display.purchase_prompt.is_none());
    assert!(!display.duplicate_purchase_prompt_suppressed);
    assert_eq!(display.offline_subscription.real_payment_calls, 0);
    assert!(!display.offline_subscription.payment_network_required);

    let json = serde_json::to_value(&display).expect("display is serializable");
    assert_eq!(json["standing"], serde_json::json!("active"));
    assert_eq!(json["dual_origin_active"], serde_json::json!(true));
    assert_eq!(
        json["offline_subscription"]["real_payment_calls"].as_u64(),
        Some(0)
    );

    // Every premium feature requires BOTH active entitlement and explicit
    // directory authorization; missing or denied directory auth refuses.
    for feature in PremiumFeature::all() {
        let allowed = lifecycle.gate_premium_feature(feature, "dir-authorized", BASE_TIME_MS);
        assert!(
            allowed.allowed,
            "{feature:?} must be allowed for an authorized directory with active entitlement"
        );
        assert!(allowed.refusal.is_none());
        assert_eq!(
            allowed.directory_authorization,
            DirectoryAuthorizationState::Authorized
        );
        assert_eq!(allowed.active_origins.len(), 3);

        let missing = lifecycle.gate_premium_feature(feature, "dir-missing", BASE_TIME_MS);
        assert!(
            !missing.allowed,
            "{feature:?} must refuse a missing directory auth"
        );
        assert_eq!(
            missing.refusal,
            Some(GateRefusalReason::DirectoryAuthorizationMissing)
        );
        assert_eq!(
            missing.directory_authorization,
            DirectoryAuthorizationState::Missing
        );

        let explicit_missing =
            lifecycle.gate_premium_feature(feature, "dir-explicit-missing", BASE_TIME_MS);
        assert!(!explicit_missing.allowed);
        assert_eq!(
            explicit_missing.refusal,
            Some(GateRefusalReason::DirectoryAuthorizationMissing)
        );

        let denied = lifecycle.gate_premium_feature(feature, "dir-denied", BASE_TIME_MS);
        assert!(!denied.allowed);
        assert_eq!(
            denied.refusal,
            Some(GateRefusalReason::DirectoryAuthorizationDenied)
        );
        assert_eq!(
            denied.directory_authorization,
            DirectoryAuthorizationState::Denied
        );
    }

    let access = lifecycle
        .require_premium_access(PremiumFeature::ContextPack, "dir-authorized", BASE_TIME_MS)
        .expect("authorized directory with active entitlement must receive access");
    assert_eq!(access.feature, PremiumFeature::ContextPack);
    assert_eq!(
        access.entitlement_origins,
        vec![
            GrantOrigin::CoreDirect,
            GrantOrigin::PartnerAlpha,
            GrantOrigin::PartnerBeta
        ]
    );
    let refusal = lifecycle
        .require_premium_access(PremiumFeature::HistoryChain, "dir-missing", BASE_TIME_MS)
        .expect_err("missing directory authorization must refuse results");
    assert_eq!(
        refusal.reason,
        GateRefusalReason::DirectoryAuthorizationMissing
    );

    // Single-origin expiry: the core grant expires at BASE_TIME_MS + 1_000 while partner
    // grants remain active. Features stay available and no duplicate purchase
    // prompt is issued.
    let t_partial = BASE_TIME_MS + 1_000;
    let partial = lifecycle.evaluate_entitlement(t_partial);
    let core = partial
        .grants
        .iter()
        .find(|grant| grant.grant_id == "grant-core")
        .expect("core grant must be displayed");
    assert_eq!(core.state, GrantState::Expired);
    assert_eq!(core.remaining_ms, 0);
    let alpha = partial
        .grants
        .iter()
        .find(|grant| grant.grant_id == "grant-alpha")
        .expect("partner alpha grant must be displayed");
    assert_eq!(alpha.state, GrantState::Active);
    assert_eq!(partial.standing, EntitlementStanding::PartialExpiry);
    assert!(partial.entitlement_active);
    assert_eq!(
        partial.active_origins,
        vec![GrantOrigin::PartnerAlpha, GrantOrigin::PartnerBeta]
    );
    assert!(partial.dual_origin_active);
    assert_eq!(partial.active_gift_count, 1);
    assert!(
        partial.purchase_prompt.is_none(),
        "must not issue a duplicate purchase prompt while partner grants remain active"
    );
    assert!(partial.duplicate_purchase_prompt_suppressed);

    for feature in PremiumFeature::all() {
        let decision = lifecycle.gate_premium_feature(feature, "dir-authorized", t_partial);
        assert!(
            decision.allowed,
            "{feature:?} must stay available after single-origin expiry"
        );
        assert_eq!(decision.standing, EntitlementStanding::PartialExpiry);
        assert!(decision.refusal.is_none());
    }
    let fallback = lifecycle.fallback_capabilities(t_partial);
    assert!(!fallback.premium_queries_halted);
    assert!(!fallback.smart_alerts_halted);
    assert!(fallback.degradation_reason.is_none());
}

#[test]
fn lifecycle_degrades_gracefully_keeps_basic_compare_and_dedups_reactivation_notice() {
    let mut lifecycle = MembershipLifecycleOrchestrator::new();
    lifecycle.set_directory_authorization(DirectoryAuthorization::authorized("docs-authorized"));
    lifecycle.add_grant(EntitlementGrant::new(
        "grant-core-1",
        GrantOrigin::CoreDirect,
        2_000,
    ));

    let t_active = 1_000;
    let initial = lifecycle.sync_lifecycle(t_active);
    assert_eq!(initial.standing, EntitlementStanding::Active);
    assert!(initial.new_notices.is_empty());
    assert!(!initial.fallback.premium_queries_halted);
    assert!(!initial.fallback.smart_alerts_halted);

    // Total expiry halts premium queries and alerts.
    let t_expired = 2_500;
    let expired = lifecycle.sync_lifecycle(t_expired);
    assert_eq!(expired.standing, EntitlementStanding::Expired);
    assert!(!expired.display.entitlement_active);
    assert!(expired.display.purchase_prompt.is_some());
    assert_eq!(expired.new_notices.len(), 1);
    assert_eq!(
        expired.new_notices[0].kind,
        LifecycleNoticeKind::EntitlementExpired
    );
    assert!(expired.fallback.premium_queries_halted);
    assert!(expired.fallback.smart_alerts_halted);
    assert!(expired.fallback.basic_local_compare_available);
    assert!(expired.fallback.authorized_history_viewing_available);
    assert!(expired.fallback.file_restore_available);
    assert_eq!(
        expired.fallback.degradation_reason,
        Some(DegradationReason::EntitlementExpired)
    );
    for feature in PremiumFeature::all() {
        let decision = lifecycle.gate_premium_feature(feature, "docs-authorized", t_expired);
        assert!(
            !decision.allowed,
            "{feature:?} must be halted on total expiry"
        );
        assert_eq!(
            decision.refusal,
            Some(GateRefusalReason::EntitlementExpired)
        );
    }

    // Basic local compare keeps working through both diff_sdk::compare and the
    // fallback helper.
    let request = inline_compare_request();
    let direct = diff_sdk::compare(&request);
    assert_eq!(direct.status, ResponseStatus::Completed);
    assert!(direct.read_only);
    assert!(matches!(&direct.outcome, CompareOutcome::Pair { .. }));
    let via_fallback = basic_local_compare(&request);
    assert_eq!(via_fallback.status, ResponseStatus::Completed);

    // Already-authorized historical report viewing stays functional; never
    // authorized reports stay hidden with no summary leakage.
    let report = HistoricalReport {
        report_id: "report-42".to_string(),
        directory_id: "docs-authorized".to_string(),
        previously_authorized: true,
        summary: "prior authorized diff summary".to_string(),
    };
    let view = lifecycle.view_historical_report(&report);
    assert!(view.visible);
    assert_eq!(
        view.summary.as_deref(),
        Some("prior authorized diff summary")
    );
    assert!(!view.entitlement_required);
    assert!(!view.verifier_required);
    let unauthorized = HistoricalReport {
        report_id: "report-43".to_string(),
        previously_authorized: false,
        ..report.clone()
    };
    let hidden = lifecycle.view_historical_report(&unauthorized);
    assert!(!hidden.visible);
    assert!(hidden.summary.is_none());
    assert_eq!(
        hidden.refusal,
        Some(HistoryViewRefusal::NotPreviouslyAuthorized)
    );

    // Local file-restore capability stays functional without entitlement.
    let restore = FileRestoreRequest {
        restore_id: "restore-7".to_string(),
        directory_id: "docs-authorized".to_string(),
        relative_path: "docs/policy.md".to_string(),
        target_revision: "rev-7".to_string(),
    };
    let restore_decision = lifecycle.evaluate_file_restore(&restore);
    assert!(restore_decision.allowed);
    assert!(!restore_decision.entitlement_required);
    assert!(!restore_decision.verifier_required);
    assert!(restore_decision.refusal.is_none());

    // Re-activation restores features and emits exactly one restoration notice.
    let reactivated = lifecycle
        .reactivate_grant("grant-core-1", t_expired, 5_000)
        .expect("known grant must reactivate");
    assert_eq!(reactivated.expires_at_ms, 7_500);
    let restored = lifecycle.sync_lifecycle(t_expired);
    assert_eq!(restored.standing, EntitlementStanding::Active);
    assert_eq!(restored.new_notices.len(), 1);
    assert_eq!(
        restored.new_notices[0].kind,
        LifecycleNoticeKind::EntitlementRestored
    );
    assert!(restored.new_notices[0].message.contains("core_direct"));
    assert!(!restored.fallback.premium_queries_halted);
    assert!(restored.display.purchase_prompt.is_none());
    for feature in PremiumFeature::all() {
        assert!(
            lifecycle
                .gate_premium_feature(feature, "docs-authorized", t_expired)
                .allowed
        );
    }

    // Repeating re-activation or reconciliation produces no duplicate notice.
    let again = lifecycle
        .reactivate_grant("grant-core-1", t_expired, 5_000)
        .expect("known grant must reactivate");
    assert_eq!(again.expires_at_ms, 7_500);
    let quiet = lifecycle.sync_lifecycle(t_expired);
    assert!(quiet.new_notices.is_empty());
    assert_eq!(lifecycle.notices().len(), 2);

    // A second expiry/re-activation cycle suppresses duplicate notices while
    // still restoring feature access.
    let second_expiry = lifecycle.sync_lifecycle(7_500);
    assert_eq!(second_expiry.standing, EntitlementStanding::Expired);
    assert!(
        second_expiry.new_notices.is_empty(),
        "duplicate expiry notice must be deduplicated"
    );
    assert_eq!(second_expiry.suppressed_duplicate_notices, 1);
    lifecycle
        .reactivate_grant("grant-core-1", 7_500, 5_000)
        .expect("known grant must reactivate");
    let second_restore = lifecycle.sync_lifecycle(7_500);
    assert_eq!(second_restore.standing, EntitlementStanding::Active);
    assert!(
        second_restore.new_notices.is_empty(),
        "duplicate re-activation notice must be deduplicated"
    );
    assert_eq!(second_restore.suppressed_duplicate_notices, 1);
    assert_eq!(lifecycle.notices().len(), 2);
    assert!(
        lifecycle
            .gate_premium_feature(PremiumFeature::SmartAlerts, "docs-authorized", 7_500)
            .allowed
    );

    // Verifier unavailability degrades exactly like total expiry while the
    // local fallback surface remains functional.
    lifecycle.set_verifier_state(VerifierState::Unavailable);
    let unverified = lifecycle.sync_lifecycle(7_500);
    assert_eq!(
        unverified.standing,
        EntitlementStanding::VerifierUnavailable
    );
    assert!(unverified.fallback.premium_queries_halted);
    assert!(unverified.fallback.smart_alerts_halted);
    assert_eq!(
        unverified.fallback.degradation_reason,
        Some(DegradationReason::VerifierUnavailable)
    );
    assert_eq!(unverified.new_notices.len(), 1);
    assert_eq!(
        unverified.new_notices[0].kind,
        LifecycleNoticeKind::VerifierUnavailable
    );
    for feature in PremiumFeature::all() {
        let decision = lifecycle.gate_premium_feature(feature, "docs-authorized", 7_500);
        assert!(
            !decision.allowed,
            "{feature:?} must be halted without a verifier"
        );
        assert_eq!(
            decision.refusal,
            Some(GateRefusalReason::VerifierUnavailable)
        );
    }
    assert_eq!(
        diff_sdk::compare(&request).status,
        ResponseStatus::Completed
    );
    assert!(lifecycle.view_historical_report(&report).visible);
    assert!(lifecycle.evaluate_file_restore(&restore).allowed);

    // Verifier recovery restores access without duplicating the restoration
    // notice for the same active origin set.
    lifecycle.set_verifier_state(VerifierState::Available);
    let recovered = lifecycle.sync_lifecycle(7_500);
    assert_eq!(recovered.standing, EntitlementStanding::Active);
    assert!(
        recovered.new_notices.is_empty(),
        "duplicate restoration notice is suppressed"
    );
    assert_eq!(recovered.suppressed_duplicate_notices, 1);
    assert!(
        lifecycle
            .gate_premium_feature(PremiumFeature::HistoryChain, "docs-authorized", 7_500)
            .allowed
    );
}
