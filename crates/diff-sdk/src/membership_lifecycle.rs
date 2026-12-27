//! Standalone client entitlement lifecycle and graceful fallback orchestrator.
//!
//! This module models the synthetic entitlement lifecycle of a client without
//! performing any real payment or network call:
//!
//! * **Grant origins.** Entitlements can arrive from
//!   [`GrantOrigin::CoreDirect`], [`GrantOrigin::PartnerAlpha`] or
//!   [`GrantOrigin::PartnerBeta`]. Several concurrently active grants from
//!   distinct origins form a dual-origin combined grant
//!   ([`EntitlementDisplay::dual_origin_active`]).
//! * **Gifts and expiry.** Each [`EntitlementGrant`] may be an active gift and
//!   carries an expiry timestamp evaluated against a caller-supplied clock.
//!   A grant is active while `now_ms < expires_at_ms`; the expiry timestamp
//!   itself is already expired.
//! * **Offline subscription entrypoint.** [`offline_subscription_entrypoint`]
//!   prepares a synthetic local subscription entry. Activating it mints a
//!   local grant and always reports zero real payment network calls.
//! * **Strict premium gating.** Premium features
//!   ([`PremiumFeature::HistoryChain`], [`PremiumFeature::MultiHopImpact`],
//!   [`PremiumFeature::SmartAlerts`] and [`PremiumFeature::ContextPack`])
//!   require BOTH an effective active entitlement (verifier available and at
//!   least one active grant) AND explicit directory authorization. Missing or
//!   denied directory authorization always refuses the result.
//! * **Graceful fallback.** Total expiry or verifier unavailability halts new
//!   premium queries and smart alerts while basic local
//!   [`basic_local_compare`] (`crate::compare`), already-authorized historical
//!   report viewing and local file-restore capability checks stay functional.
//! * **Re-activation dedup.** Re-activating a grant restores features and
//!   emits at most one restoration notice; repeated reconciliations and
//!   repeated expiry/re-activation cycles never duplicate the same notice.
//!
//! The module is deterministic and uses only `std`, `serde` and the crate's
//! own comparison entrypoint. The legacy lifecycle orchestrator performs no
//! filesystem or network I/O; the offline license verification layer and
//! [`PersistedMembershipStore`] described below persist state atomically under
//! a caller-supplied `state_dir` and never touch the network.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{compare, CompareResponse, SdkRequest};

/// Schema version written into lifecycle display snapshots.
pub const MEMBERSHIP_LIFECYCLE_SCHEMA_VERSION: &str = "diff-sdk/membership-lifecycle/1";

// ---------------------------------------------------------------------------
// Grant origins and grants
// ---------------------------------------------------------------------------

/// Synthetic origin that issued an entitlement grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantOrigin {
    /// Direct grant from the core entitlement issuer.
    CoreDirect,
    /// Grant issued through the first partner channel.
    PartnerAlpha,
    /// Grant issued through the second partner channel.
    PartnerBeta,
}

impl GrantOrigin {
    /// Stable snake-case name used in messages and dedup keys.
    pub fn as_str(self) -> &'static str {
        match self {
            GrantOrigin::CoreDirect => "core_direct",
            GrantOrigin::PartnerAlpha => "partner_alpha",
            GrantOrigin::PartnerBeta => "partner_beta",
        }
    }
}

/// Expiry/lifecycle state of one grant at a point in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    /// The grant is not revoked and its expiry timestamp is in the future.
    Active,
    /// The grant reached or passed its expiry timestamp.
    Expired,
    /// The grant was explicitly revoked before expiry.
    Revoked,
}

/// One synthetic entitlement grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementGrant {
    /// Stable identifier of this grant.
    pub grant_id: String,
    /// Origin channel that issued the grant.
    pub origin: GrantOrigin,
    /// Whether this grant is an active gift rather than a paid plan.
    pub is_gift: bool,
    /// Expiry boundary in milliseconds; the grant is active while
    /// `now_ms < expires_at_ms`.
    pub expires_at_ms: u64,
    /// Whether the grant has been explicitly revoked.
    pub revoked: bool,
}

impl EntitlementGrant {
    /// Build an active, non-gift grant expiring at `expires_at_ms`.
    pub fn new(grant_id: impl Into<String>, origin: GrantOrigin, expires_at_ms: u64) -> Self {
        Self {
            grant_id: grant_id.into(),
            origin,
            is_gift: false,
            expires_at_ms,
            revoked: false,
        }
    }

    /// Build an active gift grant expiring at `expires_at_ms`.
    pub fn gift(grant_id: impl Into<String>, origin: GrantOrigin, expires_at_ms: u64) -> Self {
        Self {
            grant_id: grant_id.into(),
            origin,
            is_gift: true,
            expires_at_ms,
            revoked: false,
        }
    }

    /// Mark this grant as revoked.
    pub fn with_revoked(mut self) -> Self {
        self.revoked = true;
        self
    }

    /// Evaluate the grant's state at `now_ms`.
    ///
    /// Revocation takes precedence over expiry.
    pub fn state_at(&self, now_ms: u64) -> GrantState {
        if self.revoked {
            GrantState::Revoked
        } else if now_ms >= self.expires_at_ms {
            GrantState::Expired
        } else {
            GrantState::Active
        }
    }

    /// Whether this grant is active at `now_ms`.
    pub fn is_active_at(&self, now_ms: u64) -> bool {
        self.state_at(now_ms) == GrantState::Active
    }
}

/// Display projection of one grant at a point in time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantDisplay {
    /// Stable identifier of the grant.
    pub grant_id: String,
    /// Origin channel that issued the grant.
    pub origin: GrantOrigin,
    /// Whether the grant is a gift.
    pub is_gift: bool,
    /// Expiry boundary in milliseconds.
    pub expires_at_ms: u64,
    /// Expiry/lifecycle state at the evaluated time.
    pub state: GrantState,
    /// Remaining active milliseconds; `0` when not active.
    pub remaining_ms: u64,
}

fn grant_display(grant: &EntitlementGrant, now_ms: u64) -> GrantDisplay {
    let state = grant.state_at(now_ms);
    let remaining_ms = match state {
        GrantState::Active => grant.expires_at_ms.saturating_sub(now_ms),
        GrantState::Expired | GrantState::Revoked => 0,
    };
    GrantDisplay {
        grant_id: grant.grant_id.clone(),
        origin: grant.origin,
        is_gift: grant.is_gift,
        expires_at_ms: grant.expires_at_ms,
        state,
        remaining_ms,
    }
}

/// Overall entitlement standing derived from all grants and the verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementStanding {
    /// Verifier is available and every stored grant is active.
    Active,
    /// Verifier is available and at least one grant is active while at least
    /// one other grant is expired or revoked.
    PartialExpiry,
    /// Verifier is available and no grant is active.
    Expired,
    /// The entitlement verifier could not confirm the stored grants.
    VerifierUnavailable,
}

/// Availability of the entitlement verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifierState {
    /// The verifier is reachable and its answer is trusted.
    Available,
    /// The verifier is unreachable; premium access is halted.
    Unavailable,
}

// ---------------------------------------------------------------------------
// Directory authorization
// ---------------------------------------------------------------------------

/// Explicit directory authorization state, independent of entitlement state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryAuthorizationState {
    /// The directory was explicitly authorized for premium operations.
    Authorized,
    /// The directory was explicitly denied.
    Denied,
    /// No explicit authorization was recorded for the directory.
    Missing,
}

/// Explicit directory authorization record supplied by the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryAuthorization {
    /// Directory identifier the authorization applies to.
    pub directory_id: String,
    /// Explicit authorization state.
    pub state: DirectoryAuthorizationState,
}

impl DirectoryAuthorization {
    /// Build an explicit authorization for `directory_id`.
    pub fn authorized(directory_id: impl Into<String>) -> Self {
        Self {
            directory_id: directory_id.into(),
            state: DirectoryAuthorizationState::Authorized,
        }
    }

    /// Build an explicit denial for `directory_id`.
    pub fn denied(directory_id: impl Into<String>) -> Self {
        Self {
            directory_id: directory_id.into(),
            state: DirectoryAuthorizationState::Denied,
        }
    }

    /// Build an explicit missing-authorization record for `directory_id`.
    pub fn missing(directory_id: impl Into<String>) -> Self {
        Self {
            directory_id: directory_id.into(),
            state: DirectoryAuthorizationState::Missing,
        }
    }

    /// Whether this record represents explicit authorization.
    pub fn is_authorized(&self) -> bool {
        self.state == DirectoryAuthorizationState::Authorized
    }
}

// ---------------------------------------------------------------------------
// Offline subscription entrypoint
// ---------------------------------------------------------------------------

/// Lifecycle state of the synthetic offline subscription entrypoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfflineSubscriptionState {
    /// The entrypoint is prepared and waiting for local activation.
    Ready,
    /// The entrypoint activated a local grant.
    Activated,
}

/// Synthetic offline subscription entrypoint with zero payment calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineSubscriptionEntrypoint {
    /// Deterministic identifier derived from the plan name.
    pub entrypoint_id: String,
    /// Human-readable plan name supplied by the caller.
    pub plan_name: String,
    /// Origin used when a local grant is minted.
    pub origin: GrantOrigin,
    /// Current lifecycle state of the entrypoint.
    pub state: OfflineSubscriptionState,
    /// Always `false`: the entrypoint never requires a payment network.
    pub payment_network_required: bool,
    /// Always `0`: the entrypoint never issues a real payment call.
    pub real_payment_calls: u32,
    /// Human-readable status message.
    pub message: String,
}

fn normalize_plan_name(plan_name: &str) -> String {
    let lowered = plan_name.trim().to_ascii_lowercase();
    let mut normalized = String::new();
    for ch in lowered.chars() {
        if ch.is_ascii_alphanumeric() {
            normalized.push(ch);
        } else if !normalized.is_empty() && !normalized.ends_with('-') {
            normalized.push('-');
        }
    }
    let trimmed = normalized.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed
    }
}

/// Prepare the synthetic offline subscription entrypoint for `plan_name`.
///
/// The returned entrypoint makes zero network or payment calls; it can later
/// mint a local grant through
/// [`OfflineSubscriptionEntrypoint::activate_offline`].
pub fn offline_subscription_entrypoint(plan_name: &str) -> OfflineSubscriptionEntrypoint {
    let normalized = normalize_plan_name(plan_name);
    OfflineSubscriptionEntrypoint {
        entrypoint_id: format!("offline-subscription-{normalized}"),
        plan_name: plan_name.to_string(),
        origin: GrantOrigin::CoreDirect,
        state: OfflineSubscriptionState::Ready,
        payment_network_required: false,
        real_payment_calls: 0,
        message: "Offline subscription entrypoint ready; no payment network call is made."
            .to_string(),
    }
}

impl OfflineSubscriptionEntrypoint {
    /// Activate the offline entrypoint locally and mint a synthetic grant.
    ///
    /// `real_payment_calls` stays `0` and `payment_network_required` stays
    /// `false`; the minted grant expires at
    /// `now_ms.saturating_add(duration_ms)`.
    pub fn activate_offline(&mut self, now_ms: u64, duration_ms: u64) -> EntitlementGrant {
        self.state = OfflineSubscriptionState::Activated;
        self.payment_network_required = false;
        self.real_payment_calls = 0;
        self.message = format!(
            "Offline subscription activated locally for plan `{}`; no payment network call was made.",
            self.plan_name
        );
        EntitlementGrant::new(
            format!("{}-grant", self.entrypoint_id),
            self.origin,
            now_ms.saturating_add(duration_ms),
        )
    }
}

// ---------------------------------------------------------------------------
// Premium feature gating
// ---------------------------------------------------------------------------

/// Premium feature governed by entitlement and directory authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PremiumFeature {
    /// Premium history chain view.
    HistoryChain,
    /// Multi-hop impact expansion.
    MultiHopImpact,
    /// Smart alert emission and delivery.
    SmartAlerts,
    /// Evidence context pack assembly.
    ContextPack,
}

impl PremiumFeature {
    /// Stable snake-case feature name.
    pub fn as_str(self) -> &'static str {
        match self {
            PremiumFeature::HistoryChain => "history_chain",
            PremiumFeature::MultiHopImpact => "multi_hop_impact",
            PremiumFeature::SmartAlerts => "smart_alerts",
            PremiumFeature::ContextPack => "context_pack",
        }
    }

    /// Every gated premium feature, in deterministic evaluation order.
    pub fn all() -> [PremiumFeature; 4] {
        [
            PremiumFeature::HistoryChain,
            PremiumFeature::MultiHopImpact,
            PremiumFeature::SmartAlerts,
            PremiumFeature::ContextPack,
        ]
    }
}

/// Reason a premium feature result was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateRefusalReason {
    /// No effective active entitlement is available.
    EntitlementExpired,
    /// The entitlement verifier is unavailable.
    VerifierUnavailable,
    /// No explicit directory authorization was recorded.
    DirectoryAuthorizationMissing,
    /// The directory was explicitly denied.
    DirectoryAuthorizationDenied,
}

/// Full decision for one premium feature request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureGateDecision {
    /// Feature being requested.
    pub feature: PremiumFeature,
    /// Directory the request targets.
    pub directory_id: String,
    /// Caller-supplied evaluation time in milliseconds.
    pub evaluated_at_ms: u64,
    /// Whether the result may be returned.
    pub allowed: bool,
    /// Entitlement standing at the evaluated time.
    pub standing: EntitlementStanding,
    /// Whether effective entitlement is active.
    pub entitlement_active: bool,
    /// Verifier state at the evaluated time.
    pub verifier_state: VerifierState,
    /// Explicit directory authorization state.
    pub directory_authorization: DirectoryAuthorizationState,
    /// Distinct origins with at least one active grant.
    pub active_origins: Vec<GrantOrigin>,
    /// Refusal reason when `allowed` is `false`.
    pub refusal: Option<GateRefusalReason>,
    /// Human-readable decision explanation.
    pub message: String,
}

/// Granted access for one authorized premium feature request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PremiumAccessGrant {
    /// Feature granted access to.
    pub feature: PremiumFeature,
    /// Directory the access applies to.
    pub directory_id: String,
    /// Time the access was granted.
    pub granted_at_ms: u64,
    /// Active entitlement origins backing the grant.
    pub entitlement_origins: Vec<GrantOrigin>,
}

/// Structured refusal for one premium feature request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateRefusal {
    /// Feature that was refused.
    pub feature: PremiumFeature,
    /// Directory the request targeted.
    pub directory_id: String,
    /// Deterministic refusal classification.
    pub reason: GateRefusalReason,
    /// Human-readable refusal explanation.
    pub message: String,
    /// Entitlement standing at the evaluated time.
    pub standing: EntitlementStanding,
    /// Explicit directory authorization state.
    pub directory_authorization: DirectoryAuthorizationState,
}

// ---------------------------------------------------------------------------
// Display and fallback projections
// ---------------------------------------------------------------------------

/// Display snapshot of entitlement origins, gifts, expiry and entrypoint state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementDisplay {
    /// Lifecycle display schema version.
    pub schema_version: String,
    /// Caller-supplied evaluation time in milliseconds.
    pub evaluated_at_ms: u64,
    /// Per-grant display entries in deterministic origin/grant order.
    pub grants: Vec<GrantDisplay>,
    /// Every distinct origin present on a stored grant.
    pub grant_origins: Vec<GrantOrigin>,
    /// Distinct origins with at least one active grant.
    pub active_origins: Vec<GrantOrigin>,
    /// Whether two or more distinct origins are simultaneously active.
    pub dual_origin_active: bool,
    /// Active gift grant identifiers.
    pub active_gift_ids: Vec<String>,
    /// Number of active gift grants.
    pub active_gift_count: usize,
    /// Overall entitlement standing.
    pub standing: EntitlementStanding,
    /// Whether effective entitlement is active (not degraded).
    pub entitlement_active: bool,
    /// Verifier state at the evaluated time.
    pub verifier_state: VerifierState,
    /// Synthetic offline subscription entrypoint state.
    pub offline_subscription: OfflineSubscriptionEntrypoint,
    /// Purchase prompt, present only when entitlement is totally expired.
    pub purchase_prompt: Option<String>,
    /// Whether a purchase prompt was suppressed because another origin
    /// remains active after a single-origin expiry.
    pub duplicate_purchase_prompt_suppressed: bool,
    /// Human-readable status summary.
    pub status_message: String,
}

/// Local capabilities that remain available while premium features are halted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackCapabilities {
    /// New premium queries are halted.
    pub premium_queries_halted: bool,
    /// New smart alerts are halted.
    pub smart_alerts_halted: bool,
    /// Basic local `diff_sdk::compare` remains available.
    pub basic_local_compare_available: bool,
    /// Viewing already-authorized historical reports remains available.
    pub authorized_history_viewing_available: bool,
    /// Local file-restore capability checks remain available.
    pub file_restore_available: bool,
    /// Why graceful degradation is active, when it is active.
    pub degradation_reason: Option<DegradationReason>,
    /// Verifier state at the evaluated time.
    pub verifier_state: VerifierState,
}

/// Why graceful degradation is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DegradationReason {
    /// All entitlement origins are expired or revoked.
    EntitlementExpired,
    /// The entitlement verifier is unavailable.
    VerifierUnavailable,
}

fn fallback_for(
    standing: EntitlementStanding,
    verifier_state: VerifierState,
) -> FallbackCapabilities {
    let degraded = !matches!(
        standing,
        EntitlementStanding::Active | EntitlementStanding::PartialExpiry
    );
    let degradation_reason = match standing {
        EntitlementStanding::VerifierUnavailable => Some(DegradationReason::VerifierUnavailable),
        EntitlementStanding::Expired => Some(DegradationReason::EntitlementExpired),
        EntitlementStanding::Active | EntitlementStanding::PartialExpiry => None,
    };
    FallbackCapabilities {
        premium_queries_halted: degraded,
        smart_alerts_halted: degraded,
        basic_local_compare_available: true,
        authorized_history_viewing_available: true,
        file_restore_available: true,
        degradation_reason,
        verifier_state,
    }
}

/// Kind of lifecycle notice emitted by reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleNoticeKind {
    /// All entitlement origins expired or were revoked.
    EntitlementExpired,
    /// Entitlement became active again after expiry or verifier recovery.
    EntitlementRestored,
    /// The entitlement verifier became unavailable.
    VerifierUnavailable,
}

/// One deduplicated client-facing lifecycle notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientNotice {
    /// Deterministic notice identifier derived from `dedup_key`.
    pub notice_id: String,
    /// Notice classification.
    pub kind: LifecycleNoticeKind,
    /// Stable deduplication key.
    pub dedup_key: String,
    /// Human-readable notice message.
    pub message: String,
}

/// Result of one lifecycle reconciliation pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleSync {
    /// Lifecycle display schema version.
    pub schema_version: String,
    /// Full entitlement display snapshot.
    pub display: EntitlementDisplay,
    /// Overall standing at the evaluated time.
    pub standing: EntitlementStanding,
    /// Graceful fallback capabilities at the evaluated time.
    pub fallback: FallbackCapabilities,
    /// Newly emitted, deduplicated notices for this pass.
    pub new_notices: Vec<ClientNotice>,
    /// Number of candidate notices suppressed as duplicates in this pass.
    pub suppressed_duplicate_notices: usize,
}

// ---------------------------------------------------------------------------
// Historical report viewing and file restore capability
// ---------------------------------------------------------------------------

/// A historical report that was previously authorized for a directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalReport {
    /// Stable report identifier.
    pub report_id: String,
    /// Directory the report belongs to.
    pub directory_id: String,
    /// Whether the report was authorized before the current lifecycle state.
    pub previously_authorized: bool,
    /// Summary content shown only when viewing is allowed.
    pub summary: String,
}

/// Why viewing an already-authorized historical report is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryViewRefusal {
    /// The report was never authorized.
    NotPreviouslyAuthorized,
    /// The target directory has no explicit authorization.
    DirectoryAuthorizationMissing,
    /// The target directory was explicitly denied.
    DirectoryAuthorizationDenied,
}

/// Result of a historical report viewing request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalReportView {
    /// Report identifier.
    pub report_id: String,
    /// Directory the report belongs to.
    pub directory_id: String,
    /// Whether the report summary is visible.
    pub visible: bool,
    /// Authorized report summary; `None` when refused.
    pub summary: Option<String>,
    /// Refusal reason when `visible` is `false`.
    pub refusal: Option<HistoryViewRefusal>,
    /// Always `false`: historical viewing never requires active entitlement.
    pub entitlement_required: bool,
    /// Always `false`: historical viewing never requires the verifier.
    pub verifier_required: bool,
}

/// Request to evaluate local file-restore availability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRestoreRequest {
    /// Stable restore operation identifier.
    pub restore_id: String,
    /// Directory the restore targets.
    pub directory_id: String,
    /// Relative path of the file to restore.
    pub relative_path: String,
    /// Target revision to restore.
    pub target_revision: String,
}

/// Why local file-restore availability is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreRefusalReason {
    /// The target directory has no explicit authorization.
    DirectoryAuthorizationMissing,
    /// The target directory was explicitly denied.
    DirectoryAuthorizationDenied,
}

/// Capability decision for one local file-restore request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRestoreDecision {
    /// Restore operation identifier.
    pub restore_id: String,
    /// Directory the restore targets.
    pub directory_id: String,
    /// Relative path of the file to restore.
    pub relative_path: String,
    /// Target revision to restore.
    pub target_revision: String,
    /// Whether the local restore capability may proceed.
    pub allowed: bool,
    /// Always `false`: file restore does not require active entitlement.
    pub entitlement_required: bool,
    /// Always `false`: file restore does not require the verifier.
    pub verifier_required: bool,
    /// Explicit directory authorization state.
    pub directory_authorization: DirectoryAuthorizationState,
    /// Refusal reason when `allowed` is `false`.
    pub refusal: Option<RestoreRefusalReason>,
}

/// Error returned by lifecycle mutators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleError {
    /// The requested grant identifier does not exist.
    UnknownGrant {
        /// Identifier of the missing grant.
        grant_id: String,
    },
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LifecycleError::UnknownGrant { grant_id } => {
                write!(f, "unknown entitlement grant `{grant_id}`")
            }
        }
    }
}

impl std::error::Error for LifecycleError {}

// ---------------------------------------------------------------------------
// Orchestrator
// ---------------------------------------------------------------------------

/// Client entitlement lifecycle orchestrator with graceful fallback.
///
/// The orchestrator owns synthetic grants, verifier state, explicit directory
/// authorizations and the offline subscription entrypoint. All evaluations
/// take an explicit `now_ms` so behavior is deterministic in tests and
/// production callers can supply their own clock.
#[derive(Debug, Clone)]
pub struct MembershipLifecycleOrchestrator {
    grants: BTreeMap<String, EntitlementGrant>,
    verifier_state: VerifierState,
    directory_authorizations: BTreeMap<String, DirectoryAuthorizationState>,
    offline_subscription: OfflineSubscriptionEntrypoint,
    emitted_notice_keys: BTreeSet<String>,
    notices: Vec<ClientNotice>,
    last_standing: Option<EntitlementStanding>,
}

impl Default for MembershipLifecycleOrchestrator {
    fn default() -> Self {
        Self::new()
    }
}

impl MembershipLifecycleOrchestrator {
    /// Create an orchestrator with an available verifier and an offline
    /// subscription entrypoint for the default plan.
    pub fn new() -> Self {
        Self {
            grants: BTreeMap::new(),
            verifier_state: VerifierState::Available,
            directory_authorizations: BTreeMap::new(),
            offline_subscription: offline_subscription_entrypoint("core-offline"),
            emitted_notice_keys: BTreeSet::new(),
            notices: Vec::new(),
            last_standing: None,
        }
    }

    /// Set the initial verifier state.
    pub fn with_verifier_state(mut self, state: VerifierState) -> Self {
        self.verifier_state = state;
        self
    }

    /// Current verifier state.
    pub fn verifier_state(&self) -> VerifierState {
        self.verifier_state
    }

    /// Change the verifier state.
    pub fn set_verifier_state(&mut self, state: VerifierState) {
        self.verifier_state = state;
    }

    /// Insert or replace one grant by its `grant_id`.
    pub fn add_grant(&mut self, grant: EntitlementGrant) {
        self.grants.insert(grant.grant_id.clone(), grant);
    }

    /// Look up a stored grant by identifier.
    pub fn grant(&self, grant_id: &str) -> Option<&EntitlementGrant> {
        self.grants.get(grant_id)
    }

    /// Re-activate a known grant, clearing revocation and setting a new expiry
    /// at `now_ms.saturating_add(duration_ms)`.
    pub fn reactivate_grant(
        &mut self,
        grant_id: &str,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<EntitlementGrant, LifecycleError> {
        let Some(grant) = self.grants.get_mut(grant_id) else {
            return Err(LifecycleError::UnknownGrant {
                grant_id: grant_id.to_string(),
            });
        };
        grant.revoked = false;
        grant.expires_at_ms = now_ms.saturating_add(duration_ms);
        Ok(grant.clone())
    }

    /// Replace the explicit directory authorization record.
    pub fn set_directory_authorization(&mut self, authorization: DirectoryAuthorization) {
        self.directory_authorizations
            .insert(authorization.directory_id, authorization.state);
    }

    /// Explicitly authorize `directory_id`.
    pub fn authorize_directory(&mut self, directory_id: impl Into<String>) {
        self.directory_authorizations
            .insert(directory_id.into(), DirectoryAuthorizationState::Authorized);
    }

    /// Explicitly deny `directory_id`.
    pub fn deny_directory(&mut self, directory_id: impl Into<String>) {
        self.directory_authorizations
            .insert(directory_id.into(), DirectoryAuthorizationState::Denied);
    }

    /// Remove any recorded authorization for `directory_id`, leaving it in the
    /// `Missing` state.
    pub fn clear_directory_authorization(&mut self, directory_id: &str) {
        self.directory_authorizations.remove(directory_id);
    }

    /// Resolve the explicit authorization state for `directory_id`.
    pub fn directory_authorization(&self, directory_id: &str) -> DirectoryAuthorizationState {
        self.directory_authorizations
            .get(directory_id)
            .copied()
            .unwrap_or(DirectoryAuthorizationState::Missing)
    }

    /// Replace the offline subscription plan, resetting its state to `Ready`.
    pub fn set_offline_plan(&mut self, plan_name: &str) {
        self.offline_subscription = offline_subscription_entrypoint(plan_name);
    }

    /// Current offline subscription entrypoint.
    pub fn offline_subscription(&self) -> &OfflineSubscriptionEntrypoint {
        &self.offline_subscription
    }

    /// Activate the offline subscription entrypoint locally and register its
    /// minted grant.
    pub fn activate_offline_subscription(
        &mut self,
        now_ms: u64,
        duration_ms: u64,
    ) -> EntitlementGrant {
        let grant = self
            .offline_subscription
            .activate_offline(now_ms, duration_ms);
        self.add_grant(grant.clone());
        grant
    }

    /// Effective entitlement activity at `now_ms`: verifier available and at
    /// least one active grant.
    pub fn is_entitlement_active(&self, now_ms: u64) -> bool {
        self.verifier_state == VerifierState::Available
            && self.grants.values().any(|grant| grant.is_active_at(now_ms))
    }

    /// Build the full entitlement display at `now_ms`.
    pub fn evaluate_entitlement(&self, now_ms: u64) -> EntitlementDisplay {
        let mut grants: Vec<GrantDisplay> = self
            .grants
            .values()
            .map(|grant| grant_display(grant, now_ms))
            .collect();
        grants.sort_by_key(|grant| (grant.origin, grant.grant_id.clone(), grant.expires_at_ms));

        let mut all_origins = BTreeSet::new();
        let mut active_origins_set = BTreeSet::new();
        let mut active_gift_ids = Vec::new();
        let mut had_expired_or_revoked = false;
        for grant in &grants {
            all_origins.insert(grant.origin);
            match grant.state {
                GrantState::Active => {
                    active_origins_set.insert(grant.origin);
                    if grant.is_gift {
                        active_gift_ids.push(grant.grant_id.clone());
                    }
                }
                GrantState::Expired | GrantState::Revoked => {
                    had_expired_or_revoked = true;
                }
            }
        }

        let grant_origins: Vec<GrantOrigin> = all_origins.into_iter().collect();
        let active_origins: Vec<GrantOrigin> = active_origins_set.into_iter().collect();
        let any_active = !active_origins.is_empty();
        let standing = if self.verifier_state == VerifierState::Unavailable {
            EntitlementStanding::VerifierUnavailable
        } else if any_active {
            if had_expired_or_revoked {
                EntitlementStanding::PartialExpiry
            } else {
                EntitlementStanding::Active
            }
        } else {
            EntitlementStanding::Expired
        };
        let entitlement_active = matches!(
            standing,
            EntitlementStanding::Active | EntitlementStanding::PartialExpiry
        );
        let dual_origin_active = active_origins.len() >= 2;
        let active_gift_count = active_gift_ids.len();
        let duplicate_purchase_prompt_suppressed = standing == EntitlementStanding::PartialExpiry;
        let origin_summary = origin_list(&active_origins);
        let (purchase_prompt, status_message) = match standing {
            EntitlementStanding::Active => (
                None,
                format!("Active entitlement from origin(s) {origin_summary}."),
            ),
            EntitlementStanding::PartialExpiry => (
                None,
                format!(
                    "Single-origin expiry detected; origin(s) {origin_summary} remain active and the purchase prompt is suppressed."
                ),
            ),
            EntitlementStanding::Expired => (
                Some(
                    "No active entitlement; use the offline subscription entrypoint to restore local access without a payment network call."
                        .to_string(),
                ),
                "All entitlement origins are expired or revoked.".to_string(),
            ),
            EntitlementStanding::VerifierUnavailable => (
                None,
                "Entitlement verifier is unavailable; premium access is halted without issuing a purchase prompt."
                    .to_string(),
            ),
        };

        EntitlementDisplay {
            schema_version: MEMBERSHIP_LIFECYCLE_SCHEMA_VERSION.to_string(),
            evaluated_at_ms: now_ms,
            grants,
            grant_origins,
            active_origins,
            dual_origin_active,
            active_gift_ids,
            active_gift_count,
            standing,
            entitlement_active,
            verifier_state: self.verifier_state,
            offline_subscription: self.offline_subscription.clone(),
            purchase_prompt,
            duplicate_purchase_prompt_suppressed,
            status_message,
        }
    }

    /// Evaluate graceful fallback capabilities at `now_ms`.
    pub fn fallback_capabilities(&self, now_ms: u64) -> FallbackCapabilities {
        let standing = self.evaluate_entitlement(now_ms).standing;
        fallback_for(standing, self.verifier_state)
    }

    /// Gate one premium feature request by BOTH effective entitlement and
    /// explicit directory authorization.
    ///
    /// Refusal precedence is deterministic: verifier unavailability, then
    /// inactive entitlement, then missing directory authorization, then denied
    /// directory authorization.
    pub fn gate_premium_feature(
        &self,
        feature: PremiumFeature,
        directory_id: &str,
        now_ms: u64,
    ) -> FeatureGateDecision {
        let display = self.evaluate_entitlement(now_ms);
        let directory_authorization = self.directory_authorization(directory_id);
        let (allowed, refusal, message) = if self.verifier_state == VerifierState::Unavailable {
            (
                false,
                Some(GateRefusalReason::VerifierUnavailable),
                "Entitlement verifier is unavailable; premium results are refused.".to_string(),
            )
        } else if !display.entitlement_active {
            (
                false,
                Some(GateRefusalReason::EntitlementExpired),
                "No effective active entitlement; premium results are refused.".to_string(),
            )
        } else {
            match directory_authorization {
                DirectoryAuthorizationState::Authorized => (
                    true,
                    None,
                    "Entitlement and explicit directory authorization verified.".to_string(),
                ),
                DirectoryAuthorizationState::Missing => (
                    false,
                    Some(GateRefusalReason::DirectoryAuthorizationMissing),
                    "Explicit directory authorization is missing; premium results are refused."
                        .to_string(),
                ),
                DirectoryAuthorizationState::Denied => (
                    false,
                    Some(GateRefusalReason::DirectoryAuthorizationDenied),
                    "Directory authorization is explicitly denied; premium results are refused."
                        .to_string(),
                ),
            }
        };

        FeatureGateDecision {
            feature,
            directory_id: directory_id.to_string(),
            evaluated_at_ms: now_ms,
            allowed,
            standing: display.standing,
            entitlement_active: display.entitlement_active,
            verifier_state: self.verifier_state,
            directory_authorization,
            active_origins: display.active_origins,
            refusal,
            message,
        }
    }

    /// Return a [`PremiumAccessGrant`] or a structured [`GateRefusal`] for one
    /// premium feature request.
    pub fn require_premium_access(
        &self,
        feature: PremiumFeature,
        directory_id: &str,
        now_ms: u64,
    ) -> Result<PremiumAccessGrant, GateRefusal> {
        let FeatureGateDecision {
            allowed,
            active_origins,
            message,
            refusal,
            standing,
            directory_authorization,
            ..
        } = self.gate_premium_feature(feature, directory_id, now_ms);
        if allowed {
            Ok(PremiumAccessGrant {
                feature,
                directory_id: directory_id.to_string(),
                granted_at_ms: now_ms,
                entitlement_origins: active_origins,
            })
        } else {
            Err(GateRefusal {
                feature,
                directory_id: directory_id.to_string(),
                reason: refusal.unwrap_or(GateRefusalReason::EntitlementExpired),
                message,
                standing,
                directory_authorization,
            })
        }
    }

    /// Reconcile lifecycle state at `now_ms`, emitting deduplicated notices.
    ///
    /// A first reconciliation emits an expiry or verifier notice when already
    /// degraded. Re-activation emits one restoration notice; repeating the
    /// same transition or cycling back to the same origin set suppresses the
    /// duplicate notice instead of emitting it again.
    pub fn sync_lifecycle(&mut self, now_ms: u64) -> LifecycleSync {
        let display = self.evaluate_entitlement(now_ms);
        let standing = display.standing;
        let fallback = fallback_for(standing, self.verifier_state);
        let previous = self.last_standing;
        let mut new_notices = Vec::new();
        let mut suppressed_duplicate_notices = 0usize;

        if let Some((kind, dedup_key, message)) =
            transition_notice(previous, standing, &display.active_origins)
        {
            if self.emitted_notice_keys.contains(&dedup_key) {
                suppressed_duplicate_notices += 1;
            } else {
                self.emitted_notice_keys.insert(dedup_key.clone());
                let notice = ClientNotice {
                    notice_id: format!("notice-{dedup_key}"),
                    kind,
                    dedup_key,
                    message,
                };
                self.notices.push(notice.clone());
                new_notices.push(notice);
            }
        }

        self.last_standing = Some(standing);
        LifecycleSync {
            schema_version: MEMBERSHIP_LIFECYCLE_SCHEMA_VERSION.to_string(),
            display,
            standing,
            fallback,
            new_notices,
            suppressed_duplicate_notices,
        }
    }

    /// All notices emitted so far, in emission order.
    pub fn notices(&self) -> &[ClientNotice] {
        &self.notices
    }

    /// Evaluate viewing of a previously authorized historical report.
    ///
    /// Viewing requires prior report authorization and current explicit
    /// directory authorization, but never requires active entitlement or an
    /// available verifier, so authorized history stays available during
    /// graceful degradation.
    pub fn view_historical_report(&self, report: &HistoricalReport) -> HistoricalReportView {
        let directory_authorization = self.directory_authorization(&report.directory_id);
        let (visible, refusal) = if !report.previously_authorized {
            (false, Some(HistoryViewRefusal::NotPreviouslyAuthorized))
        } else {
            match directory_authorization {
                DirectoryAuthorizationState::Authorized => (true, None),
                DirectoryAuthorizationState::Missing => (
                    false,
                    Some(HistoryViewRefusal::DirectoryAuthorizationMissing),
                ),
                DirectoryAuthorizationState::Denied => (
                    false,
                    Some(HistoryViewRefusal::DirectoryAuthorizationDenied),
                ),
            }
        };

        HistoricalReportView {
            report_id: report.report_id.clone(),
            directory_id: report.directory_id.clone(),
            visible,
            summary: if visible {
                Some(report.summary.clone())
            } else {
                None
            },
            refusal,
            entitlement_required: false,
            verifier_required: false,
        }
    }

    /// Evaluate local file-restore availability for a directory.
    ///
    /// File restore is a local capability that does not require entitlement or
    /// the verifier, so it stays functional during graceful degradation. It
    /// still requires explicit directory authorization. This SDK is read-only
    /// and performs no filesystem writes; the decision reports capability
    /// eligibility only.
    pub fn evaluate_file_restore(&self, request: &FileRestoreRequest) -> FileRestoreDecision {
        let directory_authorization = self.directory_authorization(&request.directory_id);
        let (allowed, refusal) = match directory_authorization {
            DirectoryAuthorizationState::Authorized => (true, None),
            DirectoryAuthorizationState::Missing => (
                false,
                Some(RestoreRefusalReason::DirectoryAuthorizationMissing),
            ),
            DirectoryAuthorizationState::Denied => (
                false,
                Some(RestoreRefusalReason::DirectoryAuthorizationDenied),
            ),
        };

        FileRestoreDecision {
            restore_id: request.restore_id.clone(),
            directory_id: request.directory_id.clone(),
            relative_path: request.relative_path.clone(),
            target_revision: request.target_revision.clone(),
            allowed,
            entitlement_required: false,
            verifier_required: false,
            directory_authorization,
            refusal,
        }
    }
}

fn origin_list(origins: &[GrantOrigin]) -> String {
    if origins.is_empty() {
        return "none".to_string();
    }
    origins
        .iter()
        .map(|origin| origin.as_str())
        .collect::<Vec<_>>()
        .join("+")
}

fn transition_notice(
    previous: Option<EntitlementStanding>,
    current: EntitlementStanding,
    active_origins: &[GrantOrigin],
) -> Option<(LifecycleNoticeKind, String, String)> {
    if previous == Some(current) {
        return None;
    }
    match current {
        EntitlementStanding::Expired => Some((
            LifecycleNoticeKind::EntitlementExpired,
            "entitlement_expired".to_string(),
            "Premium entitlement expired for all grant origins; premium queries and smart alerts are halted while basic local compare, authorized history viewing and file restore remain available."
                .to_string(),
        )),
        EntitlementStanding::VerifierUnavailable => Some((
            LifecycleNoticeKind::VerifierUnavailable,
            "verifier_unavailable".to_string(),
            "Entitlement verifier is unavailable; premium queries and smart alerts are halted while basic local compare, authorized history viewing and file restore remain available."
                .to_string(),
        )),
        EntitlementStanding::Active | EntitlementStanding::PartialExpiry => {
            let was_degraded = matches!(
                previous,
                Some(EntitlementStanding::Expired)
                    | Some(EntitlementStanding::VerifierUnavailable)
            );
            if was_degraded {
                let origins = origin_list(active_origins);
                let restored_key = format!("entitlement_restored:{origins}");
                Some((
                    LifecycleNoticeKind::EntitlementRestored,
                    restored_key,
                    format!(
                        "Premium entitlement restored for origin(s) {origins}; features are available again without a duplicate purchase prompt."
                    ),
                ))
            } else {
                None
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Basic local fallback
// ---------------------------------------------------------------------------

/// Run a basic local comparison through the read-only SDK kernel.
///
/// This wrapper delegates directly to `crate::compare` and is intentionally
/// independent of entitlement, verifier and directory-authorization state so
/// basic inline/file comparisons keep working during graceful degradation.
pub fn basic_local_compare(request: &SdkRequest) -> CompareResponse {
    compare(request)
}

// ---------------------------------------------------------------------------
// Stage 3 Item 19: pure-Rust SHA-256 / HMAC-SHA256 primitives and Ed25519
// offline license tokens
// ---------------------------------------------------------------------------

/// Compute the FIPS 180-4 SHA-256 digest of `data`.
///
/// The implementation handles arbitrary input lengths, applies standard
/// single/multi-block padding (`0x80`, zero fill to 56 mod 64 and a 64-bit
/// big-endian bit length) and is completely safe Rust.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute the RFC 2104 HMAC-SHA256 tag of `data` under `key`.
///
/// Keys longer than the 64-byte SHA-256 block size are first hashed with
/// SHA-256; shorter keys are zero-padded to 64 bytes. The inner and outer
/// pads are `0x36` and `0x5c` respectively.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut normalized = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_digest(key);
        normalized[..hashed.len()].copy_from_slice(&hashed);
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }

    let mut inner_input = Vec::with_capacity(64 + data.len());
    for byte in normalized {
        inner_input.push(byte ^ 0x36);
    }
    inner_input.extend_from_slice(data);
    let inner_hash = sha256_digest(&inner_input);

    let mut outer_input = Vec::with_capacity(64 + 32);
    for byte in normalized {
        outer_input.push(byte ^ 0x5c);
    }
    outer_input.extend_from_slice(&inner_hash);
    sha256_digest(&outer_input)
}

/// Constant-time byte-slice equality using bitwise XOR accumulation.
///
/// Different lengths return `false` immediately; equal lengths compare every
/// byte without early exit so callers can verify MAC tags safely.
pub fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

/// Encode `data` as URL-safe, unpadded Base64 (RFC 4648 §5).
pub fn base64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Strictly decode URL-safe, unpadded Base64 (RFC 4648 §5).
///
/// Rejects padding (`=`), characters outside the URL-safe alphabet, lengths
/// congruent to 1 mod 4, and non-canonical trailing bits.
pub fn base64url_decode(encoded: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|err| format!("invalid base64url input: {err}"))
}

/// Prefix that identifies a `DSPRO1` offline license token.
pub const LICENSE_TOKEN_PREFIX: &str = "DSPRO1";

/// 32-byte Ed25519 public verifying key (`VerifyingKey`) for `DSPRO1` desktop
/// offline license tokens. The corresponding private signing key never ships
/// in source, library, CLI, or desktop binaries.
pub const DESKTOP_OFFLINE_PUBLIC_KEY_V1: [u8; 32] = [
    0x94, 0x38, 0x38, 0xd9, 0x95, 0xe4, 0xd1, 0x1f, 0x1a, 0x61, 0xe5, 0x09, 0xb3, 0x9e, 0x51, 0x75,
    0x1f, 0x24, 0x00, 0x0b, 0x1d, 0xf9, 0x4d, 0x08, 0x24, 0x53, 0x80, 0xc9, 0xd4, 0x0f, 0xbb, 0xdc,
];

/// Commercial product tier of a DiffSpan installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductTier {
    /// Free local tier ($0, permanently free core compare and step-1 exact cleanup).
    Free,
    /// Paid Pro tier ($19.9/year Annual Pro or $99 Permanent Lifetime Pro; identical full Pro feature set).
    Pro,
}

/// Three-tier commercial plan kind under Option A ("同权不同期"):
/// - [`MembershipPlanKind::Free`]: `$0` permanently free base tier.
/// - [`MembershipPlanKind::AnnualPro`]: `$19.9 / year` annual subscription unlocking all Pro features;
///   expires after one year with graceful fallback to [`MembershipPlanKind::Free`].
/// - [`MembershipPlanKind::LifetimePro`]: `$99` one-time permanent buyout unlocking the exact same
///   full Pro feature set forever without expiry.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MembershipPlanKind {
    /// `$0` permanently free base plan.
    #[default]
    Free,
    /// `$19.9 / year` annual Pro subscription.
    AnnualPro,
    /// `$99` one-time permanent lifetime Pro buyout.
    LifetimePro,
}

impl MembershipPlanKind {
    /// USD price string (`"0"`, `"19.9"`, or `"99"`).
    pub fn price_usd(self) -> &'static str {
        match self {
            MembershipPlanKind::Free => FREE_TIER_PRICE_USD,
            MembershipPlanKind::AnnualPro => ANNUAL_PRO_PRICE_USD,
            MembershipPlanKind::LifetimePro => LIFETIME_PRO_PRICE_USD,
        }
    }

    /// Stable snake-case identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            MembershipPlanKind::Free => "free",
            MembershipPlanKind::AnnualPro => "annual_pro",
            MembershipPlanKind::LifetimePro => "lifetime_pro",
        }
    }
}

/// Display USD price for the Free plan (`$0`).
pub const FREE_TIER_PRICE_USD: &str = "0";
/// Display USD price for the Annual Pro plan (`$19.9 / year`).
pub const ANNUAL_PRO_PRICE_USD: &str = "19.9";
/// Display USD price for the Permanent Lifetime Pro buyout (`$99` forever).
pub const LIFETIME_PRO_PRICE_USD: &str = "99";
/// Standard one-year duration in milliseconds (`365 * 86_400_000`).
pub const ANNUAL_PRO_DURATION_MS: u64 = 365 * 86_400_000;
/// Maximum allowed duration for a non-lifetime Annual Pro token (`366 * 86_400_000`,
/// allowing leap years while rejecting arbitrary multi-year annual tokens).
pub const MAX_ANNUAL_PRO_DURATION_MS: u64 = 366 * 86_400_000;
/// Milliseconds per calendar day (`24 * 60 * 60 * 1_000`).
const MS_PER_DAY: u64 = 86_400_000;
/// Free-tier maximum saved projects under Option A.
pub const FREE_MAX_SAVED_PROJECTS: usize = 3;
/// Free-tier maximum Step-2 trial jumps into the comparison canvas under Option A.
pub const FREE_STEP2_TRIAL_CANVAS_JUMPS: usize = 3;
/// Free-tier `context_pack` body budget in UTF-8 bytes (8 KiB) under Option A.
pub const FREE_CONTEXT_PACK_MAX_BYTES: usize = 8 * 1024;
/// Free-tier `context_pack` fragment ceiling under Option A.
pub const FREE_CONTEXT_PACK_MAX_FRAGMENTS: usize = 6;
/// Pro-tier balanced `context_pack` body budget in UTF-8 bytes (16 KiB).
pub const PRO_CONTEXT_PACK_BALANCED_BYTES: usize = 16 * 1024;
/// Pro-tier balanced `context_pack` fragment ceiling.
pub const PRO_CONTEXT_PACK_BALANCED_FRAGMENTS: usize = 12;
/// Pro-tier maximum (detailed) `context_pack` body budget in UTF-8 bytes (40 KiB).
pub const PRO_CONTEXT_PACK_MAX_BYTES: usize = 40 * 1024;
/// Pro-tier maximum (detailed) `context_pack` fragment ceiling.
pub const PRO_CONTEXT_PACK_MAX_FRAGMENTS: usize = 24;
/// Sentinel expiry timestamp in Unix milliseconds for `$99` Permanent Lifetime Pro tokens.
pub const PERMANENT_PRO_EXPIRES_AT_MS: u64 = u64::MAX;
/// Any Pro token expiring at or after `9999-12-31T23:59:59Z` (`253_402_300_799_000` ms) is
/// treated as a permanent lifetime buyout.
pub const PERMANENT_PRO_MIN_EXPIRES_AT_MS: u64 = 253_402_300_799_000;
/// Explicit `granted_features` marker denoting a `$99` Permanent Lifetime Pro license.
pub const LIFETIME_FEATURE_MARKER: &str = "plan:lifetime";

/// Claims carried inside a signed `DSPRO1` offline license token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseTokenClaims {
    /// Token schema version; only version `1` is supported.
    pub version: u8,
    /// Stable unique identifier of the issued license.
    pub license_id: String,
    /// Product tier granted by the license.
    pub tier: ProductTier,
    /// Issuance timestamp in Unix milliseconds.
    pub issued_at_ms: u64,
    /// Expiry timestamp in Unix milliseconds; annual tokens expire at
    /// `now_ms >= expires_at_ms`, while permanent lifetime tokens use
    /// [`PERMANENT_PRO_EXPIRES_AT_MS`] and never expire.
    pub expires_at_ms: u64,
    /// Non-sensitive hint identifying the license subject.
    pub subject_hint: String,
    /// Optional list of explicitly granted feature identifiers.
    #[serde(default)]
    pub granted_features: Vec<String>,
}

impl LicenseTokenClaims {
    /// Construct claims for a `$19.9 / year` Annual Pro subscription expiring 365 days after `issued_at_ms`.
    pub fn annual_pro(
        license_id: impl Into<String>,
        issued_at_ms: u64,
        subject_hint: impl Into<String>,
        granted_features: Vec<String>,
    ) -> Self {
        Self {
            version: 1,
            license_id: license_id.into(),
            tier: ProductTier::Pro,
            issued_at_ms,
            expires_at_ms: issued_at_ms.saturating_add(ANNUAL_PRO_DURATION_MS),
            subject_hint: subject_hint.into(),
            granted_features,
        }
    }

    /// Construct claims for a `$99` Permanent Lifetime Pro buyout that never expires.
    pub fn lifetime_pro(
        license_id: impl Into<String>,
        issued_at_ms: u64,
        subject_hint: impl Into<String>,
        mut granted_features: Vec<String>,
    ) -> Self {
        if !granted_features
            .iter()
            .any(|f| f.eq_ignore_ascii_case(LIFETIME_FEATURE_MARKER))
        {
            granted_features.push(LIFETIME_FEATURE_MARKER.to_string());
        }
        Self {
            version: 1,
            license_id: license_id.into(),
            tier: ProductTier::Pro,
            issued_at_ms,
            expires_at_ms: PERMANENT_PRO_EXPIRES_AT_MS,
            subject_hint: subject_hint.into(),
            granted_features,
        }
    }

    fn has_lifetime_marker(&self) -> bool {
        self.granted_features.iter().any(|feature| {
            matches!(
                feature.trim().to_ascii_lowercase().as_str(),
                "plan:lifetime" | "lifetime" | "lifetime_pro" | "permanent"
            )
        })
    }

    /// Whether these claims represent a `$99` Permanent Lifetime Pro buyout.
    ///
    /// A permanent lifetime license must be `ProductTier::Pro` and carry an expiry
    /// at or after [`PERMANENT_PRO_MIN_EXPIRES_AT_MS`]. Contradictory combinations
    /// (such as a lifetime marker paired with a finite expiry, or `Free` tier with
    /// a permanent marker/expiry) are rejected by claim validation.
    pub fn is_permanent_lifetime(&self) -> bool {
        self.tier == ProductTier::Pro && self.expires_at_ms >= PERMANENT_PRO_MIN_EXPIRES_AT_MS
    }

    /// Resolve the 3-tier commercial plan kind represented by these claims.
    pub fn plan_kind(&self) -> MembershipPlanKind {
        match self.tier {
            ProductTier::Free => MembershipPlanKind::Free,
            ProductTier::Pro => {
                if self.is_permanent_lifetime() {
                    MembershipPlanKind::LifetimePro
                } else {
                    MembershipPlanKind::AnnualPro
                }
            }
        }
    }
}

/// Result of verifying an offline license token at a caller-supplied clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedLicenseToken {
    /// Verified claims decoded from the token payload.
    pub claims: LicenseTokenClaims,
    /// Caller-supplied verification timestamp in Unix milliseconds.
    pub verified_at_ms: u64,
    /// Remaining validity in milliseconds at `verified_at_ms`.
    pub remaining_ms: u64,
}

/// Failure modes of offline license token issuance and verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseVerifyError {
    /// The token does not have the `DSPRO1.<payload>.<signature>` shape.
    MalformedFormat,
    /// The token claims carry an unsupported schema version.
    UnsupportedVersion(u8),
    /// A token segment is not valid strict URL-safe Base64.
    InvalidBase64,
    /// The payload segment is not UTF-8 JSON matching the claims schema.
    InvalidClaimsJson,
    /// The Ed25519 signature does not verify under the supplied public key.
    SignatureMismatch,
    /// The validity window is inverted or the license identifier is empty.
    InvalidValidityWindow,
    /// The token is well formed but not yet valid at the evaluation time.
    NotYetValid {
        /// Token issuance timestamp in Unix milliseconds.
        issued_at_ms: u64,
        /// Caller-supplied evaluation timestamp in Unix milliseconds.
        now_ms: u64,
    },
    /// The token is well formed but expired at the evaluation time.
    Expired {
        /// Token expiry timestamp in Unix milliseconds.
        expires_at_ms: u64,
        /// Caller-supplied evaluation timestamp in Unix milliseconds.
        now_ms: u64,
    },
    /// Persisting the verified membership state to disk failed.
    PersistenceFailed {
        /// Human-readable description of the persistence failure.
        reason: String,
    },
}

impl fmt::Display for LicenseVerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LicenseVerifyError::MalformedFormat => {
                write!(formatter, "malformed offline license token format")
            }
            LicenseVerifyError::UnsupportedVersion(version) => {
                write!(
                    formatter,
                    "unsupported offline license token version {version}"
                )
            }
            LicenseVerifyError::InvalidBase64 => {
                write!(
                    formatter,
                    "invalid base64url encoding in offline license token"
                )
            }
            LicenseVerifyError::InvalidClaimsJson => {
                write!(formatter, "invalid claims JSON in offline license token")
            }
            LicenseVerifyError::SignatureMismatch => {
                write!(formatter, "offline license token signature mismatch")
            }
            LicenseVerifyError::InvalidValidityWindow => {
                write!(
                    formatter,
                    "offline license claims have an invalid validity window or empty license id"
                )
            }
            LicenseVerifyError::NotYetValid {
                issued_at_ms,
                now_ms,
            } => write!(
                formatter,
                "offline license is not yet valid until {issued_at_ms} ms (now {now_ms} ms)"
            ),
            LicenseVerifyError::Expired {
                expires_at_ms,
                now_ms,
            } => write!(
                formatter,
                "offline license expired at {expires_at_ms} ms (now {now_ms} ms)"
            ),
            LicenseVerifyError::PersistenceFailed { reason } => {
                write!(formatter, "failed to persist membership state: {reason}")
            }
        }
    }
}

impl std::error::Error for LicenseVerifyError {}

fn validate_claims_window(claims: &LicenseTokenClaims) -> Result<(), LicenseVerifyError> {
    if claims.license_id.trim().is_empty() || claims.issued_at_ms >= claims.expires_at_ms {
        return Err(LicenseVerifyError::InvalidValidityWindow);
    }
    let has_lifetime_marker = claims.has_lifetime_marker();
    let has_permanent_expiry = claims.expires_at_ms >= PERMANENT_PRO_MIN_EXPIRES_AT_MS;
    if claims.tier == ProductTier::Free && (has_lifetime_marker || has_permanent_expiry) {
        return Err(LicenseVerifyError::InvalidValidityWindow);
    }
    if has_lifetime_marker && !has_permanent_expiry {
        return Err(LicenseVerifyError::InvalidValidityWindow);
    }
    if claims.tier == ProductTier::Pro && !has_permanent_expiry {
        let duration_ms = claims.expires_at_ms.saturating_sub(claims.issued_at_ms);
        if duration_ms > MAX_ANNUAL_PRO_DURATION_MS {
            return Err(LicenseVerifyError::InvalidValidityWindow);
        }
    }
    Ok(())
}

/// Sign `claims` into a `DSPRO1.<payload_b64>.<signature_b64>` offline token.
///
/// `signing_key` is a caller-supplied 32-byte Ed25519 signing seed. The
/// Ed25519 signature covers the ASCII string `DSPRO1.<payload_b64>`; the
/// verification side only needs the matching 32-byte public verifying key.
///
/// # Errors
///
/// Returns [`LicenseVerifyError::UnsupportedVersion`] when `version != 1`,
/// [`LicenseVerifyError::InvalidValidityWindow`] for an empty license id or an
/// inverted window, and [`LicenseVerifyError::InvalidClaimsJson`] if claims
/// cannot be encoded as JSON.
pub fn issue_offline_license_token(
    claims: &LicenseTokenClaims,
    signing_key: &[u8; 32],
) -> Result<String, LicenseVerifyError> {
    if claims.version != 1 {
        return Err(LicenseVerifyError::UnsupportedVersion(claims.version));
    }
    validate_claims_window(claims)?;
    let payload = serde_json::to_vec(claims).map_err(|_| LicenseVerifyError::InvalidClaimsJson)?;
    let payload_b64 = base64url_encode(&payload);
    let signed = format!("{LICENSE_TOKEN_PREFIX}.{payload_b64}");
    let signer = SigningKey::from_bytes(signing_key);
    let signature: Signature = signer.sign(signed.as_bytes());
    let signature_b64 = base64url_encode(&signature.to_bytes());
    Ok(format!(
        "{LICENSE_TOKEN_PREFIX}.{payload_b64}.{signature_b64}"
    ))
}

/// Verify a `DSPRO1` offline license token at `now_ms` against an Ed25519
/// `public_key`.
///
/// Whitespace around the token is trimmed. The Ed25519 signature is verified
/// with `verify_strict` over the ASCII string `DSPRO1.<payload_b64>` before
/// the payload is decoded or trusted.
///
/// # Errors
///
/// Returns [`LicenseVerifyError::MalformedFormat`] when the token does not
/// have exactly three dot-separated parts led by `DSPRO1`,
/// [`LicenseVerifyError::InvalidBase64`] for malformed payload or signature
/// segments, [`LicenseVerifyError::SignatureMismatch`] when the public key is
/// invalid, the signature is not 64 bytes, or the Ed25519 signature does not
/// verify, [`LicenseVerifyError::InvalidClaimsJson`] or
/// [`LicenseVerifyError::UnsupportedVersion`] for invalid payload claims,
/// [`LicenseVerifyError::InvalidValidityWindow`] for invalid windows or
/// contradictory annual/lifetime invariants, [`LicenseVerifyError::NotYetValid`]
/// when `now_ms < issued_at_ms`, and [`LicenseVerifyError::Expired`] when
/// `now_ms >= expires_at_ms`.
pub fn verify_offline_license_token(
    token: &str,
    public_key: &[u8; 32],
    now_ms: u64,
) -> Result<VerifiedLicenseToken, LicenseVerifyError> {
    let trimmed = token.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3
        || parts[0] != LICENSE_TOKEN_PREFIX
        || parts[1].is_empty()
        || parts[2].is_empty()
    {
        return Err(LicenseVerifyError::MalformedFormat);
    }
    let payload_b64 = parts[1];
    let signature_b64 = parts[2];

    let signature_bytes =
        base64url_decode(signature_b64).map_err(|_| LicenseVerifyError::InvalidBase64)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| LicenseVerifyError::SignatureMismatch)?;
    let verifying_key =
        VerifyingKey::from_bytes(public_key).map_err(|_| LicenseVerifyError::SignatureMismatch)?;
    let signed = format!("{LICENSE_TOKEN_PREFIX}.{payload_b64}");
    if verifying_key
        .verify_strict(signed.as_bytes(), &signature)
        .is_err()
    {
        return Err(LicenseVerifyError::SignatureMismatch);
    }

    let payload_bytes =
        base64url_decode(payload_b64).map_err(|_| LicenseVerifyError::InvalidBase64)?;
    let payload_text =
        std::str::from_utf8(&payload_bytes).map_err(|_| LicenseVerifyError::InvalidClaimsJson)?;
    let claims: LicenseTokenClaims =
        serde_json::from_str(payload_text).map_err(|_| LicenseVerifyError::InvalidClaimsJson)?;
    if claims.version != 1 {
        return Err(LicenseVerifyError::UnsupportedVersion(claims.version));
    }
    validate_claims_window(&claims)?;
    if now_ms < claims.issued_at_ms {
        return Err(LicenseVerifyError::NotYetValid {
            issued_at_ms: claims.issued_at_ms,
            now_ms,
        });
    }
    let is_lifetime = claims.is_permanent_lifetime();
    if !is_lifetime && now_ms >= claims.expires_at_ms {
        return Err(LicenseVerifyError::Expired {
            expires_at_ms: claims.expires_at_ms,
            now_ms,
        });
    }
    let remaining_ms = if is_lifetime {
        u64::MAX
    } else {
        claims.expires_at_ms.saturating_sub(now_ms)
    };
    Ok(VerifiedLicenseToken {
        claims,
        verified_at_ms: now_ms,
        remaining_ms,
    })
}

/// Verify a desktop `DSPRO1` offline license token with the built-in
/// [`DESKTOP_OFFLINE_PUBLIC_KEY_V1`] verifying key at `now_ms`.
///
/// # Errors
///
/// Propagates every [`LicenseVerifyError`] returned by
/// [`verify_offline_license_token`].
pub fn verify_desktop_offline_license_token(
    token: &str,
    now_ms: u64,
) -> Result<VerifiedLicenseToken, LicenseVerifyError> {
    verify_offline_license_token(token, &DESKTOP_OFFLINE_PUBLIC_KEY_V1, now_ms)
}

/// Capability matrix for one product tier under Option A ("同权不同期").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductTierCapability {
    /// Tier this capability matrix describes.
    pub tier: ProductTier,
    /// Whether every local comparison mode is available.
    pub local_compare_all_modes: bool,
    /// Whether read-only MCP stdio access is available.
    pub mcp_stdio_readonly: bool,
    /// Maximum number of saved projects, or `None` for unlimited.
    pub max_saved_projects: Option<usize>,
    /// Whether Step-1 exact duplicate permanent shredding is unlimited.
    #[serde(default)]
    pub step1_unlimited_shred: bool,
    /// Whether Step-2 version-family scan and preview are available.
    #[serde(default)]
    pub step2_scan_preview: bool,
    /// Maximum Step-2 trial jumps into the comparison canvas, or `None` for unlimited.
    #[serde(default)]
    pub step2_max_trial_canvas_jumps: Option<usize>,
    /// Whether Step-2 version permanent cleanup/deletion is permitted.
    #[serde(default)]
    pub step2_permanent_cleanup: bool,
    /// Whether multi-draft permanent cleanup ("清理其余副本") is permitted.
    #[serde(default)]
    pub multi_draft_cleanup: bool,
    /// Whether the history chain view is available.
    pub history_chain: bool,
    /// Whether multi-hop impact analysis is available.
    pub multi_hop_impact: bool,
    /// Whether smart alerts are available.
    pub smart_alerts: bool,
    /// Whether evidence context packs are available (`true` for Free at 8 KiB
    /// and `true` for Pro up to 40 KiB under Option A).
    pub context_pack: bool,
    /// Maximum allowed `context_pack` body budget in UTF-8 bytes.
    #[serde(default)]
    pub context_pack_max_bytes: usize,
    /// Maximum allowed `context_pack` fragment count.
    #[serde(default)]
    pub context_pack_max_fragments: usize,
    /// Whether the long-term savings ledger is available.
    pub long_term_savings_ledger: bool,
    /// Whether the continuous check scheduler is available.
    pub continuous_check_scheduler: bool,
}

/// Return the centralized Option A capability matrix for `tier`.
///
/// * **Free (`$0`)**: all local comparison modes, read-only MCP stdio access,
///   up to 3 saved projects, unlimited Step-1 exact duplicate shredding, Step-2
///   scan/preview plus 3 trial canvas jumps, and an `8,192`-byte (`6`-fragment)
///   `context_pack`.
/// * **Pro (`$19.9/yr` Annual or `$99` Lifetime)**: identical full capability
///   set with unlimited projects, unlimited Step-2 canvas jumps, Step-2 and
///   multi-draft permanent cleanup, history chain, multi-hop impact, smart
///   alerts, up to `40,960`-byte (`24`-fragment) `context_pack`, long-term
///   savings ledger, and continuous check scheduler.
pub fn tier_capability_matrix(tier: ProductTier) -> ProductTierCapability {
    match tier {
        ProductTier::Free => ProductTierCapability {
            tier: ProductTier::Free,
            local_compare_all_modes: true,
            mcp_stdio_readonly: true,
            max_saved_projects: Some(FREE_MAX_SAVED_PROJECTS),
            step1_unlimited_shred: true,
            step2_scan_preview: true,
            step2_max_trial_canvas_jumps: Some(FREE_STEP2_TRIAL_CANVAS_JUMPS),
            step2_permanent_cleanup: false,
            multi_draft_cleanup: false,
            history_chain: false,
            multi_hop_impact: false,
            smart_alerts: false,
            context_pack: true,
            context_pack_max_bytes: FREE_CONTEXT_PACK_MAX_BYTES,
            context_pack_max_fragments: FREE_CONTEXT_PACK_MAX_FRAGMENTS,
            long_term_savings_ledger: false,
            continuous_check_scheduler: false,
        },
        ProductTier::Pro => ProductTierCapability {
            tier: ProductTier::Pro,
            local_compare_all_modes: true,
            mcp_stdio_readonly: true,
            max_saved_projects: None,
            step1_unlimited_shred: true,
            step2_scan_preview: true,
            step2_max_trial_canvas_jumps: None,
            step2_permanent_cleanup: true,
            multi_draft_cleanup: true,
            history_chain: true,
            multi_hop_impact: true,
            smart_alerts: true,
            context_pack: true,
            context_pack_max_bytes: PRO_CONTEXT_PACK_MAX_BYTES,
            context_pack_max_fragments: PRO_CONTEXT_PACK_MAX_FRAGMENTS,
            long_term_savings_ledger: true,
            continuous_check_scheduler: true,
        },
    }
}

/// Return the centralized Option A capability matrix for `plan`.
///
/// [`MembershipPlanKind::AnnualPro`] and [`MembershipPlanKind::LifetimePro`]
/// always yield identical capabilities.
pub fn plan_capability_matrix(plan: MembershipPlanKind) -> ProductTierCapability {
    match plan {
        MembershipPlanKind::Free => tier_capability_matrix(ProductTier::Free),
        MembershipPlanKind::AnnualPro | MembershipPlanKind::LifetimePro => {
            tier_capability_matrix(ProductTier::Pro)
        }
    }
}

/// Compute remaining whole calendar days (rounded up) at `now_ms`.
///
/// Returns `u64::MAX` for permanent lifetime licenses, `0` when Free or when
/// `now_ms >= expires_at_ms`, and `remaining_ms.div_ceil(86_400_000)` while
/// actively valid. Never forces an expired license to `1`.
pub fn compute_remaining_days(expires_at_ms: Option<u64>, now_ms: u64, is_permanent: bool) -> u64 {
    if is_permanent {
        return u64::MAX;
    }
    match expires_at_ms {
        Some(exp) if now_ms < exp => exp.saturating_sub(now_ms).div_ceil(MS_PER_DAY),
        _ => 0,
    }
}

/// File name of the persisted membership state inside `state_dir`.
pub const MEMBERSHIP_STATE_FILE_NAME: &str = "membership_state.json";

/// Snapshot of the effective membership state at a point in time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipStatusSnapshot {
    /// Effective product tier after evaluating token and gift grants.
    pub effective_tier: ProductTier,
    /// Active 3-tier commercial plan (`Free` $0, `AnnualPro` $19.9/year, or `LifetimePro` $99 permanent).
    #[serde(default)]
    pub plan_kind: MembershipPlanKind,
    /// Currently active offline license identifier, when a live token exists.
    pub active_license_id: Option<String>,
    /// Subject hint from the active offline license token, when live.
    pub subject_hint: Option<String>,
    /// Expiry of the active offline license token in Unix milliseconds (`None` when Free or gift-only;
    /// [`PERMANENT_PRO_EXPIRES_AT_MS`] for permanent lifetime licenses).
    pub expires_at_ms: Option<u64>,
    /// Remaining whole calendar days (rounded up) at evaluation time; `0` when Free
    /// or expired, and `u64::MAX` for permanent lifetime licenses.
    #[serde(default)]
    pub remaining_days: u64,
    /// `true` when Pro access was downgraded because a verified annual token or
    /// verified gift grant expired.
    pub downgraded_from_expiry: bool,
    /// Capability matrix for [`Self::effective_tier`] (identical for Annual Pro and Lifetime Pro under Option A).
    pub capabilities: ProductTierCapability,
    /// Display projection of every verified gift grant at the evaluation time.
    pub gift_grants: Vec<GrantDisplay>,
}

impl MembershipStatusSnapshot {
    /// Whether this installation holds a `$99` Permanent Lifetime Pro buyout.
    pub fn is_permanent_pro(&self) -> bool {
        self.effective_tier == ProductTier::Pro && self.plan_kind == MembershipPlanKind::LifetimePro
    }

    /// Recompute remaining whole calendar days at `now_ms`.
    ///
    /// Returns `0` when Free or expired (never forced to `1`).
    pub fn remaining_days_at(&self, now_ms: u64) -> u64 {
        if self.effective_tier != ProductTier::Pro {
            return 0;
        }
        compute_remaining_days(self.expires_at_ms, now_ms, self.is_permanent_pro())
    }
}

fn atomic_write_membership_json<T>(path: &Path, value: &T) -> Result<(), String>
where
    T: Serialize + ?Sized,
{
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|error| format!("create directory {}: {error}", parent.display()))?;
    }
    let encoded =
        serde_json::to_vec_pretty(value).map_err(|error| format!("encode JSON: {error}"))?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_string());
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp"));
    fs::write(&tmp_path, &encoded)
        .map_err(|error| format!("write {}: {error}", tmp_path.display()))?;
    fs::rename(&tmp_path, path).map_err(|error| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename {}: {error}", path.display())
    })
}

fn default_authoritative_public_key() -> [u8; 32] {
    DESKTOP_OFFLINE_PUBLIC_KEY_V1
}

/// Atomically persisted offline membership activation state.
///
/// The store persists the full raw signed `DSPRO1` token string as the sole
/// authority for paid access to `<state_dir>/membership_state.json` alongside
/// non-authoritative display metadata. On every load and [`Self::snapshot_at`]
/// evaluation, the raw token and any signed gift tokens are strictly re-verified
/// with Ed25519 `verify_strict` against the pinned verifying key. Corrupt,
/// tampered, missing, or unsigned state degrades smoothly to
/// [`ProductTier::Free`] without panicking or touching workspace files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedMembershipStore {
    #[serde(skip)]
    state_dir: PathBuf,
    #[serde(skip, default = "default_authoritative_public_key")]
    verifying_key: [u8; 32],
    #[serde(default)]
    raw_signed_token: Option<String>,
    /// Non-authoritative display cache; never trusted for tier or capability grants.
    #[serde(default)]
    active_license: Option<LicenseTokenClaims>,
    /// Legacy/display gift metadata; never grants Pro without a matching verified
    /// token in `gift_grant_tokens`.
    #[serde(default)]
    gift_grants: BTreeMap<String, EntitlementGrant>,
    /// Signed `DSPRO1` provenance tokens backing authenticated gift grants.
    #[serde(default)]
    gift_grant_tokens: BTreeMap<String, String>,
    /// Non-authoritative cached display marker; recomputed on every evaluation.
    #[serde(default)]
    downgraded_from_expiry: bool,
    #[serde(skip)]
    load_warning: Option<String>,
}

impl PersistedMembershipStore {
    fn empty_with_key(
        state_dir: &Path,
        verifying_key: [u8; 32],
        load_warning: Option<String>,
    ) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
            verifying_key,
            raw_signed_token: None,
            active_license: None,
            gift_grants: BTreeMap::new(),
            gift_grant_tokens: BTreeMap::new(),
            downgraded_from_expiry: false,
            load_warning,
        }
    }

    /// Open the membership store under `state_dir` using the built-in
    /// [`DESKTOP_OFFLINE_PUBLIC_KEY_V1`] verifying key, creating an empty
    /// `membership_state.json` when it does not yet exist.
    ///
    /// Corrupt, unreadable, tampered, or unsigned persisted JSON never panics;
    /// it degrades cleanly to `$0` Free mode with [`Self::load_warning`] set
    /// while leaving the existing file and local user data untouched.
    ///
    /// # Errors
    ///
    /// Returns an error when `state_dir` cannot be created or the initial empty
    /// state file cannot be written.
    pub fn open_or_create(state_dir: &Path) -> Result<Self, String> {
        Self::open_or_create_with_key(state_dir, DESKTOP_OFFLINE_PUBLIC_KEY_V1)
    }

    /// Open the membership store under `state_dir` bound to an explicit
    /// authoritative Ed25519 `verifying_key`.
    ///
    /// Corrupt, unreadable, tampered, or unsigned persisted JSON degrades
    /// cleanly to `$0` Free mode with [`Self::load_warning`] populated.
    ///
    /// # Errors
    ///
    /// Returns an error when `state_dir` cannot be created or the initial empty
    /// state file cannot be written.
    pub fn open_or_create_with_key(
        state_dir: &Path,
        verifying_key: [u8; 32],
    ) -> Result<Self, String> {
        fs::create_dir_all(state_dir).map_err(|error| {
            format!(
                "create membership state directory {}: {error}",
                state_dir.display()
            )
        })?;
        let path = state_dir.join(MEMBERSHIP_STATE_FILE_NAME);
        if path.exists() {
            let raw = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(error) => {
                    return Ok(Self::empty_with_key(
                        state_dir,
                        verifying_key,
                        Some(format!(
                            "failed to read {}; degraded to Free mode: {error}",
                            path.display()
                        )),
                    ));
                }
            };
            let mut store: Self = match serde_json::from_str(&raw) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return Ok(Self::empty_with_key(
                        state_dir,
                        verifying_key,
                        Some(format!(
                            "invalid membership JSON in {}; degraded to Free mode: {error}",
                            path.display()
                        )),
                    ));
                }
            };
            store.state_dir = state_dir.to_path_buf();
            store.verifying_key = verifying_key;
            let mut warnings = Vec::new();
            if store.raw_signed_token.is_none() && store.active_license.is_some() {
                store.active_license = None;
                warnings.push("unsigned persisted license claims ignored; degraded to Free mode");
            }
            let has_unsigned_gifts = store
                .gift_grants
                .keys()
                .any(|grant_id| !store.gift_grant_tokens.contains_key(grant_id));
            if has_unsigned_gifts {
                warnings.push(
                    "unauthenticated persisted gift grants ignored; signed token provenance required",
                );
            }
            if let Some(raw_token) = store.raw_signed_token.as_deref() {
                if let Err(err) =
                    verify_offline_license_token(raw_token, &store.verifying_key, u64::MAX / 2)
                {
                    if !matches!(
                        err,
                        LicenseVerifyError::Expired { .. } | LicenseVerifyError::NotYetValid { .. }
                    ) {
                        store.active_license = None;
                        warnings.push("persisted DSPRO1 token failed Ed25519 re-verification; degraded to Free mode");
                    }
                }
            }
            if !warnings.is_empty() {
                store.load_warning = Some(warnings.join("; "));
            }
            Ok(store)
        } else {
            let store = Self::empty_with_key(state_dir, verifying_key, None);
            store.persist()?;
            Ok(store)
        }
    }

    /// Infallibly open the membership store using [`DESKTOP_OFFLINE_PUBLIC_KEY_V1`],
    /// degrading cleanly to an in-memory Free store if the directory or file
    /// cannot be accessed, parsed, or created.
    pub fn open_or_free(state_dir: &Path) -> Self {
        Self::open_or_free_with_key(state_dir, DESKTOP_OFFLINE_PUBLIC_KEY_V1)
    }

    /// Infallibly open the membership store bound to an explicit `verifying_key`,
    /// degrading cleanly to an in-memory Free store on any I/O or decode error.
    pub fn open_or_free_with_key(state_dir: &Path, verifying_key: [u8; 32]) -> Self {
        match Self::open_or_create_with_key(state_dir, verifying_key) {
            Ok(store) => store,
            Err(error) => Self::empty_with_key(
                state_dir,
                verifying_key,
                Some(format!(
                    "membership store unavailable; degraded to Free mode: {error}"
                )),
            ),
        }
    }

    /// Diagnostic warning recorded when persisted state was corrupt, unreadable,
    /// unsigned, or failed re-verification on load (or if downgrade persistence failed).
    pub fn load_warning(&self) -> Option<&str> {
        self.load_warning.as_deref()
    }

    /// The authoritative Ed25519 public verifying key bound to this store.
    pub fn verifying_key(&self) -> [u8; 32] {
        self.verifying_key
    }

    /// Override the store's authoritative Ed25519 verifying key in tests and
    /// debug builds. Never persisted to disk.
    #[cfg(any(test, debug_assertions))]
    pub fn set_verifying_key_for_testing(&mut self, verifying_key: [u8; 32]) {
        self.verifying_key = verifying_key;
    }

    fn state_path(&self) -> PathBuf {
        self.state_dir.join(MEMBERSHIP_STATE_FILE_NAME)
    }

    fn persist(&self) -> Result<(), String> {
        atomic_write_membership_json(&self.state_path(), self)
    }

    /// Re-verify the persisted raw signed `DSPRO1` token and any signed gift
    /// tokens against the authoritative verifying key at `now_ms`, returning the
    /// authoritative [`MembershipStatusSnapshot`].
    ///
    /// Cached deserialized claims (`active_license`, `downgraded_from_expiry`)
    /// and unauthenticated `gift_grants` are treated as non-authoritative and
    /// never grant paid access.
    pub fn snapshot_at(&self, now_ms: u64) -> MembershipStatusSnapshot {
        let mut verified_active_claims: Option<LicenseTokenClaims> = None;
        let mut authentic_token_expired = false;

        if let Some(raw_token) = self.raw_signed_token.as_deref() {
            match verify_offline_license_token(raw_token, &self.verifying_key, now_ms) {
                Ok(verified) => {
                    verified_active_claims = Some(verified.claims);
                }
                Err(LicenseVerifyError::Expired { .. }) => {
                    authentic_token_expired = true;
                }
                Err(_) => {
                    // Tampered, forged, wrong-key, invalid-window, or not-yet-valid:
                    // never grant Pro and never fabricate an expiry downgrade.
                }
            }
        }

        let token_pro_active = verified_active_claims
            .as_ref()
            .is_some_and(|claims| claims.tier == ProductTier::Pro);

        let mut verified_gift_displays = Vec::new();
        let mut gift_pro_active = false;
        let mut authentic_gift_expired = false;

        for (grant_id, raw_gift_token) in &self.gift_grant_tokens {
            let stored_meta = self.gift_grants.get(grant_id);
            let origin = stored_meta
                .map(|grant| grant.origin)
                .unwrap_or(GrantOrigin::CoreDirect);
            let revoked = stored_meta.is_some_and(|grant| grant.revoked);

            match verify_offline_license_token(raw_gift_token, &self.verifying_key, now_ms) {
                Ok(verified)
                    if verified.claims.license_id == *grant_id
                        && verified.claims.tier == ProductTier::Pro =>
                {
                    let state = if revoked {
                        GrantState::Revoked
                    } else {
                        GrantState::Active
                    };
                    if state == GrantState::Active {
                        gift_pro_active = true;
                    }
                    let remaining_ms = match state {
                        GrantState::Active => verified.remaining_ms,
                        GrantState::Expired | GrantState::Revoked => 0,
                    };
                    verified_gift_displays.push(GrantDisplay {
                        grant_id: grant_id.clone(),
                        origin,
                        is_gift: true,
                        expires_at_ms: verified.claims.expires_at_ms,
                        state,
                        remaining_ms,
                    });
                }
                Err(LicenseVerifyError::Expired { expires_at_ms, .. }) => {
                    if !revoked {
                        authentic_gift_expired = true;
                    }
                    verified_gift_displays.push(GrantDisplay {
                        grant_id: grant_id.clone(),
                        origin,
                        is_gift: true,
                        expires_at_ms,
                        state: if revoked {
                            GrantState::Revoked
                        } else {
                            GrantState::Expired
                        },
                        remaining_ms: 0,
                    });
                }
                _ => {
                    // Unauthenticated, mismatched grant_id, non-Pro, invalid, or not-yet-valid
                    // gift token is ignored completely.
                }
            }
        }
        verified_gift_displays.sort_by(|left, right| left.grant_id.cmp(&right.grant_id));

        let effective_tier = if token_pro_active || gift_pro_active {
            ProductTier::Pro
        } else {
            ProductTier::Free
        };
        let plan_kind = if token_pro_active {
            verified_active_claims
                .as_ref()
                .map(LicenseTokenClaims::plan_kind)
                .unwrap_or(MembershipPlanKind::AnnualPro)
        } else if gift_pro_active {
            MembershipPlanKind::AnnualPro
        } else {
            MembershipPlanKind::Free
        };
        let downgraded_from_expiry = effective_tier == ProductTier::Free
            && (authentic_token_expired || authentic_gift_expired);

        let (active_license_id, subject_hint, expires_at_ms) = match &verified_active_claims {
            Some(claims) => (
                Some(claims.license_id.clone()),
                Some(claims.subject_hint.clone()),
                Some(if claims.is_permanent_lifetime() {
                    PERMANENT_PRO_EXPIRES_AT_MS
                } else {
                    claims.expires_at_ms
                }),
            ),
            None => (None, None, None),
        };
        let is_permanent =
            effective_tier == ProductTier::Pro && plan_kind == MembershipPlanKind::LifetimePro;
        let remaining_days = if effective_tier == ProductTier::Pro {
            if token_pro_active {
                compute_remaining_days(expires_at_ms, now_ms, is_permanent)
            } else {
                verified_gift_displays
                    .iter()
                    .filter(|g| g.state == GrantState::Active)
                    .map(|g| compute_remaining_days(Some(g.expires_at_ms), now_ms, false))
                    .max()
                    .unwrap_or(0)
            }
        } else {
            0
        };

        MembershipStatusSnapshot {
            effective_tier,
            plan_kind,
            active_license_id,
            subject_hint,
            expires_at_ms,
            remaining_days,
            downgraded_from_expiry,
            capabilities: plan_capability_matrix(plan_kind),
            gift_grants: verified_gift_displays,
        }
    }

    /// Return remaining whole calendar days (rounded up) at `now_ms`.
    ///
    /// Returns `0` when Free or expired (never forced to `1`).
    pub fn remaining_days_at(&self, now_ms: u64) -> u64 {
        self.snapshot_at(now_ms).remaining_days
    }

    /// Verify and activate a desktop `DSPRO1` offline license token under the
    /// built-in [`DESKTOP_OFFLINE_PUBLIC_KEY_V1`] verifying key, persist the
    /// raw signed token atomically, and return the resulting snapshot.
    ///
    /// # Errors
    ///
    /// Propagates every [`LicenseVerifyError`], including
    /// [`LicenseVerifyError::PersistenceFailed`] if atomic persistence fails.
    pub fn activate_desktop_offline_token(
        &mut self,
        token: &str,
        now_ms: u64,
    ) -> Result<MembershipStatusSnapshot, LicenseVerifyError> {
        self.activate_offline_token(token, &DESKTOP_OFFLINE_PUBLIC_KEY_V1, now_ms)
    }

    /// Verify and activate an offline `DSPRO1` license token with the store's
    /// authoritative Ed25519 verifying key, persist the full raw signed token,
    /// and return the resulting status snapshot at `now_ms`.
    ///
    /// Verification failures or a mismatched `public_key` leave the stored
    /// state unchanged. If atomic persistence fails, the previous in-memory
    /// state is rolled back and [`LicenseVerifyError::PersistenceFailed`] is
    /// returned so callers never report false activation success.
    ///
    /// # Errors
    ///
    /// Propagates every [`LicenseVerifyError`] returned by
    /// [`verify_offline_license_token`], returns
    /// [`LicenseVerifyError::SignatureMismatch`] if `public_key` does not match
    /// [`Self::verifying_key`], and returns
    /// [`LicenseVerifyError::PersistenceFailed`] if persisting to disk fails.
    pub fn activate_offline_token(
        &mut self,
        token: &str,
        public_key: &[u8; 32],
        now_ms: u64,
    ) -> Result<MembershipStatusSnapshot, LicenseVerifyError> {
        if !ct_eq(public_key, &self.verifying_key) {
            return Err(LicenseVerifyError::SignatureMismatch);
        }
        let verified = verify_offline_license_token(token, &self.verifying_key, now_ms)?;
        let previous_raw = self.raw_signed_token.replace(token.trim().to_string());
        let previous_license = self.active_license.replace(verified.claims);
        let previous_downgraded = self.downgraded_from_expiry;
        let previous_warning = self.load_warning.take();
        self.downgraded_from_expiry = false;
        if let Err(reason) = self.persist() {
            self.raw_signed_token = previous_raw;
            self.active_license = previous_license;
            self.downgraded_from_expiry = previous_downgraded;
            self.load_warning = previous_warning;
            return Err(LicenseVerifyError::PersistenceFailed { reason });
        }
        Ok(self.snapshot_at(now_ms))
    }

    /// Verify and persist a signed gift grant backed by a `DSPRO1` offline token
    /// verified against [`Self::verifying_key`].
    ///
    /// # Errors
    ///
    /// Returns [`LicenseVerifyError::SignatureMismatch`] when `public_key` does
    /// not match [`Self::verifying_key`] or the signature fails, propagates
    /// claim/window verification errors, and rolls back state on
    /// [`LicenseVerifyError::PersistenceFailed`].
    pub fn add_signed_gift_grant(
        &mut self,
        token: &str,
        public_key: &[u8; 32],
        origin: GrantOrigin,
        now_ms: u64,
    ) -> Result<MembershipStatusSnapshot, LicenseVerifyError> {
        if !ct_eq(public_key, &self.verifying_key) {
            return Err(LicenseVerifyError::SignatureMismatch);
        }
        let verified = verify_offline_license_token(token, &self.verifying_key, now_ms)?;
        if verified.claims.tier != ProductTier::Pro {
            return Err(LicenseVerifyError::InvalidValidityWindow);
        }
        let grant_id = verified.claims.license_id.clone();
        let grant = EntitlementGrant::gift(grant_id.clone(), origin, verified.claims.expires_at_ms);
        let prev_grant = self.gift_grants.insert(grant_id.clone(), grant);
        let prev_token = self
            .gift_grant_tokens
            .insert(grant_id.clone(), token.trim().to_string());
        if let Err(reason) = self.persist() {
            match prev_grant {
                Some(old) => {
                    self.gift_grants.insert(grant_id.clone(), old);
                }
                None => {
                    self.gift_grants.remove(&grant_id);
                }
            }
            match prev_token {
                Some(old_tok) => {
                    self.gift_grant_tokens.insert(grant_id, old_tok);
                }
                None => {
                    self.gift_grant_tokens.remove(&grant_id);
                }
            }
            return Err(LicenseVerifyError::PersistenceFailed { reason });
        }
        Ok(self.evaluate_at(now_ms))
    }

    /// Reject unauthenticated gift grants that lack verified signed-token provenance.
    ///
    /// Use [`Self::add_signed_gift_grant`] to add a cryptographically verified
    /// gift grant.
    ///
    /// # Errors
    ///
    /// Always returns an error explaining that signed token provenance is required.
    pub fn add_gift_grant(
        &mut self,
        _grant: EntitlementGrant,
        _now_ms: u64,
    ) -> Result<MembershipStatusSnapshot, String> {
        Err(
            "unauthenticated gift grant rejected: signed DSPRO1 token provenance required (use add_signed_gift_grant)"
                .to_string(),
        )
    }

    /// Evaluate the membership status at `now_ms`, persisting the expiry
    /// downgrade marker when it changes.
    ///
    /// A freshly re-verified Pro offline token or verified active gift grant
    /// yields [`ProductTier::Pro`]. Once every verified Pro source has expired
    /// the effective tier falls back smoothly to [`ProductTier::Free`] with
    /// `downgraded_from_expiry = true` and `remaining_days = 0`.
    pub fn evaluate_at(&mut self, now_ms: u64) -> MembershipStatusSnapshot {
        let snapshot = self.snapshot_at(now_ms);
        if self.downgraded_from_expiry != snapshot.downgraded_from_expiry {
            self.downgraded_from_expiry = snapshot.downgraded_from_expiry;
            if let Err(err) = self.persist() {
                self.load_warning = Some(format!(
                    "failed to persist membership downgrade marker: {err}"
                ));
            }
        }
        snapshot
    }

    /// Clear the active offline license token, persist, and return the status
    /// snapshot at `now_ms`.
    ///
    /// Verified gift grants are retained and re-evaluated at `now_ms`; the
    /// persisted downgrade marker is reset before evaluation so removing a live
    /// license explicitly is not itself reported as an expiry downgrade.
    ///
    /// # Errors
    ///
    /// Returns an error when atomic persistence fails; the previous state is
    /// restored in that case.
    pub fn clear_license(&mut self, now_ms: u64) -> Result<MembershipStatusSnapshot, String> {
        let previous_raw = self.raw_signed_token.take();
        let previous_license = self.active_license.take();
        let previous_downgraded = self.downgraded_from_expiry;
        let previous_warning = self.load_warning.take();
        self.downgraded_from_expiry = false;
        if let Err(error) = self.persist() {
            self.raw_signed_token = previous_raw;
            self.active_license = previous_license;
            self.downgraded_from_expiry = previous_downgraded;
            self.load_warning = previous_warning;
            return Err(error);
        }
        Ok(self.evaluate_at(now_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{SigningKey, VerifyingKey};

    /// Test-only Ed25519 signing seed; never used for production licenses.
    const TEST_SIGNING_SEED: [u8; 32] = [0x42; 32];
    /// Distinct attacker seed used to prove signature forgery is rejected.
    const ATTACKER_SIGNING_SEED: [u8; 32] = [0x24; 32];

    fn test_public_key() -> [u8; 32] {
        SigningKey::from_bytes(&TEST_SIGNING_SEED)
            .verifying_key()
            .to_bytes()
    }

    fn test_claims() -> LicenseTokenClaims {
        LicenseTokenClaims {
            version: 1,
            license_id: "lic-test-001".to_string(),
            tier: ProductTier::Pro,
            issued_at_ms: 1_000,
            expires_at_ms: 10_000,
            subject_hint: "unit@example.test".to_string(),
            granted_features: vec!["history_chain".to_string()],
        }
    }

    #[test]
    fn desktop_public_key_parses_as_verifying_key() {
        let key = VerifyingKey::from_bytes(&DESKTOP_OFFLINE_PUBLIC_KEY_V1)
            .expect("built-in desktop public key must be a valid Ed25519 point");
        assert_eq!(key.to_bytes(), DESKTOP_OFFLINE_PUBLIC_KEY_V1);
    }

    #[test]
    fn ed25519_tokens_reject_forgery_tampering_and_hmac_confusion() {
        let claims = test_claims();
        let token = issue_offline_license_token(&claims, &TEST_SIGNING_SEED).expect("issue token");
        let verified =
            verify_offline_license_token(&token, &test_public_key(), 5_000).expect("verify");
        assert_eq!(verified.claims, claims);
        assert_eq!(verified.remaining_ms, 5_000);

        // A token signed by a different seed does not verify under the test key.
        let attacker_token =
            issue_offline_license_token(&claims, &ATTACKER_SIGNING_SEED).expect("issue forged");
        assert_eq!(
            verify_offline_license_token(&attacker_token, &test_public_key(), 5_000),
            Err(LicenseVerifyError::SignatureMismatch)
        );

        // A test-signed token never verifies against the built-in desktop key.
        assert_eq!(
            verify_desktop_offline_license_token(&token, 5_000),
            Err(LicenseVerifyError::SignatureMismatch)
        );

        // Using the raw public key bytes as a signing seed cannot forge.
        let seed_forged = issue_offline_license_token(&claims, &DESKTOP_OFFLINE_PUBLIC_KEY_V1)
            .expect("issue seed-forged");
        assert_eq!(
            verify_desktop_offline_license_token(&seed_forged, 5_000),
            Err(LicenseVerifyError::SignatureMismatch)
        );

        // An HMAC-style 32-byte tag over the signed prefix is not a signature.
        let parts: Vec<&str> = token.split('.').collect();
        let signed = format!("{}.{}", parts[0], parts[1]);
        let hmac_forged = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            base64url_encode(&hmac_sha256(
                &DESKTOP_OFFLINE_PUBLIC_KEY_V1,
                signed.as_bytes()
            ))
        );
        assert_eq!(
            verify_desktop_offline_license_token(&hmac_forged, 5_000),
            Err(LicenseVerifyError::SignatureMismatch)
        );

        // Tampered payload segment fails before payload decoding.
        let tampered_payload = {
            let first = parts[1].as_bytes()[0];
            let replacement = if first == b'A' { b'B' } else { b'A' };
            let mut mutated = parts[1].to_string();
            mutated.replace_range(0..1, &(replacement as char).to_string());
            format!("{}.{}.{}", parts[0], mutated, parts[2])
        };
        assert_eq!(
            verify_offline_license_token(&tampered_payload, &test_public_key(), 5_000),
            Err(LicenseVerifyError::SignatureMismatch)
        );

        // Tampered 64-byte signature.
        let mut tampered_signature = base64url_decode(parts[2]).expect("decode signature");
        assert_eq!(tampered_signature.len(), 64);
        tampered_signature[63] ^= 0x80;
        let tampered_token = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            base64url_encode(&tampered_signature)
        );
        assert_eq!(
            verify_offline_license_token(&tampered_token, &test_public_key(), 5_000),
            Err(LicenseVerifyError::SignatureMismatch)
        );

        // Wrong-length signature (e.g. a 32-byte HMAC tag) is rejected.
        let short_signature_token =
            format!("{}.{}.{}", parts[0], parts[1], base64url_encode(&[0u8; 32]));
        assert_eq!(
            verify_offline_license_token(&short_signature_token, &test_public_key(), 5_000),
            Err(LicenseVerifyError::SignatureMismatch)
        );
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "diff-sdk-lic-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn three_tier_option_a_free_annual_and_lifetime_pro_behave_accurately() {
        let dir = temp_test_dir("3tier");
        let mut store = PersistedMembershipStore::open_or_create_with_key(&dir, test_public_key())
            .expect("open store");

        // 1. Default $0 Free tier
        let free_snap = store.evaluate_at(1_000);
        assert_eq!(free_snap.effective_tier, ProductTier::Free);
        assert_eq!(free_snap.plan_kind, MembershipPlanKind::Free);
        assert_eq!(free_snap.plan_kind.price_usd(), "0");
        assert!(!free_snap.is_permanent_pro());
        assert_eq!(free_snap.capabilities.max_saved_projects, Some(3));
        assert!(free_snap.capabilities.context_pack);
        assert_eq!(free_snap.capabilities.context_pack_max_bytes, 8 * 1024);
        assert_eq!(free_snap.capabilities.step2_max_trial_canvas_jumps, Some(3));
        assert!(!free_snap.capabilities.step2_permanent_cleanup);
        assert!(!free_snap.capabilities.multi_draft_cleanup);

        // 2. $19.9 / year Annual Pro unlocks full Pro features and downgrades gracefully after 1 year
        let issued = 1_000_000;
        let annual_claims = LicenseTokenClaims::annual_pro(
            "lic-annual-199",
            issued,
            "annual@user.local",
            vec!["all_pro".to_string()],
        );
        assert_eq!(annual_claims.plan_kind(), MembershipPlanKind::AnnualPro);
        assert_eq!(annual_claims.plan_kind().price_usd(), "19.9");
        let annual_token =
            issue_offline_license_token(&annual_claims, &TEST_SIGNING_SEED).expect("sign annual");
        let annual_snap = store
            .activate_offline_token(&annual_token, &test_public_key(), issued + 5_000)
            .expect("activate annual");
        assert_eq!(annual_snap.effective_tier, ProductTier::Pro);
        assert_eq!(annual_snap.plan_kind, MembershipPlanKind::AnnualPro);
        assert!(!annual_snap.is_permanent_pro());
        assert!(annual_snap.capabilities.context_pack);
        assert_eq!(annual_snap.capabilities.context_pack_max_bytes, 40 * 1024);
        assert_eq!(annual_snap.capabilities.max_saved_projects, None);
        assert!(annual_snap.capabilities.step2_permanent_cleanup);
        assert!(annual_snap.capabilities.multi_draft_cleanup);

        // After 1 year (365 days), Annual Pro falls back smoothly to Free
        let after_year = store.evaluate_at(issued + ANNUAL_PRO_DURATION_MS);
        assert_eq!(after_year.effective_tier, ProductTier::Free);
        assert_eq!(after_year.plan_kind, MembershipPlanKind::Free);
        assert!(after_year.downgraded_from_expiry);
        assert_eq!(after_year.remaining_days, 0);

        // Reloading with the matching key preserves expiry downgrade from verified raw token
        let mut reloaded =
            PersistedMembershipStore::open_or_create_with_key(&dir, test_public_key())
                .expect("reload store");
        let reloaded_snap = reloaded.evaluate_at(issued + ANNUAL_PRO_DURATION_MS);
        assert_eq!(reloaded_snap.effective_tier, ProductTier::Free);
        assert!(reloaded_snap.downgraded_from_expiry);
        assert_eq!(reloaded_snap.remaining_days, 0);

        // 3. $99 Permanent Lifetime Pro unlocks the exact same full Pro capability matrix and never expires
        let lifetime_claims = LicenseTokenClaims::lifetime_pro(
            "lic-lifetime-99",
            issued,
            "lifetime@user.local",
            vec!["all_pro".to_string()],
        );
        assert_eq!(lifetime_claims.plan_kind(), MembershipPlanKind::LifetimePro);
        assert_eq!(lifetime_claims.plan_kind().price_usd(), "99");
        let lifetime_token = issue_offline_license_token(&lifetime_claims, &TEST_SIGNING_SEED)
            .expect("sign lifetime");
        let lifetime_snap = store
            .activate_offline_token(
                &lifetime_token,
                &test_public_key(),
                issued + 50 * ANNUAL_PRO_DURATION_MS,
            )
            .expect("activate lifetime 50 years later");
        assert_eq!(lifetime_snap.effective_tier, ProductTier::Pro);
        assert_eq!(lifetime_snap.plan_kind, MembershipPlanKind::LifetimePro);
        assert!(lifetime_snap.is_permanent_pro());
        assert!(!lifetime_snap.downgraded_from_expiry);
        // Option A ("同权不同期"): identical full Pro capability matrix
        assert_eq!(lifetime_snap.capabilities, annual_snap.capabilities);

        // Even 500 years in the future or at u64::MAX - 1, Lifetime Pro never expires
        let far_future = store.evaluate_at(u64::MAX - 1);
        assert_eq!(far_future.effective_tier, ProductTier::Pro);
        assert_eq!(far_future.plan_kind, MembershipPlanKind::LifetimePro);
        assert!(far_future.is_permanent_pro());
        assert!(!far_future.downgraded_from_expiry);
        assert_eq!(far_future.remaining_days, u64::MAX);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lic01_invalid_or_unsigned_persisted_state_falls_back_to_free_without_panic() {
        let dir = temp_test_dir("lic01");
        let user_data_path = dir.join("user_notes.txt");
        fs::write(&user_data_path, "keep me intact").expect("write user data");
        let state_path = dir.join(MEMBERSHIP_STATE_FILE_NAME);

        // (a) Corrupt JSON degrades to Free without panic and leaves user data intact.
        fs::write(&state_path, "{not valid json!!!").expect("write corrupt json");
        let mut corrupt_store =
            PersistedMembershipStore::open_or_create(&dir).expect("corrupt JSON must not error");
        assert!(corrupt_store.load_warning().is_some());
        let corrupt_snap = corrupt_store.evaluate_at(5_000);
        assert_eq!(corrupt_snap.effective_tier, ProductTier::Free);
        assert_eq!(corrupt_snap.remaining_days, 0);
        assert_eq!(
            fs::read_to_string(&user_data_path).expect("read user data"),
            "keep me intact"
        );

        // (b) Forged unsigned active_license claims without raw_signed_token are ignored.
        let unsigned_json = serde_json::json!({
            "active_license": {
                "version": 1,
                "license_id": "forged-pro",
                "tier": "pro",
                "issued_at_ms": 1_000,
                "expires_at_ms": 999_999_999_999u64,
                "subject_hint": "attacker@local",
                "granted_features": ["plan:lifetime"]
            },
            "gift_grants": {},
            "downgraded_from_expiry": false
        });
        fs::write(
            &state_path,
            serde_json::to_string_pretty(&unsigned_json).expect("encode unsigned"),
        )
        .expect("write unsigned json");
        let unsigned_store = PersistedMembershipStore::open_or_create(&dir).expect("open unsigned");
        assert!(unsigned_store.load_warning().is_some());
        assert_eq!(
            unsigned_store.snapshot_at(5_000).effective_tier,
            ProductTier::Free
        );
        assert!(!unsigned_store.snapshot_at(5_000).downgraded_from_expiry);

        // (c) Unauthenticated gift_grants without signed token provenance are rejected.
        let unsigned_gift_json = serde_json::json!({
            "raw_signed_token": null,
            "active_license": null,
            "gift_grants": {
                "forged-gift": {
                    "grant_id": "forged-gift",
                    "origin": "core_direct",
                    "is_gift": true,
                    "expires_at_ms": 999_999_999_999u64,
                    "revoked": false
                }
            },
            "downgraded_from_expiry": false
        });
        fs::write(
            &state_path,
            serde_json::to_string_pretty(&unsigned_gift_json).expect("encode unsigned gift"),
        )
        .expect("write unsigned gift");
        let mut gift_store =
            PersistedMembershipStore::open_or_create(&dir).expect("open unsigned gift");
        assert!(gift_store.load_warning().is_some());
        let gift_snap = gift_store.snapshot_at(5_000);
        assert_eq!(gift_snap.effective_tier, ProductTier::Free);
        assert!(gift_snap.gift_grants.is_empty());
        assert!(gift_store
            .add_gift_grant(
                EntitlementGrant::gift("forged-direct", GrantOrigin::PartnerAlpha, 50_000),
                5_000
            )
            .is_err());

        // (d) Valid raw token signed with test key is rejected when loaded under production key.
        let test_tok =
            issue_offline_license_token(&test_claims(), &TEST_SIGNING_SEED).expect("sign token");
        let wrong_key_json = serde_json::json!({
            "raw_signed_token": test_tok,
            "active_license": {
                "version": 1,
                "license_id": "spoofed-cache",
                "tier": "pro",
                "issued_at_ms": 1_000,
                "expires_at_ms": 10_000,
                "subject_hint": "spoof@local",
                "granted_features": []
            }
        });
        fs::write(
            &state_path,
            serde_json::to_string_pretty(&wrong_key_json).expect("encode wrong key"),
        )
        .expect("write wrong key json");
        let prod_store = PersistedMembershipStore::open_or_create(&dir).expect("open prod store");
        assert!(prod_store.load_warning().is_some());
        assert_eq!(
            prod_store.snapshot_at(5_000).effective_tier,
            ProductTier::Free
        );

        // (e) Valid raw token paired with tampered cached active_license derives authority strictly from token.
        let test_key_store =
            PersistedMembershipStore::open_or_create_with_key(&dir, test_public_key())
                .expect("open test key store");
        let verified_snap = test_key_store.snapshot_at(5_000);
        assert_eq!(verified_snap.effective_tier, ProductTier::Pro);
        assert_eq!(
            verified_snap.active_license_id.as_deref(),
            Some("lic-test-001")
        );
        assert_eq!(
            verified_snap.subject_hint.as_deref(),
            Some("unit@example.test")
        );

        // (f) Tampered raw_signed_token signature fails re-verification and degrades to Free.
        let parts: Vec<&str> = test_tok.split('.').collect();
        let mut sig = base64url_decode(parts[2]).expect("decode sig");
        sig[0] ^= 0xff;
        let tampered_tok = format!("{}.{}.{}", parts[0], parts[1], base64url_encode(&sig));
        let tampered_json = serde_json::json!({
            "raw_signed_token": tampered_tok,
            "active_license": test_claims()
        });
        fs::write(
            &state_path,
            serde_json::to_string_pretty(&tampered_json).expect("encode tampered"),
        )
        .expect("write tampered json");
        let tampered_store =
            PersistedMembershipStore::open_or_create_with_key(&dir, test_public_key())
                .expect("open tampered");
        assert!(tampered_store.load_warning().is_some());
        assert_eq!(
            tampered_store.snapshot_at(5_000).effective_tier,
            ProductTier::Free
        );

        // (g) open_or_free never panics even when state_dir points to a regular file.
        let fallback_store = PersistedMembershipStore::open_or_free(&user_data_path);
        assert!(fallback_store.load_warning().is_some());
        assert_eq!(
            fallback_store.snapshot_at(5_000).effective_tier,
            ProductTier::Free
        );

        // (h) Properly signed gift grant is honored and re-verified on reload.
        let gift_dir = temp_test_dir("lic01-signed-gift");
        let mut signed_gift_store =
            PersistedMembershipStore::open_or_create_with_key(&gift_dir, test_public_key())
                .expect("open gift store");
        let gift_claims = LicenseTokenClaims::annual_pro(
            "gift-signed-01",
            1_000,
            "gift@example.test",
            vec!["gift".to_string()],
        );
        let gift_tok =
            issue_offline_license_token(&gift_claims, &TEST_SIGNING_SEED).expect("sign gift");
        let activated = signed_gift_store
            .add_signed_gift_grant(
                &gift_tok,
                &test_public_key(),
                GrantOrigin::PartnerAlpha,
                5_000,
            )
            .expect("activate signed gift");
        assert_eq!(activated.effective_tier, ProductTier::Pro);
        assert_eq!(activated.gift_grants.len(), 1);
        let reloaded_gift_store =
            PersistedMembershipStore::open_or_create_with_key(&gift_dir, test_public_key())
                .expect("reload gift store");
        assert_eq!(
            reloaded_gift_store.snapshot_at(5_000).effective_tier,
            ProductTier::Pro
        );
        assert_eq!(
            reloaded_gift_store
                .snapshot_at(1_000 + ANNUAL_PRO_DURATION_MS)
                .effective_tier,
            ProductTier::Free
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&gift_dir);
    }

    #[test]
    fn lic02_annual_expiry_evaluated_live_drops_to_free_and_zero_remaining_days() {
        let dir = temp_test_dir("lic02");
        let mut store = PersistedMembershipStore::open_or_create_with_key(&dir, test_public_key())
            .expect("open store");
        let issued = 1_000_000_000u64;
        let annual =
            LicenseTokenClaims::annual_pro("lic-annual-live", issued, "live@example.test", vec![]);
        let token = issue_offline_license_token(&annual, &TEST_SIGNING_SEED).expect("issue annual");

        // Lower validity bound enforced: before issued_at_ms is rejected as NotYetValid.
        assert_eq!(
            verify_offline_license_token(&token, &test_public_key(), issued - 1),
            Err(LicenseVerifyError::NotYetValid {
                issued_at_ms: issued,
                now_ms: issued - 1,
            })
        );
        assert!(store
            .activate_offline_token(&token, &test_public_key(), issued - 1)
            .is_err());

        // Activate while valid; remaining_days reflects remaining validity.
        let active = store
            .activate_offline_token(&token, &test_public_key(), issued + 1000)
            .expect("activate annual");
        assert_eq!(active.effective_tier, ProductTier::Pro);
        assert_eq!(active.remaining_days, 365);
        assert_eq!(
            store.remaining_days_at(issued + ANNUAL_PRO_DURATION_MS - 1),
            1
        );

        // Live expiry boundary drops immediately to Free with remaining_days == 0 (never 1).
        let expiry = issued + ANNUAL_PRO_DURATION_MS;
        let live_expired = store.snapshot_at(expiry);
        assert_eq!(live_expired.effective_tier, ProductTier::Free);
        assert_eq!(live_expired.plan_kind, MembershipPlanKind::Free);
        assert!(live_expired.downgraded_from_expiry);
        assert_eq!(live_expired.remaining_days, 0);
        assert_eq!(live_expired.remaining_days_at(expiry), 0);
        assert_eq!(store.remaining_days_at(expiry), 0);
        assert_eq!(compute_remaining_days(Some(expiry), expiry, false), 0);
        assert_eq!(
            compute_remaining_days(Some(expiry), expiry + 10_000, false),
            0
        );

        // Contradictory lifetime marker + finite expiry is rejected.
        let contradictory = LicenseTokenClaims {
            version: 1,
            license_id: "lic-bad-life".to_string(),
            tier: ProductTier::Pro,
            issued_at_ms: issued,
            expires_at_ms: issued + ANNUAL_PRO_DURATION_MS,
            subject_hint: "bad@example.test".to_string(),
            granted_features: vec![LIFETIME_FEATURE_MARKER.to_string()],
        };
        assert_eq!(
            issue_offline_license_token(&contradictory, &TEST_SIGNING_SEED),
            Err(LicenseVerifyError::InvalidValidityWindow)
        );

        // Free tier with permanent marker is rejected.
        let free_life = LicenseTokenClaims {
            tier: ProductTier::Free,
            ..LicenseTokenClaims::lifetime_pro("lic-free-life", issued, "bad@local", vec![])
        };
        assert_eq!(
            issue_offline_license_token(&free_life, &TEST_SIGNING_SEED),
            Err(LicenseVerifyError::InvalidValidityWindow)
        );

        // Annual token exceeding MAX_ANNUAL_PRO_DURATION_MS is rejected.
        let overly_long_annual = LicenseTokenClaims {
            version: 1,
            license_id: "lic-too-long".to_string(),
            tier: ProductTier::Pro,
            issued_at_ms: issued,
            expires_at_ms: issued + MAX_ANNUAL_PRO_DURATION_MS + 1,
            subject_hint: "long@example.test".to_string(),
            granted_features: vec![],
        };
        assert_eq!(
            issue_offline_license_token(&overly_long_annual, &TEST_SIGNING_SEED),
            Err(LicenseVerifyError::InvalidValidityWindow)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lic03_annual_and_lifetime_share_identical_pro_capabilities() {
        let free_caps = plan_capability_matrix(MembershipPlanKind::Free);
        assert_eq!(free_caps.max_saved_projects, Some(FREE_MAX_SAVED_PROJECTS));
        assert!(free_caps.step1_unlimited_shred);
        assert!(free_caps.step2_scan_preview);
        assert_eq!(
            free_caps.step2_max_trial_canvas_jumps,
            Some(FREE_STEP2_TRIAL_CANVAS_JUMPS)
        );
        assert!(!free_caps.step2_permanent_cleanup);
        assert!(!free_caps.multi_draft_cleanup);
        assert!(free_caps.context_pack);
        assert_eq!(
            free_caps.context_pack_max_bytes,
            FREE_CONTEXT_PACK_MAX_BYTES
        );
        assert_eq!(
            free_caps.context_pack_max_fragments,
            FREE_CONTEXT_PACK_MAX_FRAGMENTS
        );

        let annual_caps = plan_capability_matrix(MembershipPlanKind::AnnualPro);
        let lifetime_caps = plan_capability_matrix(MembershipPlanKind::LifetimePro);
        assert_eq!(annual_caps, lifetime_caps);
        assert_eq!(annual_caps, tier_capability_matrix(ProductTier::Pro));
        assert_eq!(annual_caps.max_saved_projects, None);
        assert_eq!(annual_caps.step2_max_trial_canvas_jumps, None);
        assert!(annual_caps.step2_permanent_cleanup);
        assert!(annual_caps.multi_draft_cleanup);
        assert!(annual_caps.context_pack);
        assert_eq!(
            annual_caps.context_pack_max_bytes,
            PRO_CONTEXT_PACK_MAX_BYTES
        );
        assert_eq!(
            annual_caps.context_pack_max_fragments,
            PRO_CONTEXT_PACK_MAX_FRAGMENTS
        );

        // Verify live activated snapshots also match identically.
        let dir = temp_test_dir("lic03");
        let mut store = PersistedMembershipStore::open_or_create_with_key(&dir, test_public_key())
            .expect("open store");
        let issued = 1_000_000u64;
        let annual_tok = issue_offline_license_token(
            &LicenseTokenClaims::annual_pro("lic-a", issued, "a@local", vec![]),
            &TEST_SIGNING_SEED,
        )
        .expect("sign annual");
        let lifetime_tok = issue_offline_license_token(
            &LicenseTokenClaims::lifetime_pro("lic-l", issued, "l@local", vec![]),
            &TEST_SIGNING_SEED,
        )
        .expect("sign lifetime");
        let annual_snap = store
            .activate_offline_token(&annual_tok, &test_public_key(), issued)
            .expect("activate annual");
        let lifetime_snap = store
            .activate_offline_token(&lifetime_tok, &test_public_key(), issued)
            .expect("activate lifetime");
        assert_eq!(annual_snap.capabilities, lifetime_snap.capabilities);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lic04_activation_persistence_failure_returns_err_instead_of_false_success() {
        let dir = temp_test_dir("lic04");
        let mut store = PersistedMembershipStore::open_or_create_with_key(&dir, test_public_key())
            .expect("open store");
        // Block atomic temp-file writes deterministically across all platforms/privileges.
        let blocker_tmp = dir.join(format!(".{MEMBERSHIP_STATE_FILE_NAME}.tmp"));
        fs::create_dir_all(&blocker_tmp).expect("create blocking directory at tmp path");

        let issued = 5_000_000u64;
        let annual_tok = issue_offline_license_token(
            &LicenseTokenClaims::annual_pro("lic-persist-fail", issued, "pf@local", vec![]),
            &TEST_SIGNING_SEED,
        )
        .expect("sign annual");
        let err = store
            .activate_offline_token(&annual_tok, &test_public_key(), issued + 100)
            .expect_err("activation must fail when persistence fails");
        assert!(
            matches!(err, LicenseVerifyError::PersistenceFailed { .. }),
            "expected PersistenceFailed, got {err:?}"
        );
        // State was rolled back cleanly to Free.
        let snap = store.snapshot_at(issued + 100);
        assert_eq!(snap.effective_tier, ProductTier::Free);
        assert_eq!(snap.active_license_id, None);
        assert_eq!(snap.remaining_days, 0);

        // Signed gift activation also propagates persistence failure and rolls back.
        let gift_err = store
            .add_signed_gift_grant(
                &annual_tok,
                &test_public_key(),
                GrantOrigin::PartnerBeta,
                issued + 100,
            )
            .expect_err("signed gift activation must fail when persistence fails");
        assert!(matches!(
            gift_err,
            LicenseVerifyError::PersistenceFailed { .. }
        ));
        assert_eq!(
            store.snapshot_at(issued + 100).effective_tier,
            ProductTier::Free
        );
        assert!(store.snapshot_at(issued + 100).gift_grants.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
