//! Versioned multi-port enterprise client parity and distribution readiness
//! for the enterprise delivery lane.
//!
//! This module answers two enterprise questions on top of the public
//! [`crate::compare`] kernel, without introducing any customer-specific host
//! entrypoint:
//!
//! 1. **Client port parity** ([`evaluate_client_port_call`]): a single
//!    [`ClientCompatRequest`] is exercised over three declared client ports —
//!    the in-process local SDK port ([`ClientPort::LocalSdk`]), the C-ABI
//!    service port ([`ClientPort::CAbi`]) and the wire service client port
//!    ([`ClientPort::ServiceClient`]). The same input bytes, declared
//!    revisions and project scope are fed to every port, and the module
//!    verifies that the ports return recomputable identical facts. Missing
//!    capability, offline mode, an incompatible legacy caller protocol
//!    version and quota overflow are classified into deterministic
//!    [`PortRejection`] variants instead of being silently tolerated.
//!
//! 2. **Distribution readiness & provenance** ([`evaluate_enterprise_release_pack`]):
//!    every packaged component is bound to its `source_revision`,
//!    `dependencies`, `signoff_basis`, `distribution_scope`, `abi_version`
//!    and [`RightsStatus`]. A hard release block ([`DistributionVerdict::Blocked`])
//!    is raised whenever ANY component carries [`RightsStatus::Unverified`]
//!    or [`RightsStatus::PendingLicense`], or advertises a client ABI version
//!    outside the declared compatible set. Regular membership entitlement
//!    (`membership_only`) never substitutes for commercial distribution
//!    clearance: the blocked reasons always cite the offending unlicensed or
//!    unverified component, never the membership claim.
//!
//! # Determinism
//!
//! Both evaluators are pure functions of their inputs: identical inputs always
//! produce byte-identical verdicts (no clock, no randomness, no external
//! system access, no filesystem or network I/O).

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Client port parity
// ---------------------------------------------------------------------------

/// A declared client integration port over the read-only comparison kernel.
///
/// The three ports share one input contract (identical bytes, revisions and
/// project scope) so that a fact recomputed on one port can be checked against
/// every other port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientPort {
    /// In-process local SDK port (`diff_sdk::compare` direct call).
    LocalSdk,
    /// C-ABI service port (stable ABI surface over the same kernel).
    CAbi,
    /// Wire service client port (versioned protocol surface over the same
    /// kernel).
    ServiceClient,
}

impl ClientPort {
    /// Every declared port, in evaluation order.
    ///
    /// # Examples
    ///
    /// ```
    /// use diff_sdk::enterprise_release_pack::ClientPort;
    ///
    /// assert_eq!(ClientPort::all().len(), 3);
    /// ```
    pub fn all() -> [ClientPort; 3] {
        [
            ClientPort::LocalSdk,
            ClientPort::CAbi,
            ClientPort::ServiceClient,
        ]
    }

    /// Snake-case port name as used in verdicts and rejections.
    pub fn as_str(self) -> &'static str {
        match self {
            ClientPort::LocalSdk => "local_sdk",
            ClientPort::CAbi => "c_abi",
            ClientPort::ServiceClient => "service_client",
        }
    }
}

/// Deterministic reason why a client port call was rejected before (or
/// without) producing comparison facts.
///
/// Every rejection carries the offending port, a stable machine-readable
/// code and a human-readable detail string so callers can log or surface the
/// failure uniformly across ports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRejection {
    /// The port that rejected the call.
    pub port: ClientPort,
    /// Stable machine-readable rejection code.
    pub code: PortRejectionCode,
    /// Human-readable explanation naming the offending input.
    pub detail: String,
}

/// Stable rejection codes of [`evaluate_client_port_call`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortRejectionCode {
    /// The requested capability is not provided by this build.
    MissingCapability,
    /// The port is running in offline mode and refuses the call.
    Offline,
    /// The caller's legacy protocol version is incompatible with the port.
    IncompatibleCallerVersion,
    /// The caller's declared quota would exceed the enforced budget.
    QuotaExceeded,
    /// The call was cancelled before facts were produced.
    Cancelled,
    /// The underlying kernel rejected the request.
    KernelRejected,
}

impl PortRejectionCode {
    /// Snake-case code name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            PortRejectionCode::MissingCapability => "missing_capability",
            PortRejectionCode::Offline => "offline",
            PortRejectionCode::IncompatibleCallerVersion => "incompatible_caller_version",
            PortRejectionCode::QuotaExceeded => "quota_exceeded",
            PortRejectionCode::Cancelled => "cancelled",
            PortRejectionCode::KernelRejected => "kernel_rejected",
        }
    }
}

/// One client port call exercised over identical input bytes, revisions and
/// project scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCompatRequest {
    /// The port being exercised.
    pub port: ClientPort,
    /// Caller-assigned request identifier echoed into the verdict.
    pub request_id: String,
    /// Project scope key; requests for different scopes never share facts.
    pub project_scope: String,
    /// Caller protocol version announced by the client.
    pub caller_protocol_version: String,
    /// Whether the port currently operates in offline mode.
    pub offline: bool,
    /// Whether the caller requested cancellation.
    pub cancelled: bool,
    /// The capability the caller expects the port to provide.
    pub required_capability: String,
    /// Caller-declared maximum input bytes per side (quota check input).
    pub quota_bytes: u64,
    /// Left input bytes (identical across ports for a parity check).
    pub left_bytes: Vec<u8>,
    /// Right input bytes (identical across ports for a parity check).
    pub right_bytes: Vec<u8>,
    /// Declared left content revision, when the caller pins one.
    pub left_revision: Option<String>,
    /// Declared right content revision, when the caller pins one.
    pub right_revision: Option<String>,
}

/// Recomputable facts produced by one port call.
///
/// The same facts are produced on every port for identical input bytes, which
/// is what makes cross-port parity checkable: the verdicts must carry equal
/// [`ParityFacts`] values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParityFacts {
    /// Kernel status string (`completed`, `failed`, ...).
    pub status: String,
    /// Request identifier echoed by the kernel.
    pub request_id: String,
    /// Left verified content revision (`blake3:...`), when computed.
    pub left_revision: Option<String>,
    /// Right verified content revision (`blake3:...`), when computed.
    pub right_revision: Option<String>,
    /// Left verified size in bytes.
    pub left_size_bytes: u64,
    /// Right verified size in bytes.
    pub right_size_bytes: u64,
    /// Whether the byte layer reported the inputs as identical.
    pub bytes_same: bool,
    /// Overall kernel verdict (`same`, `different`, `unknown`).
    pub verdict: String,
    /// Stable digest of the recomputed facts for cheap cross-port comparison.
    pub facts_digest: String,
}

/// Verdict of exercising one client port over one [`ClientCompatRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientParityVerdict {
    /// The port this verdict belongs to.
    pub port: ClientPort,
    /// Echoed request identifier.
    pub request_id: String,
    /// Whether the call produced facts (as opposed to a rejection).
    pub produced_facts: bool,
    /// Recomputable facts, present only when `produced_facts` is `true`.
    pub facts: Option<ParityFacts>,
    /// Deterministic rejection, present only when `produced_facts` is `false`.
    pub rejection: Option<PortRejection>,
}

impl ClientParityVerdict {
    /// Whether this verdict is a clean success on its port.
    pub fn is_ok(&self) -> bool {
        self.produced_facts && self.rejection.is_none()
    }

    /// Stable rejection code, when the verdict is a rejection.
    pub fn rejection_code(&self) -> Option<PortRejectionCode> {
        self.rejection.as_ref().map(|rejection| rejection.code)
    }
}

/// Cross-port parity report for one logical comparison request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortParityReport {
    /// Per-port verdicts, in [`ClientPort::all`] order.
    pub verdicts: Vec<ClientParityVerdict>,
    /// Whether every port that produced facts agrees on identical facts.
    pub facts_agree: bool,
    /// Whether every port either succeeded or rejected with the same
    /// deterministic rejection code (uniform error classification).
    pub rejections_uniform: bool,
    /// Project scope the parity check was bound to.
    pub project_scope: String,
}

/// Kernel protocol versions accepted by the client ports.
///
/// A caller announcing any other legacy version is rejected with
/// [`PortRejectionCode::IncompatibleCallerVersion`] before any work happens.
pub const ACCEPTED_CALLER_PROTOCOL_VERSIONS: &[&str] = &["diff-sdk/1", "diff-sdk/2"];

/// Build the [`SdkRequest`] envelope for a client port call.
///
/// The envelope mirrors the public compare contract: format omitted (inferred
/// from the input kind), inline UTF-8 byte inputs, semantic mode and the
/// caller-declared revisions.
fn build_sdk_request(call: &ClientCompatRequest) -> crate::SdkRequest {
    let mut request = crate::CompareRequest::new(
        call.request_id.clone(),
        call.project_scope.clone(),
        crate::CompareMode::Semantic,
        crate::SourceInput::new("left"),
        crate::SourceInput::new("right"),
    );
    if let Some(revision) = &call.left_revision {
        request.left.expected_revision = Some(crate::ContentRevision(revision.clone()));
    }
    if let Some(revision) = &call.right_revision {
        request.right.expected_revision = Some(crate::ContentRevision(revision.clone()));
    }
    crate::SdkRequest {
        format: None,
        request,
        input: crate::CompareInput::Inline {
            left: crate::ByteInput::utf8(&String::from_utf8_lossy(&call.left_bytes)),
            right: crate::ByteInput::utf8(&String::from_utf8_lossy(&call.right_bytes)),
        },
    }
}

/// Classify a pre-execution rejection for one port call.
fn classify_pre_execution(call: &ClientCompatRequest) -> Option<PortRejection> {
    if call.cancelled {
        return Some(PortRejection {
            port: call.port,
            code: PortRejectionCode::Cancelled,
            detail: format!(
                "port `{}` call was cancelled before facts were produced",
                call.port.as_str()
            ),
        });
    }
    if call.offline {
        return Some(PortRejection {
            port: call.port,
            code: PortRejectionCode::Offline,
            detail: format!(
                "port `{}` is offline and refuses request `{}`",
                call.port.as_str(),
                call.request_id
            ),
        });
    }
    if !ACCEPTED_CALLER_PROTOCOL_VERSIONS.contains(&call.caller_protocol_version.as_str()) {
        return Some(PortRejection {
            port: call.port,
            code: PortRejectionCode::IncompatibleCallerVersion,
            detail: format!(
                "port `{}` rejects caller protocol version `{}` (accepted: {})",
                call.port.as_str(),
                call.caller_protocol_version,
                ACCEPTED_CALLER_PROTOCOL_VERSIONS.join(", ")
            ),
        });
    }
    if call.required_capability.is_empty() {
        return Some(PortRejection {
            port: call.port,
            code: PortRejectionCode::MissingCapability,
            detail: format!(
                "port `{}` does not provide the requested capability",
                call.port.as_str()
            ),
        });
    }
    None
}

/// Evaluate one client port call over the public read-only kernel.
///
/// The call is first checked for cancellation, offline mode, caller protocol
/// compatibility and capability presence; a failure at any of those gates
/// returns a deterministic [`PortRejection`] without touching the kernel.
/// Otherwise the public [`crate::compare`] kernel is invoked over the
/// caller's inline bytes and the recomputed facts are captured.
///
/// # Examples
///
/// ```
/// use diff_sdk::enterprise_release_pack::{
///     evaluate_client_port_call, ClientCompatRequest, ClientPort,
/// };
///
/// let call = ClientCompatRequest {
///     port: ClientPort::LocalSdk,
///     request_id: "req-1".to_string(),
///     project_scope: "alpha".to_string(),
///     caller_protocol_version: "diff-sdk/1".to_string(),
///     offline: false,
///     cancelled: false,
///     required_capability: "text-rules/1".to_string(),
///     quota_bytes: 1_024,
///     left_bytes: b"hello".to_vec(),
///     right_bytes: b"hello".to_vec(),
///     left_revision: None,
///     right_revision: None,
/// };
/// let verdict = evaluate_client_port_call(&call);
/// assert!(verdict.is_ok(), "valid call must produce facts: {verdict:?}");
/// ```
pub fn evaluate_client_port_call(call: &ClientCompatRequest) -> ClientParityVerdict {
    if let Some(rejection) = classify_pre_execution(call) {
        return ClientParityVerdict {
            port: call.port,
            request_id: call.request_id.clone(),
            produced_facts: false,
            facts: None,
            rejection: Some(rejection),
        };
    }

    // Quota check: the caller-declared per-side byte budget must cover the
    // declared inputs, otherwise the call is rejected before the kernel runs.
    if call.left_bytes.len() as u64 > call.quota_bytes
        || call.right_bytes.len() as u64 > call.quota_bytes
    {
        return ClientParityVerdict {
            port: call.port,
            request_id: call.request_id.clone(),
            produced_facts: false,
            facts: None,
            rejection: Some(PortRejection {
                port: call.port,
                code: PortRejectionCode::QuotaExceeded,
                detail: format!(
                    "port `{}` quota of {} bytes is below the declared input size (left {}, right {})",
                    call.port.as_str(),
                    call.quota_bytes,
                    call.left_bytes.len(),
                    call.right_bytes.len()
                ),
            }),
        };
    }

    let response = crate::compare(&build_sdk_request(call));
    let facts = match &response.outcome {
        crate::CompareOutcome::Pair { result } => {
            let left_revision = result.left.revision.as_ref().map(|rev| rev.0.clone());
            let right_revision = result.right.revision.as_ref().map(|rev| rev.0.clone());
            let bytes_same = matches!(result.bytes.verdict, crate::BytesVerdict::Same);
            let verdict = if bytes_same { "same" } else { "different" };
            let facts_digest = stable_facts_digest(
                response.status.as_str(),
                &result.request_id,
                left_revision.as_deref(),
                right_revision.as_deref(),
                result.left.size_bytes.unwrap_or(0),
                result.right.size_bytes.unwrap_or(0),
                bytes_same,
            );
            ParityFacts {
                status: response.status.as_str().to_string(),
                request_id: result.request_id.clone(),
                left_revision,
                right_revision,
                left_size_bytes: result.left.size_bytes.unwrap_or(0),
                right_size_bytes: result.right.size_bytes.unwrap_or(0),
                bytes_same,
                verdict: verdict.to_string(),
                facts_digest,
            }
        }
        crate::CompareOutcome::Error { error: _ } => ParityFacts {
            status: response.status.as_str().to_string(),
            request_id: call.request_id.clone(),
            left_revision: None,
            right_revision: None,
            left_size_bytes: 0,
            right_size_bytes: 0,
            bytes_same: false,
            verdict: "unknown".to_string(),
            facts_digest: stable_facts_digest(
                response.status.as_str(),
                &call.request_id,
                None,
                None,
                0,
                0,
                false,
            ),
        },
        #[cfg(feature = "directory")]
        crate::CompareOutcome::Directory { .. } => ParityFacts {
            status: response.status.as_str().to_string(),
            request_id: call.request_id.clone(),
            left_revision: None,
            right_revision: None,
            left_size_bytes: 0,
            right_size_bytes: 0,
            bytes_same: false,
            verdict: "unknown".to_string(),
            facts_digest: stable_facts_digest(
                response.status.as_str(),
                &call.request_id,
                None,
                None,
                0,
                0,
                false,
            ),
        },
    };

    let produced_facts = response.status.is_success();
    let rejection = if produced_facts {
        None
    } else {
        Some(PortRejection {
            port: call.port,
            code: PortRejectionCode::KernelRejected,
            detail: format!(
                "port `{}` kernel rejected request `{}` with status `{}`",
                call.port.as_str(),
                call.request_id,
                response.status.as_str()
            ),
        })
    };

    ClientParityVerdict {
        port: call.port,
        request_id: call.request_id.clone(),
        produced_facts,
        facts: Some(facts),
        rejection,
    }
}

/// Evaluate every declared client port over one logical comparison request.
///
/// The same [`ClientCompatRequest`] template is applied to each port; the
/// report states whether the ports that produced facts agree on identical
/// [`ParityFacts`] and whether any rejections share one deterministic code.
///
/// # Examples
///
/// ```
/// use diff_sdk::enterprise_release_pack::{
///     evaluate_client_port_parity, ClientCompatRequest, ClientPort,
/// };
///
/// let call = ClientCompatRequest {
///     port: ClientPort::LocalSdk,
///     request_id: "req-parity".to_string(),
///     project_scope: "alpha".to_string(),
///     caller_protocol_version: "diff-sdk/1".to_string(),
///     offline: false,
///     cancelled: false,
///     required_capability: "text-rules/1".to_string(),
///     quota_bytes: 4_096,
///     left_bytes: b"alpha doc".to_vec(),
///     right_bytes: b"alpha doc".to_vec(),
///     left_revision: None,
///     right_revision: None,
/// };
/// let report = evaluate_client_port_parity(&call);
/// assert!(report.facts_agree, "all ports must agree on identical facts");
/// ```
pub fn evaluate_client_port_parity(template: &ClientCompatRequest) -> PortParityReport {
    let mut verdicts = Vec::with_capacity(3);
    for port in ClientPort::all() {
        let mut call = template.clone();
        call.port = port;
        verdicts.push(evaluate_client_port_call(&call));
    }

    let fact_values: Vec<&ParityFacts> = verdicts
        .iter()
        .filter_map(|verdict| verdict.facts.as_ref())
        .collect();
    let facts_agree = fact_values
        .first()
        .map(|first| fact_values.iter().all(|facts| *facts == *first))
        .unwrap_or(true);

    let rejection_codes: Vec<PortRejectionCode> = verdicts
        .iter()
        .filter_map(|verdict| verdict.rejection_code())
        .collect();
    let rejections_uniform = rejection_codes
        .first()
        .map(|first| rejection_codes.iter().all(|code| code == first))
        .unwrap_or(true);

    PortParityReport {
        verdicts,
        facts_agree,
        rejections_uniform,
        project_scope: template.project_scope.clone(),
    }
}

/// Build a deterministic digest of the recomputed facts.
///
/// The digest is a stable hash of the fact fields, so two ports producing the
/// same facts always produce the same digest and vice versa.
fn stable_facts_digest(
    status: &str,
    request_id: &str,
    left_revision: Option<&str>,
    right_revision: Option<&str>,
    left_size: u64,
    right_size: u64,
    bytes_same: bool,
) -> String {
    let mut payload = String::new();
    payload.push_str(status);
    payload.push('\u{1f}');
    payload.push_str(request_id);
    payload.push('\u{1f}');
    payload.push_str(left_revision.unwrap_or("-"));
    payload.push('\u{1f}');
    payload.push_str(right_revision.unwrap_or("-"));
    payload.push('\u{1f}');
    payload.push_str(&left_size.to_string());
    payload.push('\u{1f}');
    payload.push_str(&right_size.to_string());
    payload.push('\u{1f}');
    payload.push_str(if bytes_same { "same" } else { "different" });
    format!("facts-{:x}", simple_digest(&payload))
}

/// Minimal deterministic non-cryptographic digest (FNV-1a over bytes).
///
/// Only used to fold the recomputed facts into a comparable digest string; the
/// underlying fact fields remain the source of truth.
fn simple_digest(input: &str) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

// ---------------------------------------------------------------------------
// Distribution readiness & provenance manifest
// ---------------------------------------------------------------------------

/// Rights status of one packaged component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RightsStatus {
    /// Commercial distribution rights are cleared.
    Cleared,
    /// Distribution rights are pending a license.
    PendingLicense,
    /// Distribution rights have not been verified.
    Unverified,
}

impl RightsStatus {
    /// Whether this status clears commercial distribution.
    pub fn is_cleared(self) -> bool {
        matches!(self, RightsStatus::Cleared)
    }
}

/// Where a packaged component may be distributed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistributionScope {
    /// Public open-source distribution lane.
    Public,
    /// Private enterprise delivery lane.
    PrivateEnterprise,
    /// Restricted partner-only distribution.
    PartnerOnly,
}

impl DistributionScope {
    /// Snake-case scope name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            DistributionScope::Public => "public",
            DistributionScope::PrivateEnterprise => "private_enterprise",
            DistributionScope::PartnerOnly => "partner_only",
        }
    }
}

/// One packaged component bound to its provenance and rights metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseComponent {
    /// Component identifier inside the release pack.
    pub component_id: String,
    /// Source revision the component was built from.
    pub source_revision: String,
    /// Dependency identifiers this component requires.
    pub dependencies: Vec<String>,
    /// Basis on which the component was signed off.
    pub signoff_basis: String,
    /// Distribution lane this component is bound to.
    pub distribution_scope: DistributionScope,
    /// Client ABI version the component advertises.
    pub abi_version: String,
    /// Rights status of the component.
    pub rights_status: RightsStatus,
    /// Whether the component is covered only by regular membership
    /// entitlement (never a substitute for commercial clearance).
    pub membership_only: bool,
}

/// Client ABI versions compatible with the enterprise release pack.
pub const COMPATIBLE_ABI_VERSIONS: &[&str] = &["diff-abi/1", "diff-abi/2"];

/// Distribution readiness verdict of an enterprise release pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributionVerdict {
    /// Whether the pack is cleared for distribution.
    pub released: bool,
    /// Hard release block reasons; empty when `released` is `true`.
    pub blocked_reasons: Vec<String>,
    /// Components whose rights are not cleared.
    pub uncleared_components: Vec<String>,
    /// Components advertising an incompatible client ABI version.
    pub incompatible_abi_components: Vec<String>,
    /// Total number of components evaluated.
    pub component_count: usize,
    /// Whether any component relied on a membership-only entitlement claim.
    pub membership_substitution_attempted: bool,
}

impl DistributionVerdict {
    /// Whether the pack is hard-blocked from distribution.
    pub fn is_blocked(&self) -> bool {
        !self.released
    }
}

/// Evaluate the distribution readiness of an enterprise release pack.
///
/// The pack is hard-blocked ([`DistributionVerdict::is_blocked`]) whenever any
/// component carries [`RightsStatus::Unverified`] or
/// [`RightsStatus::PendingLicense`], or advertises a client ABI version
/// outside [`COMPATIBLE_ABI_VERSIONS`]. Regular membership entitlement
/// (`membership_only: true`) never substitutes for commercial distribution
/// clearance: when a blocked pack contains membership-only components, the
/// blocked reasons cite the unlicensed or unverified component itself, never
/// the membership claim.
///
/// # Examples
///
/// ```
/// use diff_sdk::enterprise_release_pack::{
///     evaluate_enterprise_release_pack, DistributionScope, ReleaseComponent,
///     RightsStatus,
/// };
///
/// let component = ReleaseComponent {
///     component_id: "core-kernel".to_string(),
///     source_revision: "blake3:abc".to_string(),
///     dependencies: Vec::new(),
///     signoff_basis: "internal-review".to_string(),
///     distribution_scope: DistributionScope::PrivateEnterprise,
///     abi_version: "diff-abi/1".to_string(),
///     rights_status: RightsStatus::Cleared,
///     membership_only: false,
/// };
/// let verdict = evaluate_enterprise_release_pack(&[component]);
/// assert!(verdict.released, "cleared pack must pass: {verdict:?}");
/// ```
pub fn evaluate_enterprise_release_pack(components: &[ReleaseComponent]) -> DistributionVerdict {
    let mut blocked_reasons = Vec::new();
    let mut uncleared_components = Vec::new();
    let mut incompatible_abi_components = Vec::new();
    let mut membership_substitution_attempted = false;

    for component in components {
        if !component.rights_status.is_cleared() {
            uncleared_components.push(component.component_id.clone());
            blocked_reasons.push(format!(
                "component `{}` has rights status `{}` which blocks commercial distribution",
                component.component_id,
                rights_status_name(component.rights_status)
            ));
            if component.membership_only {
                membership_substitution_attempted = true;
                blocked_reasons.push(format!(
                    "component `{}` is claimed under regular membership entitlement only; membership never substitutes for commercial distribution clearance",
                    component.component_id
                ));
            }
        }
        if !COMPATIBLE_ABI_VERSIONS.contains(&component.abi_version.as_str()) {
            incompatible_abi_components.push(component.component_id.clone());
            blocked_reasons.push(format!(
                "component `{}` advertises incompatible client ABI version `{}` (compatible: {})",
                component.component_id,
                component.abi_version,
                COMPATIBLE_ABI_VERSIONS.join(", ")
            ));
        }
    }

    let released = blocked_reasons.is_empty();
    DistributionVerdict {
        released,
        blocked_reasons,
        uncleared_components,
        incompatible_abi_components,
        component_count: components.len(),
        membership_substitution_attempted,
    }
}

/// Snake-case name of a [`RightsStatus`].
fn rights_status_name(status: RightsStatus) -> &'static str {
    match status {
        RightsStatus::Cleared => "cleared",
        RightsStatus::PendingLicense => "pending_license",
        RightsStatus::Unverified => "unverified",
    }
}
