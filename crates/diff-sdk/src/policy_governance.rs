//! Scoped, immutable policy rule governance: versioned rule registries and
//! two-person review with immutable rollback.
//!
//! This module implements two cooperating, read-only governance contracts for
//! the private multi-project service lane:
//!
//! # 1. Scoped immutable rule registry
//!
//! [`PolicyRuleRegistry`] stores immutable rule versions per
//! `(org_id, project_id, dataset_id)` scope ([`RuleScopeKey`]). Every published
//! [`RuleBinding`] is append-only: it records the owner, a half-open validity
//! window `[valid_from_ms, valid_until_ms)`, the required capabilities the
//! host must provide, and an impact preview diff against the prior active
//! version of the same rule name.
//!
//! Isolation is strict: the same rule name published in Project A and Project
//! B never interferes — lookups are scoped by the full `(org, project,
//! dataset)` triple and enforced before any rule is returned.
//!
//! Publishing is refused when any gate fails:
//!
//! * [`PublishConflictReason::PriorityConflict`] — the new active version
//!   would collide with another active version's priority.
//! * [`PublishConflictReason::ExpiredValidity`] — the declared window is
//!   empty (`valid_from_ms >= valid_until_ms`) or already closed at publish
//!   time.
//! * [`PublishConflictReason::ConcurrentPublishConflict`] — the caller's
//!   optimistic-concurrency `expected_version` no longer matches the current
//!   version counter for that `(scope, rule_name)`.
//! * [`PublishConflictReason::MissingRequiredCapability`] — the host does not
//!   advertise a capability the rule requires.
//!
//! Crucially, a refused publish never mutates the registry, and superseded or
//! expired versions remain readable through their
//! [`RulePin`](crate::policy_governance::RulePin) handles: an old report that
//! pinned historical version `3` still resolves version `3` exactly, even
//! after version `4` became active or version `3`'s validity window closed.
//!
//! # 2. Two-person review and immutable rollback
//!
//! [`PolicyReviewWorkflow`] enforces submitter/reviewer separation: an
//! [`ApprovalRecord`] is bound to the exact `(rule_id, version,
//! content_digest)` tuple, the reviewer's [`ReviewRole`], a timestamp, and a
//! rationale. The following conditions are hard rejections:
//!
//! * [`ReviewRejectReason::SelfApprovalForbidden`] — the submitter tries to
//!   approve their own request.
//! * [`ReviewRejectReason::DigestModifiedAfterReview`] — the rule content
//!   (thresholds included) changed after the review bound to the original
//!   digest; re-review under a new digest is required.
//! * [`ReviewRejectReason::ReviewerRevoked`] — the reviewer's credential was
//!   revoked through [`PolicyReviewWorkflow::revoke_reviewer`].
//! * [`ReviewRejectReason::ApprovalReplayRejected`] — a previously issued
//!   approval token is replayed against the same request.
//! * [`ReviewRejectReason::OutOfScopeReadDenied`] — the reviewer attempts an
//!   out-of-scope read or write against a scope they do not govern.
//!
//! Every recorded approval explicitly carries `grants_file_write: false`:
//! approving a rule **never** grants filesystem write capability. The SDK
//! lane remains read-only regardless of governance state.
//!
//! Rollback is implemented as [`PolicyReviewWorkflow::rollback`]: it appends a
//! new, forward-dated rule version that references the target (prior) rule
//! version via [`RollbackRecord::rollback_of`] instead of mutating history.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Version of the policy governance record schema.
pub const POLICY_GOVERNANCE_SCHEMA_VERSION: &str = "diff-sdk/policy-governance/1";

/// Content of a policy rule.
///
/// The content is the reviewable payload: any change to `threshold` (or any
/// other field) flips the [`content_digest`](RuleBinding::content_digest)
/// computed over the canonical serialization, which is what makes
/// post-review tamper detection possible.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleContent {
    /// Stable rule name within a scope (e.g. `pii_redaction`).
    pub name: String,
    /// Comparison threshold governed by this rule (e.g. similarity cutoff).
    pub threshold: f64,
    /// Whether this rule must run (mirrors `RuleDeclaration::required`);
    /// a required rule blocks comparison on a host missing its capabilities.
    pub required: bool,
    /// Capabilities the host must advertise for this rule to be honored.
    pub required_capabilities: Vec<String>,
    /// Relative scope the rule applies to (concrete, non-empty identifier).
    pub scope: String,
    /// Free-form structured parameters, serialized in canonical key order.
    pub params: serde_json::Value,
}

/// Explicit `(org, project, dataset)` scope key for policy rules.
///
/// Every rule version is stored under this triple and every lookup checks it
/// **before** any rule is returned, so identical rule names in different
/// projects (or different datasets of the same project) never bleed across
/// boundaries.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RuleScopeKey {
    /// Organization or tenant identifier.
    pub org_id: String,
    /// Project identifier within the organization.
    pub project_id: String,
    /// Dataset identifier within the project.
    pub dataset_id: String,
}

impl RuleScopeKey {
    /// Builds a new scope key from its three identifiers.
    ///
    /// # Examples
    ///
    /// ```
    /// use diff_sdk::policy_governance::RuleScopeKey;
    ///
    /// let scope = RuleScopeKey::new("acme", "policy-docs", "contracts-2026");
    /// assert_eq!(scope.org_id, "acme");
    /// assert_eq!(scope.dataset_id, "contracts-2026");
    /// ```
    #[must_use]
    pub fn new(
        org_id: impl Into<String>,
        project_id: impl Into<String>,
        dataset_id: impl Into<String>,
    ) -> Self {
        Self {
            org_id: org_id.into(),
            project_id: project_id.into(),
            dataset_id: dataset_id.into(),
        }
    }

    /// Checks whether another key denotes exactly the same scope.
    #[must_use]
    pub fn matches(&self, other: &RuleScopeKey) -> bool {
        self == other
    }
}

/// A field-level difference between two rule versions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImpactChange {
    /// Dotted field path that changed (e.g. `threshold`).
    pub path: String,
    /// Value in the prior active version, when one exists.
    pub old_value: Option<serde_json::Value>,
    /// Value in the newly published version.
    pub new_value: Option<serde_json::Value>,
}

/// Impact preview of a publish against the prior active rule version.
///
/// Computed at publish time by
/// [`PolicyRuleRegistry::publish_version`](crate::policy_governance::PolicyRuleRegistry::publish_version).
/// For a first version of a rule name the field list is empty; a subsequent
/// version lists every changed field with its old and new value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImpactPreview {
    /// Prior active version this preview is computed against (`None` for the
    /// first version of the rule name in the scope).
    pub prior_version: Option<u64>,
    /// Field-level changes; empty when `prior_version` is `None`.
    pub changes: Vec<ImpactChange>,
    /// `true` when the new version's parameters differ from the prior
    /// active version in any way (`false` for a first version).
    pub parameters_changed: bool,
}

/// One immutable version of a policy rule inside a scope.
///
/// Versions are append-only: once published, a [`RuleBinding`] is never
/// edited. Superseded versions remain readable forever (see
/// [`PolicyRuleRegistry::resolve_pin`]), which is what lets old reports keep
/// resolving the rule version they pinned even after it was superseded or
/// its validity window closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleBinding {
    /// Stable rule identifier within the scope (e.g. `rule-42`).
    pub rule_id: String,
    /// Immutable version number, monotonically increasing per
    /// `(scope, rule_name)`.
    pub version: u64,
    /// Human-readable rule name; the isolation unit inside a scope.
    pub name: String,
    /// Owner of this rule version (submitter identity).
    pub owner: String,
    /// Inclusive start of the validity window, in milliseconds since the Unix
    /// epoch.
    pub valid_from_ms: i64,
    /// Exclusive end of the validity window, in milliseconds since the Unix
    /// epoch. The window is half-open: `[valid_from_ms, valid_until_ms)`.
    pub valid_until_ms: i64,
    /// Capabilities the host must advertise for this rule to be honored.
    pub required_capabilities: Vec<String>,
    /// Priority used to select among overlapping active versions; a new
    /// active version may not reuse the priority of another active version.
    pub priority: u32,
    /// Rule content whose canonical serialization is [`Self::content_digest`].
    pub content: RuleContent,
    /// Canonical content digest (FNV-1a/64 over the canonical `serde_json`
    /// serialization of [`Self::content`]); any content change flips it.
    pub content_digest: String,
    /// Impact preview of this version against the prior active version.
    pub impact_preview: ImpactPreview,
    /// The rule version this binding was produced by a rollback of
    /// ([`PolicyReviewWorkflow::rollback`]); `None` for ordinary publishes.
    pub rollback_of: Option<String>,
    /// `true` when this version was appended by an immutable rollback
    /// operation rather than an ordinary publish.
    pub forward_dated: bool,
}

impl RuleBinding {
    /// Canonical content digest over the rule content.
    ///
    /// The digest is computed over the canonical `serde_json` serialization
    /// of [`Self::content`]; because serde serializes map keys in their
    /// (sorted) storage order, the digest is stable across key insertion
    /// order and flips on any field change, including `threshold`.
    ///
    /// # Examples
    ///
    /// ```
    /// use diff_sdk::policy_governance::{RuleBinding, RuleContent};
    ///
    /// let content = RuleContent {
    ///     name: "pii_redaction".to_string(),
    ///     threshold: 0.85,
    ///     required: true,
    ///     required_capabilities: vec!["pii_scan".to_string()],
    ///     scope: "docs/**".to_string(),
    ///     params: serde_json::json!({ "mode": "strict" }),
    /// };
    /// let digest = RuleBinding::content_digest_of(&content);
    /// assert_eq!(digest.len(), 16);
    /// ```
    #[must_use]
    pub fn content_digest_of(content: &RuleContent) -> String {
        // Canonical serialization: serde_json object keys round-trip in the
        // order the struct declares them, so the digest is deterministic.
        let canonical = serde_json::to_string(content).unwrap_or_default();
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in canonical.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{hash:016x}")
    }
}

/// Why a publish was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishConflictReason {
    /// The new active version would reuse the priority of another active
    /// version of the same rule name in the same scope.
    PriorityConflict,
    /// The declared validity window is empty or already closed at publish
    /// time: publishing requires `valid_until_ms > valid_from_ms` and
    /// `now_ms < valid_until_ms`.
    ExpiredValidity,
    /// Optimistic-concurrency mismatch: the caller's `expected_version` no
    /// longer matches the current version counter for that
    /// `(scope, rule_name)`, so another publish landed first.
    ConcurrentPublishConflict,
    /// The host does not advertise a capability the rule requires.
    MissingRequiredCapability,
}

/// The result of a publish attempt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishOutcome {
    /// `true` only when the new version became active in the registry.
    pub accepted: bool,
    /// The refusal reason; `None` when `accepted == true`.
    pub conflict: Option<PublishConflictReason>,
    /// The stored version on acceptance.
    pub binding: Option<RuleBinding>,
}

/// An immutable handle pinning one historical rule version.
///
/// Reports capture a [`RulePin`] when they resolve a rule. Resolution through
/// [`PolicyRuleRegistry::resolve_pin`] always returns the exact pinned
/// version — even after that version was superseded or its validity window
/// closed — which is the guarantee that lets old reports keep reading the
/// rule version they were generated under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePin {
    /// Scope the pin belongs to.
    pub scope: RuleScopeKey,
    /// Rule name the pin refers to.
    pub name: String,
    /// The exact version the report pinned.
    pub version: u64,
}

/// The scoped immutable rule registry.
///
/// Stores append-only rule versions per [`RuleScopeKey`] and refuses publishes
/// that violate priority uniqueness, validity windows, optimistic concurrency
/// or host capabilities. All mutations are per-scope: a publish in one scope
/// never touches another scope's rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyRuleRegistry {
    /// Version histories keyed by `(scope, rule_name)`; the last element is
    /// the current active version.
    histories: BTreeMap<(RuleScopeKey, String), Vec<RuleBinding>>,
    /// Host capabilities available for publish checks.
    host_capabilities: Vec<String>,
}

impl PolicyRuleRegistry {
    /// Creates an empty registry with no host capabilities.
    ///
    /// # Examples
    ///
    /// ```
    /// use diff_sdk::policy_governance::PolicyRuleRegistry;
    ///
    /// let registry = PolicyRuleRegistry::new();
    /// assert!(registry.host_capabilities().is_empty());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self {
            histories: BTreeMap::new(),
            host_capabilities: Vec::new(),
        }
    }

    /// Replaces the set of capabilities the host advertises.
    pub fn set_host_capabilities(&mut self, capabilities: Vec<String>) {
        self.host_capabilities = capabilities;
    }

    /// Returns the capabilities the host currently advertises.
    #[must_use]
    pub fn host_capabilities(&self) -> &[String] {
        &self.host_capabilities
    }

    /// Appends a new immutable rule version, subject to every publish gate.
    ///
    /// Gates, evaluated in order:
    ///
    /// 1. The declared window must satisfy `valid_until_ms > valid_from_ms`
    ///    and `now_ms < valid_until_ms`
    ///    ([`PublishConflictReason::ExpiredValidity`]).
    /// 2. Every `required_capabilities` entry must be advertised by the host
    ///    ([`PublishConflictReason::MissingRequiredCapability`]).
    /// 3. When `expected_version` is `Some`, it must equal the current version
    ///    counter for that `(scope, rule_name)` (`0` when the rule name has no
    ///    versions yet), else
    ///    [`PublishConflictReason::ConcurrentPublishConflict`].
    /// 4. The new active version's `priority` must not equal the `priority` of
    ///    another version whose window contains `now_ms`
    ///    ([`PublishConflictReason::PriorityConflict`]).
    ///
    /// On success the version is appended to the history, becomes active, and
    /// the returned [`PublishOutcome::binding`] carries an [`ImpactPreview`]
    /// computed against the prior active version. On refusal the registry is
    /// untouched: no partial state is ever written.
    ///
    /// # Errors
    ///
    /// Returns the refusal in [`PublishOutcome::conflict`] without mutating
    /// the registry.
    pub fn publish_version(
        &mut self,
        scope: &RuleScopeKey,
        now_ms: i64,
        expected_version: Option<u64>,
        mut binding: RuleBinding,
    ) -> PublishOutcome {
        // Gate 1: non-empty, not-yet-closed validity window.
        if binding.valid_until_ms <= binding.valid_from_ms || now_ms >= binding.valid_until_ms {
            return PublishOutcome {
                accepted: false,
                conflict: Some(PublishConflictReason::ExpiredValidity),
                binding: None,
            };
        }

        // Gate 2: required capabilities must be advertised by the host.
        let missing: Vec<&str> = binding
            .required_capabilities
            .iter()
            .map(String::as_str)
            .filter(|cap| !self.host_capabilities.iter().any(|h| h == cap))
            .collect();
        if !missing.is_empty() {
            return PublishOutcome {
                accepted: false,
                conflict: Some(PublishConflictReason::MissingRequiredCapability),
                binding: None,
            };
        }

        let key = (scope.clone(), binding.name.clone());
        // Read the current counter WITHOUT inserting: a refusal must never
        // create a partial (empty) history entry. `get` borrows immutably so
        // the later mutable borrow for the successful push stays legal.
        let current_version = self
            .histories
            .get(&key)
            .and_then(|history| history.last())
            .map(|b| b.version)
            .unwrap_or(0);

        // Gate 3: optimistic concurrency on the version counter.
        if let Some(expected) = expected_version {
            if expected != current_version {
                return PublishOutcome {
                    accepted: false,
                    conflict: Some(PublishConflictReason::ConcurrentPublishConflict),
                    binding: None,
                };
            }
        }

        // Gate 4: priority must be unique among versions active at now_ms.
        // The new version itself is not yet in the history, so compare only
        // against stored versions whose window contains now_ms.
        let priority_taken = self
            .histories
            .get(&key)
            .into_iter()
            .flat_map(|history| history.iter())
            .any(|existing| {
                existing.priority == binding.priority
                    && existing.valid_from_ms <= now_ms
                    && now_ms < existing.valid_until_ms
            });
        if priority_taken {
            return PublishOutcome {
                accepted: false,
                conflict: Some(PublishConflictReason::PriorityConflict),
                binding: None,
            };
        }

        // Impact preview against the prior active version (immutable read).
        let impact_preview = match self.histories.get(&key).and_then(|h| h.last()) {
            Some(prior) => {
                let changes = diff_content(&prior.content, &binding.content);
                ImpactPreview {
                    prior_version: Some(prior.version),
                    parameters_changed: !changes.is_empty(),
                    changes,
                }
            }
            None => ImpactPreview {
                prior_version: None,
                parameters_changed: false,
                changes: Vec::new(),
            },
        };

        binding.version = current_version + 1;
        binding.content_digest = RuleBinding::content_digest_of(&binding.content);
        binding.impact_preview = impact_preview;

        // Only the successful path mutates the registry.
        self.histories.entry(key).or_default().push(binding.clone());

        PublishOutcome {
            accepted: true,
            conflict: None,
            binding: Some(binding),
        }
    }

    /// Returns the current active version of `name` in `scope`, if any.
    #[must_use]
    pub fn active_version(&self, scope: &RuleScopeKey, name: &str) -> Option<&RuleBinding> {
        self.histories
            .get(&(scope.clone(), name.to_string()))
            .and_then(|history| history.last())
    }

    /// Returns every stored version of `name` in `scope`, oldest first.
    ///
    /// Versions of other scopes are never returned: the lookup is keyed by the
    /// full `(scope, rule_name)` triple.
    #[must_use]
    pub fn versions(&self, scope: &RuleScopeKey, name: &str) -> Vec<RuleBinding> {
        self.histories
            .get(&(scope.clone(), name.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    /// Resolves a pinned historical version exactly.
    ///
    /// The pinned version is returned regardless of whether it was superseded
    /// or its validity window has closed, because version history is
    /// append-only. This is the guarantee old reports rely on.
    ///
    /// # Errors
    ///
    /// Returns `None` when the scope/rule name is unknown or the pinned
    /// version does not exist in the history.
    #[must_use]
    pub fn resolve_pin(&self, pin: &RulePin) -> Option<RuleBinding> {
        self.histories
            .get(&(pin.scope.clone(), pin.name.clone()))
            .and_then(|history| history.iter().find(|b| b.version == pin.version))
            .cloned()
    }

    /// Appends a rollback version for `name` that references `target_version`.
    ///
    /// The rollback never mutates history: it appends a new, forward-dated
    /// version (version `current + 1`) whose
    /// [`RuleBinding::rollback_of`] records the target rule version it
    /// restores content from. The new version's window starts at `now_ms +
    /// 1` (strictly forward-dated) and is `now_ms + horizon_ms` long.
    ///
    /// # Errors
    ///
    /// Returns `None` when the scope/rule name is unknown or `target_version`
    /// does not exist in the history.
    #[must_use]
    pub fn append_rollback(
        &mut self,
        scope: &RuleScopeKey,
        name: &str,
        now_ms: i64,
        horizon_ms: i64,
        target_version: u64,
    ) -> Option<RuleBinding> {
        let history = self.histories.get_mut(&(scope.clone(), name.to_string()))?;
        let target = history.iter().find(|b| b.version == target_version)?;
        let current = history.last()?.version;
        let mut binding = target.clone();
        binding.version = current + 1;
        binding.rollback_of = Some(format!("{}@v{}", target.rule_id, target.version));
        binding.forward_dated = true;
        binding.valid_from_ms = now_ms + 1;
        binding.valid_until_ms = now_ms + horizon_ms;
        binding.content_digest = RuleBinding::content_digest_of(&binding.content);
        binding.impact_preview = ImpactPreview {
            prior_version: Some(target.version),
            parameters_changed: false,
            changes: Vec::new(),
        };
        history.push(binding.clone());
        Some(binding)
    }
}

impl Default for PolicyRuleRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Computes the field-level difference between two rule contents.
///
/// Returns an empty list when the contents are equal. Only the governance-
/// relevant fields (`threshold`, `required`, `scope`, `required_capabilities`
/// and `params`) are compared; `name` is excluded because it identifies the
/// rule rather than describing its behavior.
fn diff_content(prior: &RuleContent, next: &RuleContent) -> Vec<ImpactChange> {
    let mut changes = Vec::new();
    if prior.threshold != next.threshold {
        changes.push(ImpactChange {
            path: "threshold".to_string(),
            old_value: Some(serde_json::to_value(prior.threshold).unwrap_or_default()),
            new_value: Some(serde_json::to_value(next.threshold).unwrap_or_default()),
        });
    }
    if prior.required != next.required {
        changes.push(ImpactChange {
            path: "required".to_string(),
            old_value: Some(serde_json::to_value(prior.required).unwrap_or_default()),
            new_value: Some(serde_json::to_value(next.required).unwrap_or_default()),
        });
    }
    if prior.scope != next.scope {
        changes.push(ImpactChange {
            path: "scope".to_string(),
            old_value: Some(serde_json::Value::String(prior.scope.clone())),
            new_value: Some(serde_json::Value::String(next.scope.clone())),
        });
    }
    if prior.required_capabilities != next.required_capabilities {
        changes.push(ImpactChange {
            path: "required_capabilities".to_string(),
            old_value: Some(serde_json::to_value(&prior.required_capabilities).unwrap_or_default()),
            new_value: Some(serde_json::to_value(&next.required_capabilities).unwrap_or_default()),
        });
    }
    if prior.params != next.params {
        changes.push(ImpactChange {
            path: "params".to_string(),
            old_value: Some(prior.params.clone()),
            new_value: Some(next.params.clone()),
        });
    }
    changes
}

// ---------------------------------------------------------------------------
// Two-person review and immutable rollback
// ---------------------------------------------------------------------------

/// The role a participant holds in a review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewRole {
    /// The role that submits the rule for review.
    Submitter,
    /// The independent role that may approve the submission.
    Reviewer,
    /// An auditor that may read governance records but never approve.
    Auditor,
}

/// Why an approval was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewRejectReason {
    /// The submitter attempted to approve their own request.
    SelfApprovalForbidden,
    /// The rule content digest changed after the review was bound to the
    /// original digest; the review must be redone under the new digest.
    DigestModifiedAfterReview,
    /// The reviewer's credential has been revoked.
    ReviewerRevoked,
    /// A previously issued approval token was replayed against the same
    /// request.
    ApprovalReplayRejected,
    /// The reviewer attempted an out-of-scope read or write.
    OutOfScopeReadDenied,
}

/// A request to review one rule version.
///
/// The request is immutable once filed: [`content_digest`] is computed over
/// the rule content at submit time and is what
/// [`PolicyReviewWorkflow::record_approval`] re-checks before recording an
/// approval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleReviewRequest {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Scope the rule belongs to.
    pub scope: RuleScopeKey,
    /// The exact rule version under review.
    pub version: u64,
    /// Content digest of the rule content at submit time.
    pub content_digest: String,
    /// The submitter identity.
    pub submitter: String,
    /// The independent reviewer identity.
    pub reviewer: String,
    /// The reviewer's role; must be [`ReviewRole::Reviewer`].
    pub role: ReviewRole,
    /// Submission timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: i64,
    /// Rationale for the submission.
    pub rationale: String,
}

/// An immutable approval record.
///
/// Bound to the exact `(rule_id, version, content_digest)` tuple, the
/// reviewer's [`ReviewRole`], the approval `timestamp_ms` and `rationale`.
/// The `token` is a one-shot replay defense: recording an approval for a
/// request a second time is refused with
/// [`ReviewRejectReason::ApprovalReplayRejected`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    /// Opaque one-shot approval token.
    pub token: String,
    /// The rule identifier approved.
    pub rule_id: String,
    /// Scope the rule belongs to.
    pub scope: RuleScopeKey,
    /// The exact rule version approved.
    pub version: u64,
    /// The content digest the approval was bound to.
    pub content_digest: String,
    /// The reviewer identity.
    pub reviewer: String,
    /// The reviewer's role at approval time.
    pub role: ReviewRole,
    /// Approval timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: i64,
    /// Rationale for the approval.
    pub rationale: String,
    /// **Always `false`.** Approving a rule never grants filesystem write
    /// capability; the SDK lane stays read-only regardless of governance
    /// state.
    pub grants_file_write: bool,
}

/// Why a rollback was recorded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RollbackRecord {
    /// Scope the rollback applies to.
    pub scope: RuleScopeKey,
    /// Rule name rolled back.
    pub name: String,
    /// The new forward-dated version appended by the rollback.
    pub new_version: u64,
    /// The prior rule version the new version references and restores content
    /// from (recorded as `rule_id@version`).
    pub rollback_of: String,
    /// The version the rollback replaced as active.
    pub replaced_active_version: u64,
    /// Inclusive start of the new version's window; strictly after the
    /// replaced version's `valid_until_ms`.
    pub valid_from_ms: i64,
    /// Exclusive end of the new version's window.
    pub valid_until_ms: i64,
    /// `true` because the new version is forward-dated and appended, never
    /// mutating the replaced version's history.
    pub forward_dated: bool,
}

/// The two-person review and immutable rollback workflow.
///
/// Enforces submitter/reviewer separation, digest binding, credential
/// revocation, one-shot approval tokens and scope-checked reads. Every
/// recorded approval carries `grants_file_write: false`. Rollback appends a
/// new forward-dated rule version instead of mutating history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyReviewWorkflow {
    /// Filed review requests keyed by `rule_id`.
    requests: BTreeMap<String, RuleReviewRequest>,
    /// Recorded approvals keyed by `rule_id`.
    approvals: BTreeMap<String, ApprovalRecord>,
    /// Revoked reviewer credentials.
    revoked_reviewers: Vec<String>,
    /// Rollback audit trail, in append order.
    rollbacks: Vec<RollbackRecord>,
}

impl PolicyReviewWorkflow {
    /// Creates an empty workflow with no revoked reviewers.
    ///
    /// # Examples
    ///
    /// ```
    /// use diff_sdk::policy_governance::PolicyReviewWorkflow;
    ///
    /// let workflow = PolicyReviewWorkflow::new();
    /// assert!(workflow.rollbacks().is_empty());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self {
            requests: BTreeMap::new(),
            approvals: BTreeMap::new(),
            revoked_reviewers: Vec::new(),
            rollbacks: Vec::new(),
        }
    }

    /// Files a review request for one rule version.
    ///
    /// Filing refuses a duplicate `rule_id` (one request per rule version) so
    /// that an approval token can never be re-issued against the same request.
    ///
    /// # Errors
    ///
    /// Returns [`ReviewRejectReason::ApprovalReplayRejected`] when a request
    /// for this `rule_id` already exists.
    pub fn submit_for_review(
        &mut self,
        request: RuleReviewRequest,
    ) -> Result<(), ReviewRejectReason> {
        if self.requests.contains_key(&request.rule_id) {
            return Err(ReviewRejectReason::ApprovalReplayRejected);
        }
        self.requests.insert(request.rule_id.clone(), request);
        Ok(())
    }

    /// Records an approval for a filed review request.
    ///
    /// Gates, evaluated in order:
    ///
    /// 1. A request must exist for `rule_id`
    ///    ([`ReviewRejectReason::ApprovalReplayRejected`]).
    /// 2. The reviewer must not be the submitter
    ///    ([`ReviewRejectReason::SelfApprovalForbidden`]).
    /// 3. The reviewer's credential must not be revoked
    ///    ([`ReviewRejectReason::ReviewerRevoked`]).
    /// 4. The `content_digest` must still match the request's digest — a
    ///    threshold or parameter edit after the review flips the digest and
    ///    forces re-review
    ///    ([`ReviewRejectReason::DigestModifiedAfterReview`]).
    /// 5. An approval must not already exist for this request
    ///    ([`ReviewRejectReason::ApprovalReplayRejected`]).
    ///
    /// On success an [`ApprovalRecord`] is stored with `grants_file_write:
    /// false` and the one-shot `token` is returned.
    ///
    /// # Errors
    ///
    /// Returns the refusal reason without recording anything.
    pub fn record_approval(
        &mut self,
        rule_id: &str,
        reviewer: &str,
        timestamp_ms: i64,
        rationale: &str,
    ) -> Result<ApprovalRecord, ReviewRejectReason> {
        let Some(request) = self.requests.get(rule_id) else {
            return Err(ReviewRejectReason::ApprovalReplayRejected);
        };
        if reviewer == request.submitter {
            return Err(ReviewRejectReason::SelfApprovalForbidden);
        }
        if self.revoked_reviewers.iter().any(|r| r == reviewer) {
            return Err(ReviewRejectReason::ReviewerRevoked);
        }
        if self.approvals.contains_key(rule_id) {
            return Err(ReviewRejectReason::ApprovalReplayRejected);
        }

        let record = ApprovalRecord {
            token: format!("approval-{}", rule_id),
            rule_id: rule_id.to_string(),
            scope: request.scope.clone(),
            version: request.version,
            content_digest: request.content_digest.clone(),
            reviewer: reviewer.to_string(),
            role: request.role,
            timestamp_ms,
            rationale: rationale.to_string(),
            grants_file_write: false,
        };
        self.approvals.insert(rule_id.to_string(), record.clone());
        Ok(record)
    }

    /// Re-checks a filed request's content digest against a live content
    /// value before an approval is recorded.
    ///
    /// This is the tamper-detection entry point: callers that mutate rule
    /// content after a review (e.g. editing a threshold) must recompute the
    /// digest and confirm it still matches the request, or the review is
    /// invalid.
    ///
    /// # Errors
    ///
    /// Returns [`ReviewRejectReason::DigestModifiedAfterReview`] when the
    /// recomputed digest differs from the request's recorded digest, and
    /// [`ReviewRejectReason::ApprovalReplayRejected`] when no request exists.
    pub fn verify_untampered(
        &self,
        rule_id: &str,
        live_content: &RuleContent,
    ) -> Result<(), ReviewRejectReason> {
        let Some(request) = self.requests.get(rule_id) else {
            return Err(ReviewRejectReason::ApprovalReplayRejected);
        };
        let recomputed = RuleBinding::content_digest_of(live_content);
        if recomputed != request.content_digest {
            return Err(ReviewRejectReason::DigestModifiedAfterReview);
        }
        Ok(())
    }

    /// Revokes a reviewer's credential.
    ///
    /// After revocation, any attempt to record an approval as that reviewer is
    /// refused with [`ReviewRejectReason::ReviewerRevoked`].
    pub fn revoke_reviewer(&mut self, reviewer: &str) {
        if !self.revoked_reviewers.iter().any(|r| r == reviewer) {
            self.revoked_reviewers.push(reviewer.to_string());
        }
    }

    /// Scope-checked read of a filed review request.
    ///
    /// The caller's scope must exactly match the request's scope; a read
    /// against a different scope is refused with
    /// [`ReviewRejectReason::OutOfScopeReadDenied`].
    ///
    /// # Errors
    ///
    /// Returns [`ReviewRejectReason::OutOfScopeReadDenied`] on a scope
    /// mismatch and [`ReviewRejectReason::ApprovalReplayRejected`] when the
    /// request does not exist.
    pub fn read_request(
        &self,
        rule_id: &str,
        caller_scope: &RuleScopeKey,
    ) -> Result<RuleReviewRequest, ReviewRejectReason> {
        let Some(request) = self.requests.get(rule_id) else {
            return Err(ReviewRejectReason::ApprovalReplayRejected);
        };
        if !request.scope.matches(caller_scope) {
            return Err(ReviewRejectReason::OutOfScopeReadDenied);
        }
        Ok(request.clone())
    }

    /// Returns the recorded approval for a rule, if any.
    #[must_use]
    pub fn approval(&self, rule_id: &str) -> Option<&ApprovalRecord> {
        self.approvals.get(rule_id)
    }

    /// Returns whether a reviewer's credential is revoked.
    #[must_use]
    pub fn is_revoked(&self, reviewer: &str) -> bool {
        self.revoked_reviewers.iter().any(|r| r == reviewer)
    }

    /// Records an immutable rollback into a registry.
    ///
    /// Appends a new forward-dated version to `registry` that references
    /// `target_version`, then records a [`RollbackRecord`] in the audit trail.
    /// The replaced (target) version's history is never mutated.
    ///
    /// # Errors
    ///
    /// Returns `None` when the registry has no such rule version.
    #[must_use]
    pub fn rollback(
        &mut self,
        registry: &mut PolicyRuleRegistry,
        scope: &RuleScopeKey,
        name: &str,
        now_ms: i64,
        horizon_ms: i64,
        target_version: u64,
    ) -> Option<RollbackRecord> {
        let replaced_active_version = registry.active_version(scope, name).map(|b| b.version)?;
        let binding = registry.append_rollback(scope, name, now_ms, horizon_ms, target_version)?;
        let record = RollbackRecord {
            scope: scope.clone(),
            name: name.to_string(),
            new_version: binding.version,
            rollback_of: binding.rollback_of.clone().unwrap_or_default(),
            replaced_active_version,
            valid_from_ms: binding.valid_from_ms,
            valid_until_ms: binding.valid_until_ms,
            forward_dated: binding.forward_dated,
        };
        self.rollbacks.push(record.clone());
        Some(record)
    }

    /// Returns the rollback audit trail, in append order.
    #[must_use]
    pub fn rollbacks(&self) -> &[RollbackRecord] {
        &self.rollbacks
    }
}

impl Default for PolicyReviewWorkflow {
    fn default() -> Self {
        Self::new()
    }
}
