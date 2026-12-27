//! Versioned rule schema, capability negotiation, and pre-comparison validation.
//!
//! This module owns three *distinct* version spaces that must never be conflated:
//!
//! 1. [`RESULT_SCHEMA_VERSION`] — `diff-engine/1`, the result-contract schema
//!    emitted by the core diff engine (mirrors `diff_core::SCHEMA_VERSION`).
//! 2. [`PROTOCOL_VERSION_V1`] / [`PROTOCOL_VERSION_V2`] — `diff-sdk/1` and
//!    `diff-sdk/2`, the wire/job protocol versions exchanged between SDK
//!    clients and the engine host.
//! 3. [`RULE_SCHEMA_VERSION`] — `diff-rules/1`, the extended comparison rule
//!    schema carried inside protocol requests.
//!
//! The [`negotiate_rules`] function performs the *pre-comparison* gate: it
//! validates every requested rule and checks it against the engine's
//! [`RuleCapabilitySet`] before any comparison work begins. A required rule
//! the engine cannot honor is a hard rejection, never a silent downgrade.

use serde::{Deserialize, Serialize};

/// Result-contract schema version produced by the core diff engine
/// (`diff-engine/1`).
///
/// This describes the shape of diff *results* only. It mirrors
/// `diff_core::SCHEMA_VERSION`; the literal is repeated here so that this
/// module does not need to depend on the core crate for validation purposes.
pub const RESULT_SCHEMA_VERSION: &str = "diff-engine/1";

/// First wire/job protocol version (`diff-sdk/1`).
///
/// Requests on this protocol version may carry legacy options only. They must
/// keep working unchanged against engines that predate extended rules.
pub const PROTOCOL_VERSION_V1: &str = "diff-sdk/1";

/// Second wire/job protocol version (`diff-sdk/2`).
///
/// Requests on this protocol version may carry extended rule declarations
/// validated through this module.
pub const PROTOCOL_VERSION_V2: &str = "diff-sdk/2";

/// Extended comparison rule schema version (`diff-rules/1`).
///
/// This is the version a client declares in the `rule_schema_version` field of
/// a protocol request. Engines advertise which rule schema versions they
/// understand via [`RuleCapabilitySet::supported_versions`].
pub const RULE_SCHEMA_VERSION: &str = "diff-rules/1";

/// Known rule identifier for exact text comparison.
///
/// Mutually exclusive with [`RULE_ID_IGNORE_WHITESPACE`].
pub const RULE_ID_TEXT_EXACT: &str = "text_exact";

/// Known rule identifier for whitespace-insensitive comparison.
///
/// Mutually exclusive with [`RULE_ID_TEXT_EXACT`].
pub const RULE_ID_IGNORE_WHITESPACE: &str = "ignore_whitespace";

/// Known rule identifier for ignoring whole columns.
///
/// Conflicts with any other rule that modifies one of the ignored columns.
pub const RULE_ID_IGNORE_COLUMNS: &str = "ignore_columns";

/// A single extended comparison rule declared by a client.
///
/// Declarations are validated strictly by [`negotiate_rules`] before any
/// comparison starts. Malformed, conflicting, or unsupported declarations are
/// rejected up front with explicit diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleDeclaration {
    /// Stable rule identifier (e.g. `text_exact`, `ignore_whitespace`,
    /// `ignore_columns`). Unknown identifiers cannot be applied by any engine.
    pub id: String,
    /// Rule schema version this declaration is written against
    /// (currently [`RULE_SCHEMA_VERSION`]).
    pub version: String,
    /// If `true`, the comparison MUST NOT run unless the engine honors this
    /// rule; negotiation rejects instead of silently dropping it. If `false`,
    /// an unsupported rule is ignored (with a diagnostic) instead.
    pub required: bool,
    /// Scope the rule applies to (e.g. a column or document path). Must be a
    /// non-empty, concrete identifier; wildcards such as `*..*` are invalid.
    pub scope: String,
    /// Rule parameters. Free-form JSON, but numerically validated: negative
    /// values (e.g. negative tolerances) are rejected.
    pub params: serde_json::Value,
}

/// The set of extended-rule capabilities an engine advertises.
///
/// Produced by the engine host and consumed by [`negotiate_rules`] to decide
/// whether a client's rule declarations can be honored.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuleCapabilitySet {
    /// Rule schema versions the engine understands (e.g.
    /// `["diff-rules/1"]`).
    pub supported_versions: Vec<String>,
    /// Rule identifiers the engine can apply (e.g. `["text_exact",
    /// "ignore_whitespace"]`).
    pub supported_rule_ids: Vec<String>,
    /// `true` if the engine still serves legacy `diff-sdk/1` requests that
    /// carry no rule declarations.
    pub legacy_compatible: bool,
}

/// Outcome mode of a rule negotiation.
///
/// Exactly one mode is produced per negotiation. `Rejected` always means the
/// comparison must not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NegotiationMode {
    /// Legacy client on the legacy default path: no rule declarations, no
    /// extended schema version. Existing `diff-sdk/1` requests continue to
    /// work unchanged.
    LegacyDefault,
    /// Extended negotiation under a recognized rule schema version with all
    /// rules honored or optionally ignorable.
    ExtendedV1,
    /// Negotiation failed; the comparison must not run.
    Rejected,
}

/// The result of [`negotiate_rules`].
///
/// `accepted: false` is terminal: callers MUST abort before comparison and
/// surface [`NegotiationResult::rejected_reasons`] to the client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NegotiationResult {
    /// `true` only if the comparison may proceed under the resolved mode.
    pub accepted: bool,
    /// Which path was taken. `Rejected` implies `accepted == false`.
    pub mode: NegotiationMode,
    /// Human-readable diagnostics explaining every rejection, unsupported
    /// optional rule, or validation failure. Empty when nothing was rejected.
    pub rejected_reasons: Vec<String>,
    /// Rule identifiers that will actually be applied, in declaration order.
    /// Empty on rejection or the legacy default path.
    pub applied_rule_ids: Vec<String>,
}

impl RuleDeclaration {
    /// Builds a rule declaration with default (non-required) semantics.
    ///
    /// * `id` — rule identifier.
    /// * `scope` — concrete scope identifier.
    /// * `params` — rule parameters.
    ///
    /// The declaration is stamped with [`RULE_SCHEMA_VERSION`].
    #[must_use]
    pub fn new(id: &str, scope: &str, params: serde_json::Value) -> Self {
        Self {
            id: id.to_string(),
            version: RULE_SCHEMA_VERSION.to_string(),
            required: false,
            scope: scope.to_string(),
            params,
        }
    }

    /// Marks this declaration as required: negotiation rejects rather than
    /// ignoring it if the engine cannot honor the rule.
    #[must_use]
    pub fn required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }
}

/// Validates one rule declaration and, when it passes, records its identifier
/// Validates one rule declaration, routing diagnostics to `rejected` (fatal)
/// or `notes` (non-fatal, e.g. an ignored optional rule).
///
/// Fatal conditions: empty rule id, wrong declaration version, invalid scope
/// (`""` or wildcard `*..*`), negative numeric parameters, self-conflicting
/// parameters (`type` + `value_type`), and an unsupported rule id on a
/// `required: true` declaration. Non-fatal: an unsupported id on an *optional*
/// declaration is ignored with a diagnostic and negotiation continues.
///
/// Rules that survive every fatal check are appended to `applied`; rules
/// skipped only because they are unsupported optional rules are omitted.
fn validate_declaration(
    rule: &RuleDeclaration,
    index: usize,
    engine_caps: &RuleCapabilitySet,
    rejected: &mut Vec<String>,
    notes: &mut Vec<String>,
    applied: &mut Vec<String>,
) {
    let mut fatal = false;
    let mut skipped_optional = false;

    if rule.id.trim().is_empty() {
        rejected.push(format!("rule[{index}]: rule id must not be empty"));
        fatal = true;
    }

    if rule.version.trim() != RULE_SCHEMA_VERSION {
        rejected.push(format!(
            "rule[{index}] '{}': unsupported declaration version '{}' (expected '{}')",
            rule.id, rule.version, RULE_SCHEMA_VERSION
        ));
        fatal = true;
    }

    let scope = rule.scope.trim();
    if scope.is_empty() || scope == "*..*" {
        rejected.push(format!(
            "rule[{index}] '{}': invalid scope {:?}; scope must be a concrete non-empty identifier without wildcard ranges",
            rule.id, rule.scope
        ));
        fatal = true;
    }

    if !engine_caps
        .supported_rule_ids
        .iter()
        .any(|id| id == &rule.id)
    {
        let diagnostic = format!(
            "rule[{index}] '{}': engine does not support this rule id (supported: {})",
            rule.id,
            if engine_caps.supported_rule_ids.is_empty() {
                "<none>".to_string()
            } else {
                engine_caps.supported_rule_ids.join(", ")
            }
        );
        if rule.required {
            rejected.push(diagnostic);
            fatal = true;
        } else {
            notes.push(diagnostic);
            skipped_optional = true;
        }
    }

    if let Some((path, value)) =
        find_negative_number(&rule.params, &format!("rule[{index}].params"))
    {
        rejected.push(format!(
            "rule[{index}] '{}': negative numeric parameter at {path}: {value}",
            rule.id
        ));
        fatal = true;
    }

    if let Some(conflict) = self_conflict(rule) {
        rejected.push(format!("rule[{index}] '{}': {conflict}", rule.id));
        fatal = true;
    }

    if fatal {
        if rule.required {
            rejected.push(format!(
                "rule[{index}] '{}': required rule cannot be honored",
                rule.id
            ));
        }
        return;
    }

    if skipped_optional {
        return;
    }

    applied.push(rule.id.clone());
}

/// Detects mutually exclusive parameter keys inside a single declaration.
fn self_conflict(rule: &RuleDeclaration) -> Option<String> {
    let params = rule.params.as_object()?;
    if params.contains_key("type") && params.contains_key("value_type") {
        return Some(
            "params contain both 'type' and 'value_type'; these keys are mutually exclusive"
                .to_string(),
        );
    }
    None
}

/// Recursively scans a JSON value for negative numbers.
///
/// Returns the first offending `(path, value)` pair, if any.
fn find_negative_number(value: &serde_json::Value, path: &str) -> Option<(String, String)> {
    match value {
        serde_json::Value::Number(n) => {
            if n.as_f64().is_some_and(|f| f < 0.0) {
                Some((path.to_string(), n.to_string()))
            } else {
                None
            }
        }
        serde_json::Value::Array(items) => items
            .iter()
            .enumerate()
            .find_map(|(i, item)| find_negative_number(item, &format!("{path}[{i}]"))),
        serde_json::Value::Object(map) => map
            .iter()
            .find_map(|(k, v)| find_negative_number(v, &format!("{path}.{k}"))),
        _ => None,
    }
}

/// Detects cross-declaration conflicts within the requested rule set.
///
/// Pushes a diagnostic reason for every detected conflict into `rejected`;
/// each conflict is fatal regardless of the `required` flags of the involved
/// rules.
fn cross_conflicts(rules: &[RuleDeclaration], rejected: &mut Vec<String>) {
    if rules.iter().any(|r| {
        r.id == RULE_ID_TEXT_EXACT
            && rules
                .iter()
                .any(|o| o.id == RULE_ID_IGNORE_WHITESPACE && o.scope.trim() == r.scope.trim())
    }) {
        rejected.push(format!(
            "rule conflict: '{RULE_ID_TEXT_EXACT}' and '{RULE_ID_IGNORE_WHITESPACE}' are mutually exclusive"
        ));
    }

    let ignored_columns: Vec<String> = rules
        .iter()
        .filter(|r| r.id == RULE_ID_IGNORE_COLUMNS)
        .flat_map(|r| r.params.get("columns"))
        .filter_map(|v| v.as_array())
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();

    if !ignored_columns.is_empty() {
        for rule in rules.iter().filter(|r| r.id != RULE_ID_IGNORE_COLUMNS) {
            if let Some(column) = rule.params.get("column").and_then(|v| v.as_str()) {
                if ignored_columns.iter().any(|c| c == column) {
                    rejected.push(format!(
                        "rule conflict: rule '{}' modifies column '{column}' which is ignored by '{RULE_ID_IGNORE_COLUMNS}'",
                        rule.id
                    ));
                }
            }
        }
    }
}

/// Negotiates rule declarations against the engine's capabilities *before*
/// any comparison runs.
///
/// # Behavior
///
/// * **Legacy request** (`rule_schema_version == None` and `rules` empty):
///   accepted with [`NegotiationMode::LegacyDefault`] when the engine is
///   [`RuleCapabilitySet::legacy_compatible`], so existing `diff-sdk/1`
///   requests continue to work unchanged.
/// * **Version gate**: a declared rule schema version the engine does not list
///   in [`RuleCapabilitySet::supported_versions`] is rejected.
/// * **Required rules**: a `required: true` rule the engine cannot honor
///   (unknown/unsupported id, invalid declaration, or a detected conflict)
///   rejects the whole negotiation with an explicit diagnostic. Required rules
///   are never silently dropped and never applied on a non-capable engine.
/// * **Optional rules**: an unsupported optional rule is ignored with a
///   diagnostic and omitted from [`NegotiationResult::applied_rule_ids`].
/// * **Strict validation**: typos/unknown ids, invalid scopes (`""` or
///   `*..*`), negative numeric tolerances, and mutually exclusive rules
///   (`text_exact` + `ignore_whitespace`, dual `type` + `value_type`,
///   `ignore_columns` + a rule modifying the same `column`) all fail with
///   diagnostics before comparison.
///
/// `rule_schema_version` and `rules` are pure inputs; this function mutates
/// nothing and never triggers engine work.
pub fn negotiate_rules(
    rule_schema_version: Option<&str>,
    rules: &[RuleDeclaration],
    engine_caps: &RuleCapabilitySet,
) -> NegotiationResult {
    let legacy_request = rule_schema_version.is_none() && rules.is_empty();

    if legacy_request {
        if engine_caps.legacy_compatible {
            return NegotiationResult {
                accepted: true,
                mode: NegotiationMode::LegacyDefault,
                rejected_reasons: Vec::new(),
                applied_rule_ids: Vec::new(),
            };
        }
        return NegotiationResult {
            accepted: false,
            mode: NegotiationMode::Rejected,
            rejected_reasons: vec![
                "legacy request rejected: engine no longer accepts diff-sdk/1 legacy default requests (legacy_compatible = false)".to_string(),
            ],
            applied_rule_ids: Vec::new(),
        };
    }

    let mut rejected: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    if let Some(version) = rule_schema_version {
        if !engine_caps.supported_versions.iter().any(|v| v == version) {
            rejected.push(format!(
                "rule schema version '{version}' is not supported by the engine (supported: {})",
                if engine_caps.supported_versions.is_empty() {
                    "<none>".to_string()
                } else {
                    engine_caps.supported_versions.join(", ")
                }
            ));
        }
    } else {
        rejected.push(
            "rule declarations were provided without a rule_schema_version; a version is required"
                .to_string(),
        );
    }

    cross_conflicts(rules, &mut rejected);

    let mut applied: Vec<String> = Vec::new();
    for (index, rule) in rules.iter().enumerate() {
        validate_declaration(
            rule,
            index,
            engine_caps,
            &mut rejected,
            &mut notes,
            &mut applied,
        );
    }

    if rejected.is_empty() {
        NegotiationResult {
            accepted: true,
            mode: NegotiationMode::ExtendedV1,
            rejected_reasons: notes,
            applied_rule_ids: applied,
        }
    } else {
        let mut all = std::mem::take(&mut notes);
        all.append(&mut rejected);
        NegotiationResult {
            accepted: false,
            mode: NegotiationMode::Rejected,
            rejected_reasons: all,
            applied_rule_ids: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn legacy_engine_caps() -> RuleCapabilitySet {
        RuleCapabilitySet {
            supported_versions: Vec::new(),
            supported_rule_ids: Vec::new(),
            legacy_compatible: true,
        }
    }

    fn v1_engine_caps() -> RuleCapabilitySet {
        RuleCapabilitySet {
            supported_versions: vec![RULE_SCHEMA_VERSION.to_string()],
            supported_rule_ids: vec![
                RULE_ID_TEXT_EXACT.to_string(),
                RULE_ID_IGNORE_WHITESPACE.to_string(),
                RULE_ID_IGNORE_COLUMNS.to_string(),
                "column_value_type".to_string(),
            ],
            legacy_compatible: true,
        }
    }

    fn declaration(
        id: &str,
        scope: &str,
        params: serde_json::Value,
        required: bool,
    ) -> RuleDeclaration {
        RuleDeclaration::new(id, scope, params).required(required)
    }

    // ------------------------------------------------------------------
    // Version separation
    // ------------------------------------------------------------------

    #[test]
    fn versions_are_distinct_and_stable() {
        assert_eq!(RESULT_SCHEMA_VERSION, "diff-engine/1");
        assert_eq!(PROTOCOL_VERSION_V1, "diff-sdk/1");
        assert_eq!(PROTOCOL_VERSION_V2, "diff-sdk/2");
        assert_eq!(RULE_SCHEMA_VERSION, "diff-rules/1");
        // None of the three version spaces may share a string.
        let all = [
            RESULT_SCHEMA_VERSION,
            PROTOCOL_VERSION_V1,
            PROTOCOL_VERSION_V2,
            RULE_SCHEMA_VERSION,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b, "version spaces must stay distinct");
            }
        }
    }

    // ------------------------------------------------------------------
    // Combination 1: legacy client, legacy engine
    // ------------------------------------------------------------------

    #[test]
    fn legacy_client_legacy_engine_is_legacy_default() {
        let result = negotiate_rules(None, &[], &legacy_engine_caps());
        assert!(result.accepted);
        assert_eq!(result.mode, NegotiationMode::LegacyDefault);
        assert!(result.rejected_reasons.is_empty());
        assert!(result.applied_rule_ids.is_empty());
    }

    // ------------------------------------------------------------------
    // Combination 2: legacy client, v1 engine
    // ------------------------------------------------------------------

    #[test]
    fn legacy_client_v1_engine_is_legacy_default() {
        let result = negotiate_rules(None, &[], &v1_engine_caps());
        assert!(result.accepted);
        assert_eq!(result.mode, NegotiationMode::LegacyDefault);
        assert!(result.rejected_reasons.is_empty());
        assert!(result.applied_rule_ids.is_empty());
    }

    #[test]
    fn legacy_client_engine_without_legacy_support_is_rejected() {
        let mut caps = legacy_engine_caps();
        caps.legacy_compatible = false;
        let result = negotiate_rules(None, &[], &caps);
        assert!(!result.accepted);
        assert_eq!(result.mode, NegotiationMode::Rejected);
        assert!(!result.rejected_reasons.is_empty());
    }

    // ------------------------------------------------------------------
    // Combination 3: v1 client with optional/supported rules, v1 engine
    // ------------------------------------------------------------------

    #[test]
    fn v1_client_supported_optional_rules_accepted() {
        let rules = vec![
            declaration(RULE_ID_IGNORE_WHITESPACE, "doc/main", json!({}), false),
            declaration(
                RULE_ID_TEXT_EXACT,
                "doc/header",
                json!({ "tolerance": 0.0 }),
                false,
            ),
        ];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(result.accepted);
        assert_eq!(result.mode, NegotiationMode::ExtendedV1);
        assert!(result.rejected_reasons.is_empty());
        assert_eq!(
            result.applied_rule_ids,
            vec![
                RULE_ID_IGNORE_WHITESPACE.to_string(),
                RULE_ID_TEXT_EXACT.to_string()
            ]
        );
    }

    #[test]
    fn v1_client_unsupported_optional_rule_is_ignored_with_diagnostic() {
        let rules = vec![declaration(
            "some_future_rule",
            "doc/main",
            json!({}),
            false,
        )];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        // Optional unknown rule: ignored, not fatal.
        assert!(result.accepted);
        assert_eq!(result.mode, NegotiationMode::ExtendedV1);
        assert!(result.applied_rule_ids.is_empty());
        assert!(!result.rejected_reasons.is_empty());
    }

    // ------------------------------------------------------------------
    // Combination 4: v1 client with required rule, legacy engine
    // ------------------------------------------------------------------

    #[test]
    fn v1_client_required_rule_legacy_engine_rejected_before_compare() {
        let rules = vec![declaration(
            RULE_ID_TEXT_EXACT,
            "doc/header",
            json!({}),
            true,
        )];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &legacy_engine_caps());
        assert!(!result.accepted);
        assert_eq!(result.mode, NegotiationMode::Rejected);
        assert!(result.applied_rule_ids.is_empty());
        let joined = result.rejected_reasons.join("\n");
        assert!(
            joined.contains("diff-rules/1"),
            "must explain missing rule schema version: {joined}"
        );
        assert!(
            joined.contains(RULE_ID_TEXT_EXACT),
            "must name the missing required rule id: {joined}"
        );
    }

    #[test]
    fn v1_client_required_unknown_rule_on_v1_engine_rejected() {
        let rules = vec![declaration("typo_rule_id", "doc/main", json!({}), true)];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(!result.accepted);
        assert_eq!(result.mode, NegotiationMode::Rejected);
        assert!(result.applied_rule_ids.is_empty());
        let joined = result.rejected_reasons.join("\n");
        assert!(
            joined.contains("typo_rule_id"),
            "typo id must be diagnosed: {joined}"
        );
    }

    // ------------------------------------------------------------------
    // Strict validation: versions, scopes, negatives, conflicts
    // ------------------------------------------------------------------

    #[test]
    fn unknown_rule_schema_version_is_rejected() {
        let result = negotiate_rules(Some("diff-rules/99"), &[], &v1_engine_caps());
        assert!(!result.accepted);
        assert_eq!(result.mode, NegotiationMode::Rejected);
        assert!(result.rejected_reasons[0].contains("diff-rules/99"));
    }

    #[test]
    fn rules_without_schema_version_are_rejected() {
        let rules = vec![declaration(
            RULE_ID_TEXT_EXACT,
            "doc/main",
            json!({}),
            false,
        )];
        let result = negotiate_rules(None, &rules, &v1_engine_caps());
        assert!(!result.accepted);
        assert_eq!(result.mode, NegotiationMode::Rejected);
    }

    #[test]
    fn empty_scope_is_rejected() {
        let rules = vec![declaration(RULE_ID_TEXT_EXACT, "", json!({}), false)];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(!result.accepted);
        assert!(result
            .rejected_reasons
            .iter()
            .any(|r| r.contains("invalid scope")));
    }

    #[test]
    fn wildcard_scope_is_rejected() {
        let rules = vec![declaration(RULE_ID_TEXT_EXACT, "*..*", json!({}), false)];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(!result.accepted);
        assert!(result
            .rejected_reasons
            .iter()
            .any(|r| r.contains("invalid scope")));
    }

    #[test]
    fn negative_tolerance_is_rejected() {
        let rules = vec![declaration(
            RULE_ID_TEXT_EXACT,
            "doc/main",
            json!({ "tolerance": -0.5 }),
            false,
        )];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(!result.accepted);
        assert!(result
            .rejected_reasons
            .iter()
            .any(|r| r.contains("negative numeric parameter")));
        assert!(result
            .rejected_reasons
            .iter()
            .any(|r| r.contains("tolerance")));
    }

    #[test]
    fn negative_nested_tolerance_is_rejected_with_path() {
        let rules = vec![declaration(
            "column_value_type",
            "doc/main",
            json!({ "columns": [{ "name": "a", "tolerance": 1 }, { "name": "b", "tolerance": -2 }] }),
            false,
        )];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(!result.accepted);
        assert!(result
            .rejected_reasons
            .iter()
            .any(|r| r.contains("columns[1].tolerance")));
    }

    #[test]
    fn non_negative_params_pass() {
        let rules = vec![declaration(
            "column_value_type",
            "doc/main",
            json!({ "tolerance": 0, "threshold": 1.5 }),
            false,
        )];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(result.accepted, "reasons: {:?}", result.rejected_reasons);
    }

    #[test]
    fn text_exact_with_ignore_whitespace_conflicts() {
        let rules = vec![
            declaration(RULE_ID_TEXT_EXACT, "doc/main", json!({}), false),
            declaration(RULE_ID_IGNORE_WHITESPACE, "doc/main", json!({}), false),
        ];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(!result.accepted);
        assert_eq!(result.mode, NegotiationMode::Rejected);
        assert!(result
            .rejected_reasons
            .iter()
            .any(|r| r.contains("mutually exclusive")));
    }

    #[test]
    fn dual_type_and_value_type_conflicts() {
        let rules = vec![declaration(
            "column_value_type",
            "doc/main",
            json!({ "type": "string", "value_type": "number" }),
            false,
        )];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(!result.accepted);
        assert!(result
            .rejected_reasons
            .iter()
            .any(|r| r.contains("mutually exclusive")));
    }

    #[test]
    fn ignore_columns_conflicts_with_same_column_rule() {
        let rules = vec![
            declaration(
                RULE_ID_IGNORE_COLUMNS,
                "doc/main",
                json!({ "columns": ["id", "secret"] }),
                false,
            ),
            declaration(
                "column_value_type",
                "doc/main",
                json!({ "column": "secret" }),
                false,
            ),
        ];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(!result.accepted);
        assert!(result
            .rejected_reasons
            .iter()
            .any(|r| r.contains("'secret'") && r.contains("conflict")));
    }

    #[test]
    fn ignore_columns_without_overlap_is_accepted() {
        let rules = vec![
            declaration(
                RULE_ID_IGNORE_COLUMNS,
                "doc/main",
                json!({ "columns": ["id"] }),
                false,
            ),
            declaration(
                "column_value_type",
                "doc/main",
                json!({ "column": "name" }),
                false,
            ),
        ];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(result.accepted, "reasons: {:?}", result.rejected_reasons);
        assert_eq!(result.applied_rule_ids.len(), 2);
    }

    #[test]
    fn empty_rule_id_is_rejected() {
        let rules = vec![declaration("", "doc/main", json!({}), false)];
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &v1_engine_caps());
        assert!(!result.accepted);
        assert!(result
            .rejected_reasons
            .iter()
            .any(|r| r.contains("rule id must not be empty")));
    }

    #[test]
    fn wrong_declaration_version_is_rejected() {
        let mut rule = declaration(RULE_ID_TEXT_EXACT, "doc/main", json!({}), false);
        rule.version = "diff-rules/0".to_string();
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &[rule], &v1_engine_caps());
        assert!(!result.accepted);
        assert!(result
            .rejected_reasons
            .iter()
            .any(|r| r.contains("unsupported declaration version")));
    }

    // ------------------------------------------------------------------
    // Serialization contract
    // ------------------------------------------------------------------

    #[test]
    fn negotiation_types_round_trip_through_json() {
        let declaration = declaration(
            RULE_ID_IGNORE_WHITESPACE,
            "doc/main",
            json!({ "a": 1 }),
            true,
        );
        let caps = v1_engine_caps();

        let decl_json = serde_json::to_string(&declaration).expect("serialize declaration");
        let decl_back: RuleDeclaration =
            serde_json::from_str(&decl_json).expect("deserialize declaration");
        assert_eq!(decl_back, declaration);

        let caps_json = serde_json::to_string(&caps).expect("serialize caps");
        let caps_back: RuleCapabilitySet =
            serde_json::from_str(&caps_json).expect("deserialize caps");
        assert_eq!(caps_back, caps);

        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &[declaration], &caps);
        let res_json = serde_json::to_string(&result).expect("serialize result");
        let res_back: NegotiationResult =
            serde_json::from_str(&res_json).expect("deserialize result");
        assert_eq!(res_back, result);

        for mode in [
            NegotiationMode::LegacyDefault,
            NegotiationMode::ExtendedV1,
            NegotiationMode::Rejected,
        ] {
            let mode_json = serde_json::to_string(&mode).expect("serialize mode");
            let mode_back: NegotiationMode =
                serde_json::from_str(&mode_json).expect("deserialize mode");
            assert_eq!(mode_back, mode);
        }
    }

    // ------------------------------------------------------------------
    // Purity: negotiation must not mutate its inputs
    // ------------------------------------------------------------------

    #[test]
    fn negotiation_does_not_mutate_inputs() {
        let rules = vec![
            declaration(
                RULE_ID_IGNORE_COLUMNS,
                "doc/main",
                json!({ "columns": ["id"] }),
                false,
            ),
            declaration(
                "column_value_type",
                "doc/main",
                json!({ "column": "id" }),
                true,
            ),
        ];
        let caps = v1_engine_caps();
        let result = negotiate_rules(Some(RULE_SCHEMA_VERSION), &rules, &caps);
        assert!(!result.accepted);
        // Inputs untouched: same rules, same capability set.
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].params, json!({ "columns": ["id"] }));
        assert!(rules[1].required);
        assert_eq!(caps, v1_engine_caps());
    }
}
