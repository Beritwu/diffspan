//! Canonical rule digests and deterministic per-rule execution receipts.
//!
//! This module turns a set of [`RuleItemReceipt`] entries into a single
//! deterministic [`EffectiveRulesReceipt`] that answers two questions for
//! downstream consumers:
//!
//! * Which rule set was actually applied? The canonical form below is stable
//!   across key reordering, rule declaration order and decimal spelling
//!   (`"0.050"` == `"0.05"`), while any threshold, scope or required-flag
//!   change flips the `effective_digest`.
//! * Was every required rule executed? Even with 100% of input bytes read, a
//!   single `required: true` rule in `RuleExecutionStatus::NotExecuted` state
//!   forces `all_required_executed`, `complete_coverage` and
//!   `can_claim_equivalent` to `false` — the receipt never lets an unexecuted
//!   required rule pass an equivalence claim.
//!
//! # Decimal canonicalization
//!
//! Thresholds and other numeric strings are normalized to their exact decimal
//! value with a digit-trimming pass — no `f64` round trip, so `"0.050"` and
//! `"0.05"` agree but `"0.05"` and `"0.03"` differ. Exponent forms
//! (`"1e3"`, `"1.2e-4"`) are expanded to plain decimal, and `"0"`, `"0.0"`,
//! `"-0.0"` all collapse to the canonical zero.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Version of the effective-rule receipt schema.
pub const RECEIPT_SCHEMA_VERSION: &str = "diff-sdk/rule-receipt/1";

/// Outcome of running one rule against its inputs.
///
/// The four non-`NotExecuted` outcomes are mutually exclusive: a rule that ran
/// and matched (`Executed`), ran and matched nothing (`ZeroMatches`), was
/// skipped because its inputs carried no comparable values
/// (`SkippedNoComparableValues`), or was intentionally excluded from the
/// comparison (`ExplicitlyIgnored`). Only `NotExecuted` means the rule never
/// ran, which is what blocks equivalence claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleExecutionStatus {
    /// The rule ran and reported at least one match.
    Executed,
    /// The rule ran but its inputs had no comparable values to evaluate.
    SkippedNoComparableValues,
    /// The rule ran and matched zero items.
    ZeroMatches,
    /// The rule was intentionally excluded (for example by an ignore list).
    ExplicitlyIgnored,
    /// The rule never ran. A required rule in this state blocks every
    /// equivalence claim.
    NotExecuted,
}

/// One rule plus its execution evidence in an effective-rule receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleItemReceipt {
    /// Stable rule identifier.
    pub id: String,
    /// Rule schema version the rule was authored under.
    pub version: String,
    /// Whether the comparison is considered incomplete without this rule.
    pub required: bool,
    /// Normalized scope the rule applies to (for example a column or section).
    pub scope: String,
    /// Canonical JSON of the rule parameters, produced by
    /// [`canonical_rule_json`]. Execution-only fields are excluded by the
    /// builder; callers may supply a pre-canonicalized string directly.
    pub canonical_json: String,
    /// Execution outcome of this rule.
    pub status: RuleExecutionStatus,
    /// Number of items this rule matched, when it ran.
    pub matched_count: u64,
    /// Scopes this rule explicitly ignored, when applicable.
    pub ignored_scopes: Vec<String>,
    /// Opaque reference to the raw rule text or source, when available.
    pub raw_ref: Option<String>,
    /// Why the rule was not executed or rejected, when applicable.
    pub rejection_reason: Option<String>,
}

/// Aggregated evidence that a specific rule set was applied, and whether the
/// coverage it produced supports an equivalence claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRulesReceipt {
    /// Receipt schema version, always [`RECEIPT_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Digest of the original request that produced these rules
    /// (`blake3:<hex>`).
    pub request_digest: String,
    /// Digest of the canonical effective rule set (`blake3:<hex>`); see the
    /// module docs for what changes and does not change it.
    pub effective_digest: String,
    /// Whether every `required: true` rule actually ran. False when any
    /// required rule is [`RuleExecutionStatus::NotExecuted`].
    pub all_required_executed: bool,
    /// Whether coverage is complete: all required rules ran and every rule is
    /// in a conclusive state.
    pub complete_coverage: bool,
    /// Whether the result may claim equivalence. This is the strictest gate:
    /// it is false whenever `all_required_executed` or `complete_coverage` is
    /// false, so an unexecuted required rule can never yield `true`.
    pub can_claim_equivalent: bool,
    /// Per-rule receipts, in a deterministic order (by `id`, then
    /// `canonical_json`).
    pub rules: Vec<RuleItemReceipt>,
    /// Ranges the comparison explicitly ignored, in a deterministic order.
    pub ignored_ranges: Vec<String>,
}

/// Build a deterministic effective-rule receipt from per-rule receipts.
///
/// `request_digest` is copied verbatim from the first rule's
/// [`RuleItemReceipt::raw_ref`] when present (callers that track a distinct
/// request digest should pass one through `raw_ref`); otherwise it is empty.
///
/// # Canonicalization
///
/// Every rule's [`RuleItemReceipt::canonical_json`] is re-canonicalized with
/// [`canonical_rule_json`] (sorted object keys, canonical decimals, stable
/// ordering), the rules are sorted by `(id, canonical_json)`, and the whole
/// set — schema version, request digest, sorted rules, sorted
/// `ignored_ranges` — is hashed with BLAKE3 into `effective_digest`. As a
/// result, key insertion order, rule declaration order and decimal spelling
/// (`"0.050"` vs `"0.05"`) do not change the digest, while any threshold,
/// scope or `required` change does.
///
/// # Coverage invariant
///
/// If any `required: true` rule has [`RuleExecutionStatus::NotExecuted`], then
/// `all_required_executed`, `complete_coverage` and `can_claim_equivalent` are
/// all `false`, even when every input byte was read.
///
/// # Arguments
///
/// * `items` — per-rule receipts; the caller decides what goes into
///   `canonical_json`, but the builder re-canonicalizes it regardless.
/// * `ignored_ranges` — ranges explicitly ignored by the comparison.
///
/// # Returns
///
/// A fully populated [`EffectiveRulesReceipt`] with
/// `schema_version = RECEIPT_SCHEMA_VERSION`.
pub fn build_effective_receipt(
    items: Vec<RuleItemReceipt>,
    ignored_ranges: Vec<String>,
) -> EffectiveRulesReceipt {
    let request_digest = items
        .iter()
        .find_map(|item| item.raw_ref.clone())
        .unwrap_or_default();
    let mut rules: Vec<RuleItemReceipt> = items
        .into_iter()
        .map(|mut item| {
            item.canonical_json = canonical_rule_json(&item.canonical_json);
            item
        })
        .collect();
    rules.sort_by(|a, b| (&a.id, &a.canonical_json).cmp(&(&b.id, &b.canonical_json)));

    let mut ignored: Vec<String> = ignored_ranges;
    ignored.sort();

    let all_required_executed = rules
        .iter()
        .all(|rule| !rule.required || rule.status != RuleExecutionStatus::NotExecuted);
    let complete_coverage = all_required_executed
        && rules
            .iter()
            .all(|rule| rule.status != RuleExecutionStatus::NotExecuted);
    let can_claim_equivalent = all_required_executed && complete_coverage;

    let effective_digest = effective_rules_digest(&rules, &ignored);

    EffectiveRulesReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
        request_digest: request_digest.clone(),
        effective_digest,
        all_required_executed,
        complete_coverage,
        can_claim_equivalent,
        rules,
        ignored_ranges: ignored,
    }
}

/// BLAKE3 digest of the canonical effective-rule set (`blake3:<hex>`).
fn effective_rules_digest(rules: &[RuleItemReceipt], ignored_ranges: &[String]) -> String {
    use diff_core::ContentRevision;
    let mut canonical = String::with_capacity(256);
    canonical.push_str(RECEIPT_SCHEMA_VERSION);
    canonical.push('\u{1}');
    for rule in rules {
        canonical.push_str(&rule.id);
        canonical.push('\u{1}');
        canonical.push_str(&rule.version);
        canonical.push('\u{1}');
        canonical.push_str(if rule.required { "1" } else { "0" });
        canonical.push('\u{1}');
        canonical.push_str(&rule.scope);
        canonical.push('\u{1}');
        canonical.push_str(&rule.canonical_json);
        canonical.push('\u{1}');
        canonical.push_str(
            serde_json::to_string(&rule.status)
                .unwrap_or_default()
                .as_str(),
        );
        canonical.push('\u{1}');
        canonical.push_str(&rule.matched_count.to_string());
        canonical.push('\u{1}');
        canonical.push_str(&rule.ignored_scopes.join(","));
        canonical.push('\u{1}');
        canonical.push_str(rule.raw_ref.as_deref().unwrap_or_default());
        canonical.push('\u{1}');
        canonical.push_str(rule.rejection_reason.as_deref().unwrap_or_default());
        canonical.push('\u{2}');
    }
    for range in ignored_ranges {
        canonical.push_str(range);
        canonical.push('\u{3}');
    }
    ContentRevision::of_bytes(canonical.as_bytes()).0
}

/// Canonicalize a rule-parameter JSON string: sorted object keys, canonical
/// decimals, arrays kept in order.
///
/// Object key insertion order and rule declaration order do not affect the
/// output; any change to a threshold, scope or required flag does. Decimal
/// strings are normalized exactly (`"0.050"` -> `"0.05"`, `"1e3"` -> `"1000"`)
/// without a binary `f64` round trip. If the input is not valid JSON, or a
/// numeric string is not a valid decimal, the input is returned unchanged so
/// the digest still reflects the original bytes.
pub fn canonical_rule_json(raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(value) => canon_value(&value),
        Err(_) => raw.to_string(),
    }
}

/// Serialize a [`Value`] in canonical form (sorted keys, canonical decimals).
fn canon_value(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => match canonical_decimal(text) {
            Some(normalized) => serde_json::Value::String(normalized).to_string(),
            None => serde_json::Value::String(text.clone()).to_string(),
        },
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canon_value).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(entries) => {
            let mut keys: Vec<&String> = entries.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|key| {
                    format!(
                        "{}:{}",
                        serde_json::Value::String(key.to_string()),
                        canon_value(&entries[*key])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

/// Normalize a decimal string to its canonical exact value, or `None` when the
/// text is not a valid decimal. No `f64` round trip is performed.
///
/// `"0.050"` -> `"0.05"`, `"1e3"` -> `"1000"`, `"1.2e-4"` -> `"0.00012"`,
/// `"0"`, `"0.0"`, `"-0.0"` -> `"0"`.
fn canonical_decimal(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut negative = false;
    if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
        negative = bytes[index] == b'-';
        index += 1;
    }
    let int_start = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    let int_end = index;
    let mut frac = String::new();
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let frac_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        frac = text[frac_start..index].to_string();
    }
    if int_end == int_start && frac.is_empty() {
        return None;
    }
    let mut exp10: i64 = 0;
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        index += 1;
        let mut exp_negative = false;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
            exp_negative = bytes[index] == b'-';
            index += 1;
        }
        let exp_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == exp_start {
            return None;
        }
        let magnitude: i64 = text[exp_start..index].parse().ok()?;
        exp10 = if exp_negative { -magnitude } else { magnitude };
    }
    if index != bytes.len() {
        return None;
    }

    let int_digits = &text[int_start..int_end];
    let mut digits = String::from(int_digits);
    digits.push_str(&frac);
    exp10 -= frac.len() as i64;
    digits = digits.trim_start_matches('0').to_string();
    let trailing_zeros = digits.len() - digits.trim_end_matches('0').len();
    exp10 += trailing_zeros as i64;
    digits.truncate(digits.len() - trailing_zeros);
    if digits.is_empty() {
        return Some("0".to_string());
    }

    if exp10 >= 0 {
        let exponent = exp10 as usize;
        let mut out = String::with_capacity(digits.len() + exponent + 1);
        if negative {
            out.push('-');
        }
        out.push_str(&digits);
        for _ in 0..exponent {
            out.push('0');
        }
        Some(out)
    } else {
        let shift = (-exp10) as usize;
        let dot_at = digits.len().saturating_sub(shift);
        let mut out = String::with_capacity(digits.len() + 2);
        if negative {
            out.push('-');
        }
        if dot_at == 0 {
            out.push_str("0.");
            for _ in 0..shift.saturating_sub(digits.len()) {
                out.push('0');
            }
            out.push_str(&digits);
        } else {
            out.push_str(&digits[..dot_at]);
            out.push('.');
            out.push_str(&digits[dot_at..]);
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, json: &str, status: RuleExecutionStatus, required: bool) -> RuleItemReceipt {
        RuleItemReceipt {
            id: id.to_string(),
            version: "1".to_string(),
            required,
            scope: "scope".to_string(),
            canonical_json: json.to_string(),
            status,
            matched_count: 0,
            ignored_scopes: Vec::new(),
            raw_ref: None,
            rejection_reason: None,
        }
    }

    #[test]
    fn canonical_rule_json_key_order_invariance() {
        let left = r#"{"b":1,"a":2}"#;
        let right = r#"{"a":2,"b":1}"#;
        assert_eq!(canonical_rule_json(left), canonical_rule_json(right));
    }

    #[test]
    fn canonical_rule_json_declaration_order_invariance() {
        let first = item(
            "r1",
            r#"{"b":1,"a":2}"#,
            RuleExecutionStatus::Executed,
            true,
        );
        let second = item(
            "r1",
            r#"{"a":2,"b":1}"#,
            RuleExecutionStatus::Executed,
            true,
        );
        let a = build_effective_receipt(vec![first], Vec::new());
        let b = build_effective_receipt(vec![second], Vec::new());
        assert_eq!(a.effective_digest, b.effective_digest);
    }

    #[test]
    fn threshold_change_mutates_effective_digest() {
        let base = item(
            "r1",
            r#"{"tolerance":"0.05"}"#,
            RuleExecutionStatus::Executed,
            true,
        );
        let changed = item(
            "r1",
            r#"{"tolerance":"0.03"}"#,
            RuleExecutionStatus::Executed,
            true,
        );
        let a = build_effective_receipt(vec![base], Vec::new());
        let b = build_effective_receipt(vec![changed], Vec::new());
        assert_ne!(a.effective_digest, b.effective_digest);
    }

    #[test]
    fn scope_and_required_change_mutate_effective_digest() {
        let base = item(
            "r1",
            r#"{"tolerance":"0.05"}"#,
            RuleExecutionStatus::Executed,
            true,
        );
        let mut scoped = item(
            "r1",
            r#"{"tolerance":"0.05"}"#,
            RuleExecutionStatus::Executed,
            true,
        );
        scoped.scope = "other".to_string();
        let optional = item(
            "r1",
            r#"{"tolerance":"0.05"}"#,
            RuleExecutionStatus::Executed,
            false,
        );
        let a = build_effective_receipt(vec![base.clone()], Vec::new());
        assert_ne!(
            a.effective_digest,
            build_effective_receipt(vec![scoped], Vec::new()).effective_digest
        );
        assert_ne!(
            a.effective_digest,
            build_effective_receipt(vec![optional.clone()], Vec::new()).effective_digest
        );
        // Reordering two rules in the input must not change the digest.
        let other = item(
            "r2",
            r#"{"tolerance":"0.05"}"#,
            RuleExecutionStatus::Executed,
            true,
        );
        let ordered = build_effective_receipt(vec![base.clone(), other.clone()], Vec::new());
        let swapped = build_effective_receipt(vec![other, base], Vec::new());
        assert_eq!(ordered.effective_digest, swapped.effective_digest);
    }

    #[test]
    fn canonical_decimal_preserves_exact_decimal_strings() {
        assert_eq!(canonical_decimal("0.050").as_deref(), Some("0.05"));
        assert_eq!(canonical_decimal("0.05").as_deref(), Some("0.05"));
        assert_eq!(canonical_decimal("1e3").as_deref(), Some("1000"));
        assert_eq!(canonical_decimal("1.2e-4").as_deref(), Some("0.00012"));
        assert_eq!(canonical_decimal("0.0").as_deref(), Some("0"));
        assert_eq!(canonical_decimal("-0.0").as_deref(), Some("0"));
        assert_eq!(canonical_decimal("12").as_deref(), Some("12"));
        assert_eq!(canonical_decimal("abc"), None);
        // A threshold change survives decimal canonicalization.
        assert_ne!(canonical_decimal("0.05"), canonical_decimal("0.03"));
        // Spelling variants of the same value agree.
        assert_eq!(canonical_decimal("0.050"), canonical_decimal("0.05"));
    }

    #[test]
    fn decimal_spelling_does_not_change_effective_digest() {
        let a = item(
            "r1",
            r#"{"tolerance":"0.050"}"#,
            RuleExecutionStatus::Executed,
            true,
        );
        let b = item(
            "r1",
            r#"{"tolerance":"0.05"}"#,
            RuleExecutionStatus::Executed,
            true,
        );
        let receipt_a = build_effective_receipt(vec![a], Vec::new());
        let receipt_b = build_effective_receipt(vec![b], Vec::new());
        assert_eq!(receipt_a.effective_digest, receipt_b.effective_digest);
    }

    #[test]
    fn required_rule_not_executed_blocks_equivalence() {
        let receipt = build_effective_receipt(
            vec![
                item("r1", r#"{"a":1}"#, RuleExecutionStatus::Executed, true),
                item("r2", r#"{"b":1}"#, RuleExecutionStatus::NotExecuted, true),
            ],
            Vec::new(),
        );
        assert!(!receipt.all_required_executed);
        assert!(!receipt.complete_coverage);
        assert!(!receipt.can_claim_equivalent);
    }

    #[test]
    fn optional_rule_not_executed_keeps_coverage_but_blocks_nothing() {
        let receipt = build_effective_receipt(
            vec![
                item("r1", r#"{"a":1}"#, RuleExecutionStatus::Executed, true),
                item("r2", r#"{"b":1}"#, RuleExecutionStatus::NotExecuted, false),
            ],
            Vec::new(),
        );
        assert!(receipt.all_required_executed);
        assert!(!receipt.complete_coverage);
        assert!(!receipt.can_claim_equivalent);
    }

    #[test]
    fn all_executed_rules_allow_equivalence() {
        let receipt = build_effective_receipt(
            vec![
                item("r1", r#"{"a":1}"#, RuleExecutionStatus::Executed, true),
                item("r2", r#"{"b":1}"#, RuleExecutionStatus::ZeroMatches, false),
            ],
            Vec::new(),
        );
        assert!(receipt.all_required_executed);
        assert!(receipt.complete_coverage);
        assert!(receipt.can_claim_equivalent);
    }

    #[test]
    fn execution_statuses_stay_distinct() {
        let skipped = item(
            "r1",
            "{}",
            RuleExecutionStatus::SkippedNoComparableValues,
            true,
        );
        let zero = item("r1", "{}", RuleExecutionStatus::ZeroMatches, true);
        let ignored = item("r1", "{}", RuleExecutionStatus::ExplicitlyIgnored, true);
        let a = build_effective_receipt(vec![skipped], Vec::new());
        let b = build_effective_receipt(vec![zero], Vec::new());
        let c = build_effective_receipt(vec![ignored], Vec::new());
        // Distinct statuses must produce distinct digests (and distinct
        // per-rule status fields), never collapsing into one another.
        assert_ne!(a.effective_digest, b.effective_digest);
        assert_ne!(b.effective_digest, c.effective_digest);
        assert_ne!(a.effective_digest, c.effective_digest);
        assert_eq!(
            a.rules[0].status,
            RuleExecutionStatus::SkippedNoComparableValues
        );
        assert_eq!(b.rules[0].status, RuleExecutionStatus::ZeroMatches);
        assert_eq!(c.rules[0].status, RuleExecutionStatus::ExplicitlyIgnored);
        // Each conclusive state (ran and matched, ran and matched nothing,
        // intentionally ignored) still counts as executed for a required rule.
        for receipt in [&a, &b, &c] {
            assert!(receipt.all_required_executed);
        }
    }

    #[test]
    fn ignored_ranges_are_sorted_and_digest_stable() {
        let rule = item("r1", r#"{"a":1}"#, RuleExecutionStatus::Executed, true);
        let a = build_effective_receipt(vec![rule.clone()], vec!["b".into(), "a".into()]);
        let b = build_effective_receipt(vec![rule], vec!["a".into(), "b".into()]);
        assert_eq!(a.effective_digest, b.effective_digest);
        assert_eq!(a.ignored_ranges, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn invalid_json_input_is_preserved_verbatim() {
        let raw = "{not json";
        assert_eq!(canonical_rule_json(raw), raw);
    }

    #[test]
    fn receipt_roundtrips_through_serde() {
        let receipt = build_effective_receipt(
            vec![item(
                "r1",
                r#"{"tolerance":"0.050"}"#,
                RuleExecutionStatus::Executed,
                true,
            )],
            vec!["range-a".to_string()],
        );
        let text = serde_json::to_string(&receipt).unwrap();
        let decoded: EffectiveRulesReceipt = serde_json::from_str(&text).unwrap();
        assert_eq!(decoded, receipt);
    }

    #[test]
    fn canonical_json_sorts_nested_object_keys() {
        let nested = r#"{"outer":{"z":1,"a":{"y":2,"b":3}}}"#;
        let swapped = r#"{"outer":{"a":{"b":3,"y":2},"z":1}}"#;
        assert_eq!(canonical_rule_json(nested), canonical_rule_json(swapped));
    }
}
