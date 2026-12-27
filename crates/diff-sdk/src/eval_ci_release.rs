//! AI evaluation CI suite integration and pre-release same-revision
//! re-verification ledger.
//!
//! This module exposes two pure, read-only surfaces over existing evaluation
//! and manifest types:
//!
//! * [`evaluate_eval_ci_suite`] runs **only** the caller-selected rule groups,
//!   reusing frozen baseline manifests ([`EvalBaselineManifest`]) and
//!   per-sample metric evidence ([`SampleMetricObservation`]) from the
//!   evaluation lanes. For each selected group it aggregates:
//!   - the per-group status ([`EvalGroupStatus`]),
//!   - exact sample coverage (`expected` / `covered` / `missing` / `added`),
//!   - the required-check list with explicit executed, unexecuted and failed
//!     sets, where an unexecuted required check never passes,
//!   - the metric budget gate report produced by
//!     [`crate::eval_thresholds::evaluate_metrics`].
//!
//!   The four canonical outcomes are reproduced exactly: a cost-only budget
//!   spike blocks the group, a single missing sample blocks the group and
//!   flags coverage as incomplete, a boundary-equal degradation passes, and a
//!   fully passing group passes only when every required check actually
//!   executed.
//!
//! * [`verify_pre_release_revision`] is a pre-release same-revision
//!   re-verification ledger. A [`PreReleaseRevisionBinding`] binds the source
//!   commit, artifact digests, rule digest, evaluation result digest, evidence
//!   digest, covered architectures and report validity window. Comparing a
//!   binding against a previously recorded ledger entry detects repackaged
//!   binaries, rule drift, evaluation/evidence drift and updated candidates;
//!   architecture coverage and report expiry are checked independently.
//!   Identical-revision reruns and manual sign-off are accepted, while
//!   revocation, repackaging, drift, missing architecture coverage and expiry
//!   block the revision. The function performs zero remote side effects and
//!   returns the ledger events a caller may append locally.
//!
//! No internal task, gate or case identifiers appear in this module; group
//! names, check identifiers and artifact names are caller-supplied labels.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::eval_baseline::{validate_manifest, EvalBaselineManifest};
use crate::eval_thresholds::{
    evaluate_metrics, BudgetGateReport, GateVerdict, MetricBudgetDecl, MetricObservation,
    MetricObservationPair, SampleMetricObservation,
};

/// Version of the evaluation CI suite report schema.
pub const EVAL_CI_RELEASE_SCHEMA_VERSION: &str = "diff-sdk/eval-ci-release/1";

/// Version of the pre-release re-verification report schema.
pub const PRE_RELEASE_LEDGER_SCHEMA_VERSION: &str = "diff-sdk/pre-release-ledger/1";

// ---------------------------------------------------------------------------
// AI evaluation CI suite integration
// ---------------------------------------------------------------------------

/// Overall or per-group status of an evaluation CI suite run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalGroupStatus {
    /// Every evaluated requirement passed: all required checks executed and
    /// passed, sample coverage is complete, the frozen manifest is valid and
    /// every metric stayed within budget.
    Passed,
    /// At least one requirement blocked the group. Unexecuted required checks
    /// and incomplete sample coverage always block.
    Blocked,
}

impl EvalGroupStatus {
    /// Snake-case status name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            EvalGroupStatus::Passed => "passed",
            EvalGroupStatus::Blocked => "blocked",
        }
    }

    /// Whether this status is a pass.
    pub fn is_passed(self) -> bool {
        matches!(self, EvalGroupStatus::Passed)
    }
}

/// Machine reason why an evaluation rule group was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalGroupBlockReason {
    /// The caller selected a group that is not declared in the suite registry.
    GroupNotDeclared,
    /// The frozen baseline manifest failed validation or did not cover a
    /// budgeted metric.
    InvalidManifest,
    /// The metric budget gate reported a breach or an invalid metric.
    MetricBudgetBreached,
    /// A required check was never executed (absent or `ran = false`).
    RequiredCheckNotExecuted,
    /// A required check executed but did not pass.
    RequiredCheckFailed,
    /// Expected samples are missing, unpaired, or unexpected samples appeared.
    SampleCoverageIncomplete,
    /// The selected group has an empty expected sample manifest, zero covered
    /// samples, or zero executed metric observation pairs, so there is no
    /// evaluation coverage. This is never a pass.
    InsufficientCoverage,
}

impl EvalGroupBlockReason {
    /// Snake-case reason name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            EvalGroupBlockReason::GroupNotDeclared => "group_not_declared",
            EvalGroupBlockReason::InvalidManifest => "invalid_manifest",
            EvalGroupBlockReason::MetricBudgetBreached => "metric_budget_breached",
            EvalGroupBlockReason::RequiredCheckNotExecuted => "required_check_not_executed",
            EvalGroupBlockReason::RequiredCheckFailed => "required_check_failed",
            EvalGroupBlockReason::SampleCoverageIncomplete => "sample_coverage_incomplete",
            EvalGroupBlockReason::InsufficientCoverage => "insufficient_coverage",
        }
    }
}

/// Execution record of one check reported for a rule group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalCiCheckRecord {
    /// Rule group the check belongs to.
    pub group: String,
    /// Stable check identifier; a caller-supplied label.
    pub check_id: String,
    /// Whether the check was executed.
    pub ran: bool,
    /// Whether the executed check passed (only meaningful when `ran`).
    pub passed: bool,
    /// Optional human-readable execution detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One rule group registered in an evaluation CI suite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalCiRuleGroup {
    /// Caller-assigned stable group name; used for selection and evidence
    /// filtering.
    pub group: String,
    /// Human-readable group label for reports.
    pub label: String,
    /// Frozen baseline manifest supplying expected samples and metric units.
    pub manifest: EvalBaselineManifest,
    /// Per-metric budget declarations evaluated at group level via
    /// [`crate::eval_thresholds::evaluate_metrics`].
    pub budgets: Vec<MetricBudgetDecl>,
    /// Required check identifiers that must be executed for the group to pass.
    pub required_checks: Vec<String>,
}

/// Request for one AI evaluation CI suite run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalCiSuiteRequest {
    /// Caller-selected rule groups to execute. Groups not listed here are never
    /// evaluated and never affect the reported status.
    pub selected_groups: Vec<String>,
    /// Registered rule groups.
    pub groups: Vec<EvalCiRuleGroup>,
    /// Per-sample metric evidence reused from the evaluation lanes.
    pub samples: Vec<SampleMetricObservation>,
    /// Required-check execution records.
    pub checks: Vec<EvalCiCheckRecord>,
}

/// Report of one required check inside a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalCiCheckReport {
    /// Stable check identifier.
    pub check_id: String,
    /// Whether the check was executed.
    pub ran: bool,
    /// Whether the check executed and passed.
    pub passed: bool,
    /// Optional human-readable detail (for example why the check did not run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Reference to one required check of one rule group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RequiredCheckRef {
    /// Rule group the check belongs to.
    pub group: String,
    /// Check identifier.
    pub check_id: String,
}

/// Aggregated result of one selected rule group.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalGroupReport {
    /// Caller-assigned group name.
    pub group: String,
    /// Human-readable group label.
    pub label: String,
    /// Per-group status.
    pub status: EvalGroupStatus,
    /// Machine block reasons; empty when `status` is
    /// [`EvalGroupStatus::Passed`].
    pub blocked_reasons: Vec<EvalGroupBlockReason>,
    /// Human-readable explanations matching `blocked_reasons`.
    pub blocked_details: Vec<String>,
    /// Metric budget gate report, when the group was declared and evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_report: Option<BudgetGateReport>,
    /// Required check identifiers declared for the group, deduplicated in
    /// declaration order.
    pub required_checks: Vec<String>,
    /// Required checks that executed (whether passing or failing).
    pub executed_required_checks: Vec<String>,
    /// Required checks that never executed; never pass.
    pub unexecuted_required_checks: Vec<String>,
    /// Required checks that executed but failed.
    pub failed_required_checks: Vec<String>,
    /// Per-check reports for every required check.
    pub check_reports: Vec<EvalCiCheckReport>,
    /// Expected sample identifiers from the frozen manifest.
    pub expected_sample_ids: Vec<String>,
    /// Number of expected samples with complete baseline and candidate
    /// evidence.
    pub covered_sample_count: usize,
    /// Expected samples lacking complete evidence.
    pub missing_sample_ids: Vec<String>,
    /// Evidence sample identifiers not present in the expected manifest.
    pub added_sample_ids: Vec<String>,
    /// Whether every expected sample is covered and no unexpected sample
    /// appeared.
    pub sample_coverage_complete: bool,
    /// Whether sample coverage is incomplete; mirrors
    /// `!sample_coverage_complete`.
    pub incomplete: bool,
}

/// Report of one AI evaluation CI suite run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalCiSuiteReport {
    /// Schema version, always [`EVAL_CI_RELEASE_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Overall status; [`EvalGroupStatus::Blocked`] when any selected group is
    /// blocked or when no group was selected.
    pub status: EvalGroupStatus,
    /// Suite-level machine block reasons not attached to a single group.
    /// Reports [`EvalGroupBlockReason::InsufficientCoverage`] when no rule
    /// group was selected and therefore nothing was evaluated.
    #[serde(default)]
    pub blocked_reasons: Vec<EvalGroupBlockReason>,
    /// Caller-selected group names that were executed, deduplicated in
    /// selection order.
    pub selected_groups: Vec<String>,
    /// Declared group names that were not selected and therefore never
    /// evaluated.
    pub unselected_groups: Vec<String>,
    /// Per-group reports for the selected groups only, in selection order.
    pub groups: Vec<EvalGroupReport>,
    /// Whether at least one group was evaluated and every evaluated group
    /// passed.
    pub all_selected_passed: bool,
    /// Whether any evaluated group has incomplete sample coverage.
    pub incomplete: bool,
    /// Flattened list of unexecuted required checks across selected groups.
    pub unexecuted_required_checks: Vec<RequiredCheckRef>,
    /// Flattened list of failed required checks across selected groups.
    pub failed_required_checks: Vec<RequiredCheckRef>,
    /// Number of selected groups evaluated.
    pub groups_evaluated: usize,
}

fn push_group_block(
    reasons: &mut Vec<EvalGroupBlockReason>,
    details: &mut Vec<String>,
    reason: EvalGroupBlockReason,
    detail: impl Into<String>,
) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
    details.push(detail.into());
}

fn selected_group_reports(
    request: &EvalCiSuiteRequest,
    group_name: &str,
) -> Option<EvalGroupReport> {
    let group = request.groups.iter().find(|g| g.group == group_name)?;

    let mut blocked_reasons: Vec<EvalGroupBlockReason> = Vec::new();
    let mut blocked_details: Vec<String> = Vec::new();

    // --- Frozen manifest validation ---
    let mut manifest_problems: Vec<String> = Vec::new();
    if let Err(refusal) = validate_manifest(&group.manifest) {
        manifest_problems.push(format!("frozen manifest refused: {}", refusal.message));
    }
    if group.manifest.rule_version.trim().is_empty() {
        manifest_problems.push("frozen manifest rule_version is empty".to_string());
    }
    for decl in &group.budgets {
        if !group
            .manifest
            .metric_units
            .iter()
            .any(|entry| entry.name == decl.name)
        {
            manifest_problems.push(format!(
                "frozen metric manifest does not cover budgeted metric `{}`",
                decl.name
            ));
        }
    }
    if !manifest_problems.is_empty() {
        push_group_block(
            &mut blocked_reasons,
            &mut blocked_details,
            EvalGroupBlockReason::InvalidManifest,
            manifest_problems.join("; "),
        );
    }

    // --- Required checks: unexecuted checks never pass ---
    let mut required_checks: Vec<String> = Vec::new();
    for check_id in &group.required_checks {
        if !required_checks.iter().any(|seen| seen == check_id) {
            required_checks.push(check_id.clone());
        }
    }
    let mut executed_required_checks: Vec<String> = Vec::new();
    let mut unexecuted_required_checks: Vec<String> = Vec::new();
    let mut failed_required_checks: Vec<String> = Vec::new();
    let mut check_reports: Vec<EvalCiCheckReport> = Vec::new();
    for check_id in &required_checks {
        match request
            .checks
            .iter()
            .find(|record| record.group == group_name && &record.check_id == check_id)
        {
            None => {
                unexecuted_required_checks.push(check_id.clone());
                check_reports.push(EvalCiCheckReport {
                    check_id: check_id.clone(),
                    ran: false,
                    passed: false,
                    detail: Some("required check was not executed".to_string()),
                });
            }
            Some(record) => {
                if record.ran {
                    executed_required_checks.push(check_id.clone());
                }
                if !record.ran {
                    unexecuted_required_checks.push(check_id.clone());
                } else if !record.passed {
                    failed_required_checks.push(check_id.clone());
                }
                check_reports.push(EvalCiCheckReport {
                    check_id: check_id.clone(),
                    ran: record.ran,
                    passed: record.ran && record.passed,
                    detail: record.detail.clone(),
                });
            }
        }
    }
    if !unexecuted_required_checks.is_empty() {
        push_group_block(
            &mut blocked_reasons,
            &mut blocked_details,
            EvalGroupBlockReason::RequiredCheckNotExecuted,
            format!(
                "required checks not executed: {}",
                unexecuted_required_checks.join(", ")
            ),
        );
    }
    if !failed_required_checks.is_empty() {
        push_group_block(
            &mut blocked_reasons,
            &mut blocked_details,
            EvalGroupBlockReason::RequiredCheckFailed,
            format!(
                "required checks failed: {}",
                failed_required_checks.join(", ")
            ),
        );
    }

    // --- Sample coverage over the frozen expected sample manifest ---
    let mut expected_sample_ids: Vec<String> = Vec::new();
    for sample_id in &group.manifest.expected_sample_ids {
        if !expected_sample_ids.iter().any(|seen| seen == sample_id) {
            expected_sample_ids.push(sample_id.clone());
        }
    }
    let mut missing_sample_ids: Vec<String> = Vec::new();
    let mut covered_sample_count = 0usize;
    for sample_id in &expected_sample_ids {
        let rows: Vec<&SampleMetricObservation> = request
            .samples
            .iter()
            .filter(|sample| sample.group == group_name && &sample.sample_id == sample_id)
            .collect();
        let complete = !rows.is_empty()
            && rows
                .iter()
                .all(|row| row.baseline.is_some() && row.candidate.is_some());
        if complete {
            covered_sample_count += 1;
        } else {
            missing_sample_ids.push(sample_id.clone());
        }
    }
    let mut added_sample_ids: Vec<String> = request
        .samples
        .iter()
        .filter(|sample| {
            sample.group == group_name
                && !expected_sample_ids
                    .iter()
                    .any(|expected| expected == &sample.sample_id)
        })
        .map(|sample| sample.sample_id.clone())
        .collect();
    added_sample_ids.sort();
    added_sample_ids.dedup();
    let sample_coverage_complete = !expected_sample_ids.is_empty()
        && missing_sample_ids.is_empty()
        && added_sample_ids.is_empty()
        && covered_sample_count == expected_sample_ids.len();
    if !sample_coverage_complete {
        let mut fragments: Vec<String> = Vec::new();
        if !missing_sample_ids.is_empty() {
            fragments.push(format!(
                "missing samples: {}",
                missing_sample_ids.join(", ")
            ));
        }
        if !added_sample_ids.is_empty() {
            fragments.push(format!("added samples: {}", added_sample_ids.join(", ")));
        }
        if fragments.is_empty() {
            fragments.push("expected sample manifest is empty".to_string());
        }
        push_group_block(
            &mut blocked_reasons,
            &mut blocked_details,
            EvalGroupBlockReason::SampleCoverageIncomplete,
            fragments.join("; "),
        );
    }

    // --- Group-level metric budget evaluation reusing the thresholds lane ---
    let mut pairs: Vec<MetricObservationPair> = Vec::new();
    for decl in &group.budgets {
        let baseline_values: Vec<f64> = request
            .samples
            .iter()
            .filter(|sample| sample.group == group_name && sample.metric == decl.name)
            .filter_map(|sample| sample.baseline)
            .collect();
        let candidate_values: Vec<f64> = request
            .samples
            .iter()
            .filter(|sample| sample.group == group_name && sample.metric == decl.name)
            .filter_map(|sample| sample.candidate)
            .collect();
        if baseline_values.is_empty() || candidate_values.is_empty() {
            // Omitting the pair makes `evaluate_metrics` classify the declared
            // metric as Invalid (missing observation), never a pass.
            continue;
        }
        let baseline_mean = baseline_values.iter().sum::<f64>() / baseline_values.len() as f64;
        let candidate_mean = candidate_values.iter().sum::<f64>() / candidate_values.len() as f64;
        pairs.push(MetricObservationPair {
            name: decl.name.clone(),
            baseline: MetricObservation {
                name: decl.name.clone(),
                value: baseline_mean,
                unit: decl.unit,
            },
            candidate: MetricObservation {
                name: decl.name.clone(),
                value: candidate_mean,
                unit: decl.unit,
            },
        });
    }
    // --- Insufficient coverage: zero expected/covered samples or zero
    // executed metric pairs must fail closed, never pass. ---
    let mut insufficient_fragments: Vec<String> = Vec::new();
    if expected_sample_ids.is_empty() {
        insufficient_fragments.push("expected sample manifest is empty".to_string());
    } else if covered_sample_count == 0 {
        insufficient_fragments.push(format!(
            "zero samples covered out of {} expected",
            expected_sample_ids.len()
        ));
    }
    if pairs.is_empty() {
        insufficient_fragments.push("zero metric observation pairs were executed".to_string());
    }
    if !insufficient_fragments.is_empty() {
        push_group_block(
            &mut blocked_reasons,
            &mut blocked_details,
            EvalGroupBlockReason::InsufficientCoverage,
            insufficient_fragments.join("; "),
        );
    }

    let budget_report = evaluate_metrics(&group.budgets, &pairs);
    match budget_report.verdict {
        GateVerdict::Passed => {}
        GateVerdict::InsufficientCoverage => {
            if !blocked_reasons.contains(&EvalGroupBlockReason::InsufficientCoverage) {
                push_group_block(
                    &mut blocked_reasons,
                    &mut blocked_details,
                    EvalGroupBlockReason::InsufficientCoverage,
                    "metric budget gate evaluated zero metrics".to_string(),
                );
            }
        }
        GateVerdict::PassedIncompleteData | GateVerdict::Blocked => {
            push_group_block(
                &mut blocked_reasons,
                &mut blocked_details,
                EvalGroupBlockReason::MetricBudgetBreached,
                format!(
                    "metric budget gate blocked with {} breach(es)",
                    budget_report.breaches.len()
                ),
            );
        }
    }

    let status = if blocked_reasons.is_empty() {
        EvalGroupStatus::Passed
    } else {
        EvalGroupStatus::Blocked
    };

    Some(EvalGroupReport {
        group: group.group.clone(),
        label: group.label.clone(),
        status,
        blocked_reasons,
        blocked_details,
        budget_report: Some(budget_report),
        required_checks,
        executed_required_checks,
        unexecuted_required_checks,
        failed_required_checks,
        check_reports,
        expected_sample_ids,
        covered_sample_count,
        missing_sample_ids,
        added_sample_ids,
        sample_coverage_complete,
        incomplete: !sample_coverage_complete,
    })
}

/// Evaluate only the caller-selected rule groups against frozen manifests and
/// per-sample evidence.
///
/// Groups not listed in [`EvalCiSuiteRequest::selected_groups`] are never
/// evaluated and never affect the verdict. For every selected group, the group
/// passes only when its frozen manifest validates, every required check
/// executed and passed, sample coverage is complete with at least one covered
/// sample, at least one metric observation pair executed, and the reused
/// metric budget gate returns [`GateVerdict::Passed`]. An empty selection, an
/// empty expected sample manifest, zero covered samples or zero executed
/// metric pairs fails closed as [`EvalGroupStatus::Blocked`] with
/// [`EvalGroupBlockReason::InsufficientCoverage`]; an empty evaluation never
/// passes.
///
/// The function is deterministic and side-effect free: identical requests
/// produce identical reports.
#[must_use]
pub fn evaluate_eval_ci_suite(request: &EvalCiSuiteRequest) -> EvalCiSuiteReport {
    let mut selected_groups: Vec<String> = Vec::new();
    for group_name in &request.selected_groups {
        if group_name.trim().is_empty() {
            continue;
        }
        if !selected_groups.iter().any(|seen| seen == group_name) {
            selected_groups.push(group_name.clone());
        }
    }

    let mut unselected_set: BTreeSet<String> = BTreeSet::new();
    for group in &request.groups {
        if !selected_groups
            .iter()
            .any(|selected| selected == &group.group)
        {
            unselected_set.insert(group.group.clone());
        }
    }
    let unselected_groups: Vec<String> = unselected_set.into_iter().collect();

    let mut group_reports: Vec<EvalGroupReport> = Vec::new();
    for group_name in &selected_groups {
        match selected_group_reports(request, group_name) {
            Some(report) => group_reports.push(report),
            None => group_reports.push(EvalGroupReport {
                group: group_name.clone(),
                label: String::new(),
                status: EvalGroupStatus::Blocked,
                blocked_reasons: vec![EvalGroupBlockReason::GroupNotDeclared],
                blocked_details: vec![format!(
                    "selected rule group `{group_name}` is not declared in the suite registry"
                )],
                budget_report: None,
                required_checks: Vec::new(),
                executed_required_checks: Vec::new(),
                unexecuted_required_checks: Vec::new(),
                failed_required_checks: Vec::new(),
                check_reports: Vec::new(),
                expected_sample_ids: Vec::new(),
                covered_sample_count: 0,
                missing_sample_ids: Vec::new(),
                added_sample_ids: Vec::new(),
                sample_coverage_complete: false,
                incomplete: true,
            }),
        }
    }

    let mut unexecuted_required_checks: Vec<RequiredCheckRef> = Vec::new();
    let mut failed_required_checks: Vec<RequiredCheckRef> = Vec::new();
    for report in &group_reports {
        for check_id in &report.unexecuted_required_checks {
            unexecuted_required_checks.push(RequiredCheckRef {
                group: report.group.clone(),
                check_id: check_id.clone(),
            });
        }
        for check_id in &report.failed_required_checks {
            failed_required_checks.push(RequiredCheckRef {
                group: report.group.clone(),
                check_id: check_id.clone(),
            });
        }
    }

    let all_selected_passed = !group_reports.is_empty()
        && group_reports
            .iter()
            .all(|report| report.status == EvalGroupStatus::Passed);
    let status = if all_selected_passed {
        EvalGroupStatus::Passed
    } else {
        EvalGroupStatus::Blocked
    };
    let incomplete = group_reports.iter().any(|report| report.incomplete);

    let blocked_reasons: Vec<EvalGroupBlockReason> = if selected_groups.is_empty() {
        // Nothing was selected, so nothing was evaluated: fail closed with an
        // explicit insufficient-coverage reason at suite level.
        vec![EvalGroupBlockReason::InsufficientCoverage]
    } else {
        Vec::new()
    };

    let groups_evaluated = selected_groups.len();
    EvalCiSuiteReport {
        schema_version: EVAL_CI_RELEASE_SCHEMA_VERSION.to_string(),
        status,
        blocked_reasons,
        selected_groups,
        unselected_groups,
        groups: group_reports,
        all_selected_passed,
        incomplete,
        unexecuted_required_checks,
        failed_required_checks,
        groups_evaluated,
    }
}

// ---------------------------------------------------------------------------
// Pre-release same-revision re-verification ledger
// ---------------------------------------------------------------------------

/// One artifact bound to a content digest and target architecture.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ArtifactDigest {
    /// Artifact name or filename label.
    pub artifact: String,
    /// Target architecture the artifact was built for.
    pub architecture: String,
    /// Content digest of the artifact.
    pub digest: String,
}

/// Complete binding of one pre-release verification report to a revision.
///
/// The binding ties together the source commit, every artifact digest, the
/// effective rule digest, the evaluation results digest, the evidence digest,
/// the covered architectures and the report validity window. Any change to a
/// bound field changes [`PreReleaseRevisionBinding::digest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreReleaseRevisionBinding {
    /// Revision identifier under verification.
    pub revision_id: String,
    /// Source commit the artifacts were built from.
    pub source_commit: String,
    /// Artifact digests bound to this revision.
    pub artifacts: Vec<ArtifactDigest>,
    /// Canonical digest of the effective rule set.
    pub rule_digest: String,
    /// Canonical digest of the evaluation results.
    pub eval_results_digest: String,
    /// Canonical digest of the evidence bundle.
    pub evidence_digest: String,
    /// Architectures the report claims to cover.
    pub architectures: Vec<String>,
    /// Logical issuance timestamp in milliseconds since the Unix epoch.
    pub issued_at_ms: u64,
    /// Logical expiry timestamp in milliseconds since the Unix epoch. The
    /// report is expired when verification time is at or after this value.
    pub expires_at_ms: u64,
}

fn fnv1a64_hex(input: &str) -> String {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    format!("fnv1a64:{hash:016x}")
}

type NormalizedArtifact = (String, String, String);

fn normalized_artifacts(artifacts: &[ArtifactDigest]) -> Vec<NormalizedArtifact> {
    let mut normalized: Vec<NormalizedArtifact> = artifacts
        .iter()
        .map(|artifact| {
            (
                artifact.artifact.clone(),
                artifact.architecture.clone(),
                artifact.digest.clone(),
            )
        })
        .collect();
    normalized.sort();
    normalized
}

impl PreReleaseRevisionBinding {
    /// Canonical digest of the complete binding, including timestamps.
    pub fn digest(&self) -> String {
        self.canonical_digest(true)
    }

    /// Canonical identity digest of the binding, excluding the issuance and
    /// expiry timestamps.
    pub fn identity_digest(&self) -> String {
        self.canonical_digest(false)
    }

    fn canonical_digest(&self, include_timestamps: bool) -> String {
        let mut architectures = self.architectures.clone();
        architectures.sort();
        architectures.dedup();
        let artifacts = normalized_artifacts(&self.artifacts);
        let artifact_text = artifacts
            .iter()
            .map(|(artifact, architecture, digest)| {
                format!("{artifact}\u{1d}{architecture}\u{1d}{digest}")
            })
            .collect::<Vec<_>>()
            .join("\u{1e}");
        let mut parts: Vec<String> = vec![
            self.revision_id.clone(),
            self.source_commit.clone(),
            artifact_text,
            self.rule_digest.clone(),
            self.eval_results_digest.clone(),
            self.evidence_digest.clone(),
            architectures.join("\u{1e}"),
        ];
        if include_timestamps {
            parts.push(self.issued_at_ms.to_string());
            parts.push(self.expires_at_ms.to_string());
        }
        fnv1a64_hex(&parts.join("\u{1f}"))
    }
}

/// Kind of one pre-release re-verification ledger event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreReleaseLedgerEventKind {
    /// A revision binding was verified and recorded.
    Verified,
    /// A previously recorded revision was revoked.
    Revoked,
    /// Manual sign-off was recorded for an identical revision.
    SignedOff,
}

impl PreReleaseLedgerEventKind {
    /// Snake-case event kind name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            PreReleaseLedgerEventKind::Verified => "verified",
            PreReleaseLedgerEventKind::Revoked => "revoked",
            PreReleaseLedgerEventKind::SignedOff => "signed_off",
        }
    }
}

/// One immutable event of the local pre-release re-verification ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreReleaseLedgerEvent {
    /// Revision identifier the event belongs to.
    pub revision_id: String,
    /// Event kind.
    pub kind: PreReleaseLedgerEventKind,
    /// Full binding captured for a verified revision; `None` for revocations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<PreReleaseRevisionBinding>,
    /// Binding digest at event time.
    pub binding_digest: String,
    /// Binding identity digest at event time.
    pub identity_digest: String,
    /// Actor recording the event.
    pub actor: String,
    /// Logical timestamp in milliseconds since the Unix epoch.
    pub at_ms: u64,
    /// Human-readable note.
    pub note: String,
}

impl PreReleaseLedgerEvent {
    /// Build a `Verified` event capturing the complete binding.
    pub fn verified(binding: &PreReleaseRevisionBinding, at_ms: u64) -> Self {
        Self {
            revision_id: binding.revision_id.clone(),
            kind: PreReleaseLedgerEventKind::Verified,
            binding: Some(binding.clone()),
            binding_digest: binding.digest(),
            identity_digest: binding.identity_digest(),
            actor: "verifier".to_string(),
            at_ms,
            note: "revision verification recorded".to_string(),
        }
    }

    /// Build a `Revoked` event for a revision.
    pub fn revoked(revision_id: impl Into<String>, reason: impl Into<String>, at_ms: u64) -> Self {
        Self {
            revision_id: revision_id.into(),
            kind: PreReleaseLedgerEventKind::Revoked,
            binding: None,
            binding_digest: String::new(),
            identity_digest: String::new(),
            actor: "revocation".to_string(),
            at_ms,
            note: reason.into(),
        }
    }

    /// Build a `SignedOff` event binding the sign-off to an identical revision
    /// binding digest.
    pub fn signed_off(
        binding: &PreReleaseRevisionBinding,
        signer: impl Into<String>,
        at_ms: u64,
        note: impl Into<String>,
    ) -> Self {
        Self {
            revision_id: binding.revision_id.clone(),
            kind: PreReleaseLedgerEventKind::SignedOff,
            binding: Some(binding.clone()),
            binding_digest: binding.digest(),
            identity_digest: binding.identity_digest(),
            actor: signer.into(),
            at_ms,
            note: note.into(),
        }
    }
}

/// Manual sign-off request supplied with a pre-release verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualSignOff {
    /// Actor signing off the revision.
    pub signer: String,
    /// Logical sign-off timestamp in milliseconds since the Unix epoch.
    pub at_ms: u64,
    /// Human-readable sign-off note.
    pub note: String,
}

/// Machine reason a pre-release revision verification was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreReleaseBlockReason {
    /// A required binding field is missing, empty or malformed.
    MissingBindingField,
    /// The candidate's source commit differs from the recorded revision.
    UpdatedCandidate,
    /// An artifact digest differs from the recorded revision.
    RepackagedArtifacts,
    /// The effective rule digest drifted from the recorded revision.
    RuleDrift,
    /// The evaluation results digest drifted from the recorded revision.
    EvalResultsDrift,
    /// The evidence digest drifted from the recorded revision.
    EvidenceDrift,
    /// A required architecture is not covered by the recorded artifacts.
    MissingArchitectureCoverage,
    /// The report validity window has expired.
    ExpiredReport,
    /// A revocation event exists for the revision in the ledger.
    Revoked,
    /// Manual sign-off was requested without a verified identical revision or
    /// with an out-of-window timestamp.
    SignOffMismatch,
}

impl PreReleaseBlockReason {
    /// Snake-case reason name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            PreReleaseBlockReason::MissingBindingField => "missing_binding_field",
            PreReleaseBlockReason::UpdatedCandidate => "updated_candidate",
            PreReleaseBlockReason::RepackagedArtifacts => "repackaged_artifacts",
            PreReleaseBlockReason::RuleDrift => "rule_drift",
            PreReleaseBlockReason::EvalResultsDrift => "eval_results_drift",
            PreReleaseBlockReason::EvidenceDrift => "evidence_drift",
            PreReleaseBlockReason::MissingArchitectureCoverage => "missing_architecture_coverage",
            PreReleaseBlockReason::ExpiredReport => "expired_report",
            PreReleaseBlockReason::Revoked => "revoked",
            PreReleaseBlockReason::SignOffMismatch => "sign_off_mismatch",
        }
    }
}

/// One deterministic block finding of a pre-release verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreReleaseBlock {
    /// Machine block reason.
    pub reason: PreReleaseBlockReason,
    /// Human-readable explanation for reports.
    pub detail: String,
}

/// Overall verdict of a pre-release revision verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreReleaseVerdict {
    /// No block findings; the revision may be signed off.
    Approved,
    /// At least one block finding; the revision must not be released.
    Blocked,
}

impl PreReleaseVerdict {
    /// Snake-case verdict name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            PreReleaseVerdict::Approved => "approved",
            PreReleaseVerdict::Blocked => "blocked",
        }
    }

    /// Whether this verdict is approved.
    pub fn is_approved(self) -> bool {
        matches!(self, PreReleaseVerdict::Approved)
    }
}

/// Record of a granted manual sign-off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreReleaseSignOffRecord {
    /// Revision identifier signed off.
    pub revision_id: String,
    /// Source commit signed off.
    pub source_commit: String,
    /// Binding digest at sign-off time.
    pub binding_digest: String,
    /// Actor who signed off.
    pub signer: String,
    /// Logical sign-off timestamp in milliseconds since the Unix epoch.
    pub signed_at_ms: u64,
    /// Human-readable sign-off note.
    pub note: String,
}

/// Input for one pre-release same-revision re-verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreReleaseVerificationRequest {
    /// Revision binding under verification.
    pub binding: PreReleaseRevisionBinding,
    /// Architectures the release must cover.
    pub required_architectures: Vec<String>,
    /// Previously recorded local ledger events. The verifier reads them and
    /// never mutates or transmits them.
    pub ledger: Vec<PreReleaseLedgerEvent>,
    /// Caller-supplied logical verification time in milliseconds since the Unix
    /// epoch (no system clock access).
    pub now_ms: u64,
    /// Optional manual sign-off applied together with verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_signoff: Option<ManualSignOff>,
}

/// Report of one pre-release same-revision re-verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreReleaseVerificationReport {
    /// Schema version, always [`PRE_RELEASE_LEDGER_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Revision identifier under verification.
    pub revision_id: String,
    /// Source commit under verification.
    pub source_commit: String,
    /// Canonical digest of the complete binding.
    pub binding_digest: String,
    /// Canonical identity digest of the binding (timestamps excluded).
    pub identity_digest: String,
    /// Overall verdict.
    pub verdict: PreReleaseVerdict,
    /// Block findings; empty when the verdict is
    /// [`PreReleaseVerdict::Approved`].
    pub blocks: Vec<PreReleaseBlock>,
    /// Whether the ledger already recorded a verified binding with the same
    /// revision identity.
    pub same_revision: bool,
    /// Whether the ledger already recorded a verified binding identical to this
    /// binding including timestamps.
    pub rerun_identical: bool,
    /// Whether manual sign-off was granted.
    pub signed_off: bool,
    /// Granted manual sign-off record, when `signed_off` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signoff: Option<PreReleaseSignOffRecord>,
    /// Required architectures not covered by the binding.
    pub missing_architectures: Vec<String>,
    /// Local ledger events the caller may append; the verifier itself performs
    /// no remote or local I/O.
    pub ledger_events: Vec<PreReleaseLedgerEvent>,
    /// Always `false`: verification has zero remote side effects.
    pub remote_side_effects: bool,
}

impl PreReleaseVerificationReport {
    /// Whether the verification is approved.
    pub fn is_approved(&self) -> bool {
        self.verdict == PreReleaseVerdict::Approved
    }

    /// Whether a specific block reason is present.
    pub fn has_block(&self, reason: PreReleaseBlockReason) -> bool {
        self.blocks.iter().any(|block| block.reason == reason)
    }
}

fn push_pre_release_block(
    blocks: &mut Vec<PreReleaseBlock>,
    reason: PreReleaseBlockReason,
    detail: impl Into<String>,
) {
    if blocks.iter().any(|block| block.reason == reason) {
        return;
    }
    blocks.push(PreReleaseBlock {
        reason,
        detail: detail.into(),
    });
}

/// Verify a pre-release revision binding against a local same-revision
/// re-verification ledger.
///
/// # Semantics
///
/// * **Binding completeness**: the revision id, source commit, artifacts
///   (with non-empty names, architectures and digests), architecture list,
///   rule digest, evaluation digest, evidence digest and validity window must
///   all be present.
/// * **Re-verification against the ledger**: when a prior `Verified` event for
///   the same revision exists, a changed source commit is
///   [`PreReleaseBlockReason::UpdatedCandidate`], changed artifact digests are
///   [`PreReleaseBlockReason::RepackagedArtifacts`], and rule, evaluation or
///   evidence digest changes are reported as drift. An identical binding is an
///   accepted rerun (`rerun_identical`).
/// * **Independent checks**: every required architecture must appear in the
///   binding's architecture list and in at least one artifact; reports expire
///   at or after `expires_at_ms`; any `Revoked` ledger event for the revision
///   blocks permanently.
/// * **Manual sign-off**: granted only when the verification has no block
///   findings and the ledger already contains a verified binding with the same
///   revision identity, within the report validity window.
///
/// The function performs no network, filesystem, clock or other side effects;
/// ledger events to append locally are returned in
/// [`PreReleaseVerificationReport::ledger_events`].
#[must_use]
pub fn verify_pre_release_revision(
    request: &PreReleaseVerificationRequest,
) -> PreReleaseVerificationReport {
    let binding = &request.binding;
    let binding_digest = binding.digest();
    let identity_digest = binding.identity_digest();
    let mut blocks: Vec<PreReleaseBlock> = Vec::new();

    // --- Binding completeness ---
    let mut missing_fields: Vec<String> = Vec::new();
    if binding.revision_id.trim().is_empty() {
        missing_fields.push("revision_id".to_string());
    }
    if binding.source_commit.trim().is_empty() {
        missing_fields.push("source_commit".to_string());
    }
    if binding.artifacts.is_empty() {
        missing_fields.push("artifacts".to_string());
    }
    for (index, artifact) in binding.artifacts.iter().enumerate() {
        if artifact.artifact.trim().is_empty()
            || artifact.architecture.trim().is_empty()
            || artifact.digest.trim().is_empty()
        {
            missing_fields.push(format!("artifacts[{index}]"));
        }
    }
    if binding.rule_digest.trim().is_empty() {
        missing_fields.push("rule_digest".to_string());
    }
    if binding.eval_results_digest.trim().is_empty() {
        missing_fields.push("eval_results_digest".to_string());
    }
    if binding.evidence_digest.trim().is_empty() {
        missing_fields.push("evidence_digest".to_string());
    }
    if binding.architectures.is_empty() {
        missing_fields.push("architectures".to_string());
    }
    if binding.expires_at_ms <= binding.issued_at_ms {
        missing_fields.push("expires_at_ms".to_string());
    }
    if !missing_fields.is_empty() {
        push_pre_release_block(
            &mut blocks,
            PreReleaseBlockReason::MissingBindingField,
            format!(
                "binding is missing or has invalid fields: {}",
                missing_fields.join(", ")
            ),
        );
    }

    // --- Revocation is sticky ---
    if let Some(revoked) = request.ledger.iter().find(|event| {
        event.revision_id == binding.revision_id && event.kind == PreReleaseLedgerEventKind::Revoked
    }) {
        push_pre_release_block(
            &mut blocks,
            PreReleaseBlockReason::Revoked,
            format!(
                "revision `{}` was revoked at {}ms: {}",
                binding.revision_id, revoked.at_ms, revoked.note
            ),
        );
    }

    // --- Architecture coverage ---
    let mut required_architectures: Vec<String> = request
        .required_architectures
        .iter()
        .filter(|architecture| !architecture.trim().is_empty())
        .cloned()
        .collect();
    required_architectures.sort();
    required_architectures.dedup();
    let mut missing_architectures: Vec<String> = Vec::new();
    for architecture in &required_architectures {
        let listed = binding
            .architectures
            .iter()
            .any(|covered| covered == architecture);
        let artifact_present = binding.artifacts.iter().any(|artifact| {
            &artifact.architecture == architecture && !artifact.digest.trim().is_empty()
        });
        if !listed || !artifact_present {
            missing_architectures.push(architecture.clone());
        }
    }
    if !missing_architectures.is_empty() {
        push_pre_release_block(
            &mut blocks,
            PreReleaseBlockReason::MissingArchitectureCoverage,
            format!(
                "required architectures are not covered: {}",
                missing_architectures.join(", ")
            ),
        );
    }

    // --- Report expiry ---
    if request.now_ms >= binding.expires_at_ms {
        push_pre_release_block(
            &mut blocks,
            PreReleaseBlockReason::ExpiredReport,
            format!(
                "report expired at {}ms; verification time is {}ms",
                binding.expires_at_ms, request.now_ms
            ),
        );
    }

    // --- Re-verification against the recorded ledger ---
    let prior_binding = request
        .ledger
        .iter()
        .rev()
        .find(|event| {
            event.revision_id == binding.revision_id
                && event.kind == PreReleaseLedgerEventKind::Verified
                && event.binding.is_some()
        })
        .and_then(|event| event.binding.as_ref());
    let mut same_revision = false;
    let mut rerun_identical = false;
    if let Some(prior) = prior_binding {
        if prior.source_commit != binding.source_commit {
            push_pre_release_block(
                &mut blocks,
                PreReleaseBlockReason::UpdatedCandidate,
                format!(
                    "candidate source commit `{}` differs from recorded commit `{}`",
                    binding.source_commit, prior.source_commit
                ),
            );
        }
        if normalized_artifacts(&prior.artifacts) != normalized_artifacts(&binding.artifacts) {
            push_pre_release_block(
                &mut blocks,
                PreReleaseBlockReason::RepackagedArtifacts,
                "artifact digests differ from the recorded revision".to_string(),
            );
        }
        if prior.rule_digest != binding.rule_digest {
            push_pre_release_block(
                &mut blocks,
                PreReleaseBlockReason::RuleDrift,
                format!(
                    "rule digest `{}` drifted from recorded `{}`",
                    binding.rule_digest, prior.rule_digest
                ),
            );
        }
        if prior.eval_results_digest != binding.eval_results_digest {
            push_pre_release_block(
                &mut blocks,
                PreReleaseBlockReason::EvalResultsDrift,
                format!(
                    "evaluation results digest `{}` drifted from recorded `{}`",
                    binding.eval_results_digest, prior.eval_results_digest
                ),
            );
        }
        if prior.evidence_digest != binding.evidence_digest {
            push_pre_release_block(
                &mut blocks,
                PreReleaseBlockReason::EvidenceDrift,
                format!(
                    "evidence digest `{}` drifted from recorded `{}`",
                    binding.evidence_digest, prior.evidence_digest
                ),
            );
        }
        same_revision = prior.identity_digest() == identity_digest;
        rerun_identical = prior.digest() == binding_digest;
    }

    // --- Manual sign-off validation ---
    if let Some(manual) = &request.manual_signoff {
        let mut signoff_problem: Option<String> = None;
        if manual.signer.trim().is_empty() {
            signoff_problem = Some("manual sign-off signer is empty".to_string());
        }
        if manual.at_ms >= binding.expires_at_ms {
            push_pre_release_block(
                &mut blocks,
                PreReleaseBlockReason::ExpiredReport,
                format!(
                    "manual sign-off timestamp {}ms is not before report expiry {}ms",
                    manual.at_ms, binding.expires_at_ms
                ),
            );
        } else if manual.at_ms < binding.issued_at_ms {
            signoff_problem = Some(format!(
                "manual sign-off timestamp {}ms precedes report issuance {}ms",
                manual.at_ms, binding.issued_at_ms
            ));
        }
        let prior_identical =
            prior_binding.is_some_and(|prior| prior.identity_digest() == identity_digest);
        if !prior_identical {
            push_pre_release_block(
                &mut blocks,
                PreReleaseBlockReason::SignOffMismatch,
                "manual sign-off requires a previously recorded verification of the identical revision binding"
                    .to_string(),
            );
        }
        if let Some(problem) = signoff_problem {
            push_pre_release_block(&mut blocks, PreReleaseBlockReason::SignOffMismatch, problem);
        }
    }

    let approved = blocks.is_empty();
    let verdict = if approved {
        PreReleaseVerdict::Approved
    } else {
        PreReleaseVerdict::Blocked
    };

    let signoff = if approved {
        request
            .manual_signoff
            .as_ref()
            .map(|manual| PreReleaseSignOffRecord {
                revision_id: binding.revision_id.clone(),
                source_commit: binding.source_commit.clone(),
                binding_digest: binding_digest.clone(),
                signer: manual.signer.clone(),
                signed_at_ms: manual.at_ms,
                note: manual.note.clone(),
            })
    } else {
        None
    };
    let signed_off = signoff.is_some();

    let mut ledger_events: Vec<PreReleaseLedgerEvent> = Vec::new();
    if approved {
        ledger_events.push(PreReleaseLedgerEvent::verified(binding, request.now_ms));
        if let (Some(manual), Some(record)) = (&request.manual_signoff, &signoff) {
            ledger_events.push(PreReleaseLedgerEvent::signed_off(
                binding,
                manual.signer.clone(),
                record.signed_at_ms,
                manual.note.clone(),
            ));
        }
    }

    PreReleaseVerificationReport {
        schema_version: PRE_RELEASE_LEDGER_SCHEMA_VERSION.to_string(),
        revision_id: binding.revision_id.clone(),
        source_commit: binding.source_commit.clone(),
        binding_digest,
        identity_digest,
        verdict,
        blocks,
        same_revision,
        rerun_identical,
        signed_off,
        signoff,
        missing_architectures,
        ledger_events,
        remote_side_effects: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval_baseline::{
        canonical_digest_text, format_digest_hex, EvalMetricEntry, EvalMetricUnit,
    };
    use crate::eval_thresholds::{
        MetricBudgetDecl, MetricDirection, MetricUnit, SampleMetricObservation,
    };

    fn frozen_manifest(expected: &[&str], metric_names: &[&str]) -> EvalBaselineManifest {
        let mut manifest = EvalBaselineManifest::new("manifest-g1");
        manifest.dataset = "corpus-alpha".to_string();
        manifest.model = "model-alpha".to_string();
        manifest.prompt_template = "template-alpha".to_string();
        manifest.run_batch = "batch-alpha".to_string();
        manifest.rule_version = "rules-v1".to_string();
        manifest.metric_units = metric_names
            .iter()
            .map(|name| EvalMetricEntry {
                name: (*name).to_string(),
                value: 0.0,
                unit: EvalMetricUnit::Fraction,
            })
            .collect();
        manifest.expected_sample_ids = expected.iter().map(|id| (*id).to_string()).collect();
        manifest.canonical_input_digest =
            Some(format_digest_hex(canonical_digest_text("canonical-inputs")));
        manifest.canonical_output_digest = Some(format_digest_hex(canonical_digest_text(
            "canonical-outputs",
        )));
        manifest
    }

    fn rule_group(
        expected: &[&str],
        metric_names: &[&str],
        budgets: Vec<MetricBudgetDecl>,
        required_checks: &[&str],
    ) -> EvalCiRuleGroup {
        EvalCiRuleGroup {
            group: "g1".to_string(),
            label: "group g1".to_string(),
            manifest: frozen_manifest(expected, metric_names),
            budgets,
            required_checks: required_checks
                .iter()
                .map(|check| (*check).to_string())
                .collect(),
        }
    }

    fn budget(name: &str) -> MetricBudgetDecl {
        MetricBudgetDecl {
            name: name.to_string(),
            label: name.to_string(),
            direction: MetricDirection::HigherBetter,
            unit: MetricUnit::PercentagePoints,
            max_pp_degradation: Some(1.0),
            max_relative_degradation: None,
        }
    }

    fn observation(
        group: &str,
        sample_id: &str,
        metric: &str,
        baseline: f64,
        candidate: f64,
    ) -> SampleMetricObservation {
        SampleMetricObservation {
            sample_id: sample_id.to_string(),
            group: group.to_string(),
            metric: metric.to_string(),
            baseline: Some(baseline),
            candidate: Some(candidate),
        }
    }

    fn check_record(group: &str, check_id: &str) -> EvalCiCheckRecord {
        EvalCiCheckRecord {
            group: group.to_string(),
            check_id: check_id.to_string(),
            ran: true,
            passed: true,
            detail: None,
        }
    }

    #[test]
    fn empty_expected_manifest_blocks_with_insufficient_coverage() {
        let request = EvalCiSuiteRequest {
            selected_groups: vec!["g1".to_string()],
            groups: vec![rule_group(
                &[],
                &["accuracy"],
                vec![budget("accuracy")],
                &["budget_gate"],
            )],
            samples: Vec::new(),
            checks: vec![check_record("g1", "budget_gate")],
        };
        let report = evaluate_eval_ci_suite(&request);
        assert_eq!(report.status, EvalGroupStatus::Blocked);
        assert!(!report.all_selected_passed);
        let group = report.groups.first().expect("group report");
        assert_eq!(group.status, EvalGroupStatus::Blocked);
        assert!(group
            .blocked_reasons
            .contains(&EvalGroupBlockReason::InsufficientCoverage));
        assert!(group.expected_sample_ids.is_empty());
        assert_eq!(group.covered_sample_count, 0);
        assert!(group.incomplete);
    }

    #[test]
    fn zero_covered_samples_blocks_with_insufficient_coverage() {
        let request = EvalCiSuiteRequest {
            selected_groups: vec!["g1".to_string()],
            groups: vec![rule_group(
                &["s1"],
                &["accuracy"],
                vec![budget("accuracy")],
                &["budget_gate"],
            )],
            samples: Vec::new(),
            checks: vec![check_record("g1", "budget_gate")],
        };
        let report = evaluate_eval_ci_suite(&request);
        assert_eq!(report.status, EvalGroupStatus::Blocked);
        let group = report.groups.first().expect("group report");
        assert_eq!(group.status, EvalGroupStatus::Blocked);
        assert_eq!(group.expected_sample_ids, vec!["s1".to_string()]);
        assert_eq!(group.covered_sample_count, 0);
        assert!(group
            .blocked_reasons
            .contains(&EvalGroupBlockReason::InsufficientCoverage));
        assert!(group
            .blocked_reasons
            .contains(&EvalGroupBlockReason::SampleCoverageIncomplete));
        assert!(group.incomplete);
    }

    #[test]
    fn empty_selected_groups_blocks_with_insufficient_coverage() {
        let request = EvalCiSuiteRequest {
            selected_groups: Vec::new(),
            groups: vec![rule_group(
                &["s1"],
                &["accuracy"],
                vec![budget("accuracy")],
                &["budget_gate"],
            )],
            samples: vec![observation("g1", "s1", "accuracy", 90.0, 91.0)],
            checks: vec![check_record("g1", "budget_gate")],
        };
        let report = evaluate_eval_ci_suite(&request);
        assert_eq!(report.status, EvalGroupStatus::Blocked);
        assert!(!report.all_selected_passed);
        assert_eq!(report.groups_evaluated, 0);
        assert!(report.groups.is_empty());
        assert!(report
            .blocked_reasons
            .contains(&EvalGroupBlockReason::InsufficientCoverage));
    }

    #[test]
    fn zero_executed_metric_pairs_blocks_with_insufficient_coverage() {
        let request = EvalCiSuiteRequest {
            selected_groups: vec!["g1".to_string()],
            groups: vec![rule_group(
                &["s1"],
                &["accuracy"],
                Vec::new(),
                &["budget_gate"],
            )],
            samples: vec![observation("g1", "s1", "accuracy", 90.0, 91.0)],
            checks: vec![check_record("g1", "budget_gate")],
        };
        let report = evaluate_eval_ci_suite(&request);
        assert_eq!(report.status, EvalGroupStatus::Blocked);
        let group = report.groups.first().expect("group report");
        assert_eq!(group.status, EvalGroupStatus::Blocked);
        assert_eq!(group.covered_sample_count, 1);
        assert!(group.sample_coverage_complete);
        assert!(!group.incomplete);
        assert!(group
            .blocked_reasons
            .contains(&EvalGroupBlockReason::InsufficientCoverage));
        assert!(!group
            .blocked_reasons
            .contains(&EvalGroupBlockReason::MetricBudgetBreached));
        let budget_report = group.budget_report.as_ref().expect("budget report");
        assert_eq!(budget_report.verdict, GateVerdict::InsufficientCoverage);
        assert!(!budget_report.verdict.is_unconditional_pass());
    }
}
