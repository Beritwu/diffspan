//! Per-item machine verdicts and deterministic CI reports.
//!
//! This module turns child-process comparison evidence into a machine
//! verdict for one CI run and renders that verdict in three formats:
//!
//! * [`compute_verdict`] derives one [`CiVerdict`] per comparison item
//!   ([`ItemVerdict`]) and aggregates them into a [`CiExitCode`]:
//!   [`CiExitCode::Pass`] (`0`), [`CiExitCode::RegressionExceeded`] (`1`),
//!   [`CiExitCode::InconclusiveGap`] (`2`) or [`CiExitCode::InputOrRuntimeError`]
//!   (`3`). The raw child process exit code is retained verbatim; it never
//!   downgrades the verdict. A child that exits `0` while 2 of 6 checks fail
//!   still produces a non-zero CI exit code ([`RegressionExceeded`]), and any
//!   inconclusive check (limit, cancel, missing page, unknown rule version,
//!   short results, empty sample set) forces [`InconclusiveGap`] with a
//!   distinct machine [`GapCode`].
//! * [`render_json`], [`render_markdown`] and [`render_junit_xml`] emit the
//!   verdict deterministically: items are sorted by id, JSON keys are sorted,
//!   and ephemeral evidence (cold/warm timings, temp roots, retry attempts) is
//!   stripped from both the rendered text and the [`CiVerdict::semantic_digest`]
//!   before hashing. Regression AND coverage gap findings are both retained
//!   when they occur simultaneously.
//! * [`write_report`] renders a verdict to a file and fails with
//!   [`CiReportError::Io`] instead of ever exiting `0` on a write error.
//!
//! The verdict schema is [`CI_VERDICT_SCHEMA_VERSION`]. The module depends on
//! `serde`, `serde_json` and `std` only.

use std::fmt;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::rule_receipt::{
    build_effective_receipt, canonical_rule_json, EffectiveRulesReceipt, RuleExecutionStatus,
    RuleItemReceipt,
};

/// Version of the CI verdict report schema.
pub const CI_VERDICT_SCHEMA_VERSION: &str = "diff-sdk/ci-verdict/1";

/// Raw child-process check record reported by the CI harness.
///
/// The child process exit code is evidence, not the verdict: [`compute_verdict`]
/// re-derives the machine verdict from the per-item evidence and retains
/// `raw_child_exit` verbatim on the [`CiVerdict`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawChildCheck {
    /// Stable check label (for example `csv_column_schema`); not an internal
    /// task or gate identifier.
    pub id: String,
    /// Human-readable check description for reports.
    pub name: String,
    /// Whether the check ran. A check that did not run yields a coverage gap,
    /// never a pass.
    pub ran: bool,
    /// Whether the check executed successfully (only meaningful when `ran`).
    pub passed: bool,
    /// Machine-readable reason the check did not run or did not pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Machine-readable classification of one inconclusive finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapCode {
    /// A resource budget stopped the check.
    Limit,
    /// The comparison was cancelled before it finished.
    Cancel,
    /// A result page was declared but never delivered.
    MissingPage,
    /// The effective rule version could not be resolved.
    UnknownRuleVersion,
    /// Fewer results were delivered than declared.
    ShortResults,
    /// The run had no sample items to compare.
    EmptySampleSet,
}

/// Machine reason codes for the `InconclusiveGap` exit code.
pub const ALL_GAP_CODES: [GapCode; 6] = [
    GapCode::Limit,
    GapCode::Cancel,
    GapCode::MissingPage,
    GapCode::UnknownRuleVersion,
    GapCode::ShortResults,
    GapCode::EmptySampleSet,
];

impl GapCode {
    /// Snake-case machine reason name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            GapCode::Limit => "limit",
            GapCode::Cancel => "cancel",
            GapCode::MissingPage => "missing_page",
            GapCode::UnknownRuleVersion => "unknown_rule_version",
            GapCode::ShortResults => "short_results",
            GapCode::EmptySampleSet => "empty_sample_set",
        }
    }

    /// Map a raw child-process failure reason string to a gap code.
    ///
    /// Matching is exact (after trimming); unknown strings yield `None` so the
    /// caller keeps the raw reason instead of guessing.
    pub fn from_child_reason(reason: &str) -> Option<Self> {
        match reason.trim() {
            "limit" | "limit_exceeded" => Some(GapCode::Limit),
            "cancel" | "cancelled" => Some(GapCode::Cancel),
            "missing_page" | "page_missing" => Some(GapCode::MissingPage),
            "unknown_rule_version" | "rule_version_unknown" => Some(GapCode::UnknownRuleVersion),
            "short_results" | "results_short" => Some(GapCode::ShortResults),
            "empty_sample_set" | "empty_samples" => Some(GapCode::EmptySampleSet),
            _ => None,
        }
    }
}

impl fmt::Display for GapCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Machine-readable classification of one failing (executed but not passing)
/// child-process check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// The check failed on its own merits (a real regression signal).
    CheckFailed,
    /// The check did not run (a coverage gap signal).
    NotRun,
    /// The child process itself failed.
    ChildFailure,
}

/// One inconclusive finding inside a [`CiVerdict`].
///
/// `item_id` is `None` for run-level gaps (for example an empty sample set or
/// a child-process failure); otherwise it names the comparison item the gap
/// belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiGap {
    /// Comparison item the gap belongs to, or `None` for run-level gaps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    /// Machine reason code of this gap.
    pub code: GapCode,
    /// Human-readable explanation for reports.
    pub detail: String,
}

/// One failing-check finding inside a [`CiVerdict`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiFinding {
    /// Comparison item the failing check belongs to, or `None` for run-level
    /// findings such as a child-process failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    /// Stable check label.
    pub check_id: String,
    /// Whether the failure is a check failure, a not-run gap, or a child
    /// failure.
    pub kind: FailureKind,
    /// Human-readable explanation for reports.
    pub detail: String,
}

/// Machine verdict of one comparison item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemVerdict {
    /// The item completed with every check passing.
    Pass,
    /// The item completed but a regression threshold was exceeded.
    Regression,
    /// The item could not be concluded (limit, cancel, gap, or short results).
    Inconclusive,
}

impl ItemVerdict {
    /// Snake-case verdict name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            ItemVerdict::Pass => "pass",
            ItemVerdict::Regression => "regression",
            ItemVerdict::Inconclusive => "inconclusive",
        }
    }

    /// Numeric CI threshold code of this verdict (0 pass, 1 regression,
    /// 2 inconclusive).
    pub fn threshold_code(self) -> u8 {
        match self {
            ItemVerdict::Pass => 0,
            ItemVerdict::Regression => 1,
            ItemVerdict::Inconclusive => 2,
        }
    }
}

impl fmt::Display for ItemVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Terminal machine exit code of one CI run.
///
/// The exit code is re-derived from the per-item evidence and never copied
/// from the raw child process exit code, so a child that exits `0` while
/// checks fail still produces a non-zero CI exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CiExitCode {
    /// Every item passed and the run was complete with full coverage.
    Pass,
    /// At least one item exceeded a regression threshold.
    RegressionExceeded,
    /// At least one item was inconclusive (limit, cancel, missing page,
    /// unknown rule version, short results, or empty sample set).
    InconclusiveGap,
    /// Input could not be processed or the runtime failed.
    InputOrRuntimeError,
}

impl CiExitCode {
    /// Numeric CI exit code (`0`, `1`, `2`, `3`).
    pub fn as_i32(self) -> i32 {
        match self {
            CiExitCode::Pass => 0,
            CiExitCode::RegressionExceeded => 1,
            CiExitCode::InconclusiveGap => 2,
            CiExitCode::InputOrRuntimeError => 3,
        }
    }

    /// Snake-case exit-code name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            CiExitCode::Pass => "pass",
            CiExitCode::RegressionExceeded => "regression_exceeded",
            CiExitCode::InconclusiveGap => "inconclusive_gap",
            CiExitCode::InputOrRuntimeError => "input_or_runtime_error",
        }
    }
}

impl fmt::Display for CiExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ephemeral execution evidence for one comparison item.
///
/// Every field here is host- and run-specific. [`strip_ephemeral`] removes all
/// of it from the semantic form of a [`CiVerdict`], so cold/warm timings,
/// concurrent task order, temp roots and retry attempts can never change the
/// rendered report or the [`CiVerdict::semantic_digest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralExecution {
    /// Wall-clock milliseconds of the cold (first) execution, when measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_ms: Option<u64>,
    /// Wall-clock milliseconds of the warm (cached) execution, when measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_ms: Option<u64>,
    /// Temporary root directory the item was executed under, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_root: Option<String>,
    /// How many times the item was retried in this run, when tracked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_attempts: Option<u32>,
}

/// Machine verdict of one comparison item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemReport {
    /// Stable item label (for example a sample-set name); not an internal
    /// task or gate identifier.
    pub id: String,
    /// Human-readable description for reports.
    pub name: String,
    /// Per-item machine verdict.
    pub verdict: ItemVerdict,
    /// Child-process checks attributed to this item.
    pub checks: Vec<RawChildCheck>,
    /// Effective-rule receipt of the item, when negotiated rules ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_rules: Option<EffectiveRulesReceipt>,
    /// Content digest of the item's result evidence, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_digest: Option<String>,
    /// Ephemeral execution evidence; stripped from semantic digests and
    /// rendered reports.
    pub ephemeral: EphemeralExecution,
}

/// Deterministic machine verdict of one CI run.
///
/// Regression findings and coverage gaps are independent: a run that both
/// exceeds a regression threshold and carries an inconclusive gap reports
/// both, and the exit code is [`CiExitCode::RegressionExceeded`] (the most
/// severe class present).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiVerdict {
    /// Report schema version, always [`CI_VERDICT_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Raw child-process exit code, retained verbatim even when the derived
    /// exit code differs.
    pub raw_child_exit: i32,
    /// Raw child-process stdout, retained verbatim.
    pub raw_child_stdout: String,
    /// Raw child-process stderr, retained verbatim.
    pub raw_child_stderr: String,
    /// Derived machine exit code of the run.
    pub exit_code: CiExitCode,
    /// Total number of comparison items in the run.
    pub item_count: usize,
    /// Items whose verdict is [`ItemVerdict::Pass`].
    pub passed_items: usize,
    /// Items whose verdict is [`ItemVerdict::Regression`].
    pub failed_items: usize,
    /// Items whose verdict is [`ItemVerdict::Inconclusive`].
    pub inconclusive_items: usize,
    /// Regression findings, sorted by `(item_id, check_id)`.
    pub findings: Vec<CiFinding>,
    /// Inconclusive gaps, sorted by `(item_id, code)`.
    pub gaps: Vec<CiGap>,
    /// Per-item verdicts, sorted by `id`.
    pub items: Vec<ItemReport>,
    /// Semantic digest (`blake3:<hex>` style content revision) of the
    /// ephemeral-stripped verdict; identical inputs always hash identically
    /// regardless of cold/warm timings, concurrent task order, temp roots or
    /// retry attempts.
    pub semantic_digest: String,
}

/// Aggregate of the per-run verdict inputs supplied by the CI harness.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CiRunInput {
    /// Raw child-process exit code, retained verbatim on the verdict.
    pub raw_child_exit: i32,
    /// Raw child-process stdout, retained verbatim.
    pub raw_child_stdout: String,
    /// Raw child-process stderr, retained verbatim.
    pub raw_child_stderr: String,
    /// Whether the raw child process itself failed (non-zero exit, crash, or
    /// spawn failure). Any such failure forces [`CiExitCode::InputOrRuntimeError`].
    pub child_failed: bool,
    /// Optional child failure reason for run-level findings.
    pub child_failure_reason: Option<String>,
    /// Per-item comparison evidence.
    pub items: Vec<ItemReport>,
}

/// Errors produced while writing a CI report to disk.
#[derive(Debug)]
pub enum CiReportError {
    /// The verdict could not be serialized.
    Serialize(String),
    /// The rendered report could not be written to the target path.
    Io(std::io::Error),
}

impl fmt::Display for CiReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CiReportError::Serialize(message) => {
                write!(f, "verdict serialization failed: {message}")
            }
            CiReportError::Io(error) => write!(f, "report write failed: {error}"),
        }
    }
}

impl std::error::Error for CiReportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CiReportError::Serialize(_) => None,
            CiReportError::Io(error) => Some(error),
        }
    }
}

/// Derive the deterministic [`CiVerdict`] of one CI run.
///
/// # Verdict rules
///
/// * An item is [`ItemVerdict::Regression`] when it has at least one failing
///   check (ran but not passed, or not run) and no inconclusive check.
/// * An item is [`ItemVerdict::Inconclusive`] when any of its checks carries
///   an inconclusive failure reason ([`GapCode`]), or when its result
///   evidence is missing.
/// * A run-level child failure (or a non-zero raw child exit) forces
///   [`CiExitCode::InputOrRuntimeError`] regardless of item verdicts; an
///   empty sample set forces [`CiExitCode::InconclusiveGap`] with the
///   [`GapCode::EmptySampleSet`] machine reason.
/// * Otherwise the exit code is [`CiExitCode::RegressionExceeded`] when any
///   regression finding exists, else [`CiExitCode::InconclusiveGap`] when any
///   inconclusive gap exists, else [`CiExitCode::Pass`].
///
/// # Evidence
///
/// `raw_child_exit`, `raw_child_stdout` and `raw_child_stderr` are retained
/// verbatim on the verdict; they never influence the derived exit code. The
/// `semantic_digest` hashes the ephemeral-stripped canonical form, so item
/// declaration order, cold/warm timings, temp roots and retry attempts do not
/// change it, while any verdict, finding, gap, check or digest change does.
#[must_use]
pub fn compute_verdict(input: &CiRunInput) -> CiVerdict {
    let mut items = input.items.clone();
    items.sort_by(|a, b| a.id.cmp(&b.id));

    let mut findings: Vec<CiFinding> = Vec::new();
    let mut gaps: Vec<CiGap> = Vec::new();
    let mut passed_items = 0usize;
    let mut failed_items = 0usize;
    let mut inconclusive_items = 0usize;

    for item in &mut items {
        let mut item_regression = false;
        let mut item_inconclusive = false;

        for check in &item.checks {
            if check.ran && check.passed {
                continue;
            }
            let gap_code = check
                .failure_reason
                .as_deref()
                .and_then(GapCode::from_child_reason);
            match gap_code {
                Some(code) => {
                    item_inconclusive = true;
                    gaps.push(CiGap {
                        item_id: Some(item.id.clone()),
                        code,
                        detail: format!(
                            "check `{}` inconclusive: {}",
                            check.id,
                            check.failure_reason.as_deref().unwrap_or_default()
                        ),
                    });
                }
                None => {
                    item_regression = true;
                    let kind = if check.ran {
                        FailureKind::CheckFailed
                    } else {
                        FailureKind::NotRun
                    };
                    findings.push(CiFinding {
                        item_id: Some(item.id.clone()),
                        check_id: check.id.clone(),
                        kind,
                        detail: match &check.failure_reason {
                            Some(reason) if !reason.is_empty() => reason.clone(),
                            _ => format!("check `{}` did not pass", check.id),
                        },
                    });
                }
            }
        }

        // A result item without evidence cannot be concluded.
        if item.result_digest.is_none() && !item_inconclusive {
            item_inconclusive = true;
            gaps.push(CiGap {
                item_id: Some(item.id.clone()),
                code: GapCode::ShortResults,
                detail: "item carries no result evidence digest".to_string(),
            });
        }

        let verdict = if item_inconclusive {
            ItemVerdict::Inconclusive
        } else if item_regression {
            ItemVerdict::Regression
        } else {
            ItemVerdict::Pass
        };
        item.verdict = verdict;
        match verdict {
            ItemVerdict::Pass => passed_items += 1,
            ItemVerdict::Regression => failed_items += 1,
            ItemVerdict::Inconclusive => inconclusive_items += 1,
        }
    }

    let mut run_level_gaps: Vec<CiGap> = Vec::new();
    if input.items.is_empty() {
        run_level_gaps.push(CiGap {
            item_id: None,
            code: GapCode::EmptySampleSet,
            detail: "the run has no sample items to compare".to_string(),
        });
    }
    if input.child_failed {
        let detail = input
            .child_failure_reason
            .clone()
            .unwrap_or_else(|| "child process failed".to_string());
        findings.push(CiFinding {
            item_id: None,
            check_id: "child_process".to_string(),
            kind: FailureKind::ChildFailure,
            detail: detail.clone(),
        });
        run_level_gaps.push(CiGap {
            item_id: None,
            code: GapCode::ShortResults,
            detail: format!("child process failed: {detail}"),
        });
    }

    findings.sort_by(|a, b| (&a.item_id, &a.check_id).cmp(&(&b.item_id, &b.check_id)));
    gaps.extend(run_level_gaps);
    gaps.sort_by(|a, b| (&a.item_id, a.code.as_str()).cmp(&(&b.item_id, b.code.as_str())));

    let exit_code = if input.child_failed || input.raw_child_exit != 0 {
        CiExitCode::InputOrRuntimeError
    } else if !findings.is_empty() {
        CiExitCode::RegressionExceeded
    } else if !gaps.is_empty() || items.is_empty() {
        CiExitCode::InconclusiveGap
    } else {
        CiExitCode::Pass
    };

    let verdict = CiVerdict {
        schema_version: CI_VERDICT_SCHEMA_VERSION.to_string(),
        raw_child_exit: input.raw_child_exit,
        raw_child_stdout: input.raw_child_stdout.clone(),
        raw_child_stderr: input.raw_child_stderr.clone(),
        exit_code,
        item_count: items.len(),
        passed_items,
        failed_items,
        inconclusive_items,
        findings,
        gaps,
        items,
        semantic_digest: String::new(),
    };
    verdict.with_digest()
}

/// Convert a negotiated engine-rule receipt summary into a canonical
/// [`EffectiveRulesReceipt`].
///
/// The engine summary stores per-rule status as a string and rule parameters
/// as an already-canonicalized JSON string; this helper re-canonicalizes the
/// parameters and rebuilds the receipt so the CI verdict carries the same
/// digest invariants as [`build_effective_receipt`]. Unknown status strings
/// become [`RuleExecutionStatus::NotExecuted`], which blocks equivalence
/// claims by construction.
#[must_use]
pub fn effective_rules_from_summary(
    summary: &crate::EffectiveRuleReceiptSummary,
) -> EffectiveRulesReceipt {
    let items: Vec<RuleItemReceipt> = summary
        .rules
        .iter()
        .map(|rule| RuleItemReceipt {
            id: rule.id.clone(),
            version: rule.version.clone(),
            required: rule.required,
            scope: rule.scope.clone(),
            canonical_json: canonical_rule_json(&rule.canonical_json),
            status: match rule.status.as_str() {
                "executed" => RuleExecutionStatus::Executed,
                "zero_matches" => RuleExecutionStatus::ZeroMatches,
                "skipped_no_comparable_values" => RuleExecutionStatus::SkippedNoComparableValues,
                "explicitly_ignored" => RuleExecutionStatus::ExplicitlyIgnored,
                _ => RuleExecutionStatus::NotExecuted,
            },
            matched_count: rule.matched_count,
            ignored_scopes: rule.ignored_scopes.clone(),
            raw_ref: rule.raw_ref.clone(),
            rejection_reason: rule.rejection_reason.clone(),
        })
        .collect();
    build_effective_receipt(items, summary.ignored_ranges.clone())
}

/// Strip all ephemeral execution evidence from a verdict (in place).
///
/// Removes cold/warm timings, temp roots and retry attempts from every item's
/// [`EphemeralExecution`]. The verdict's semantic content (verdicts, findings,
/// gaps, checks, digests) is untouched.
pub fn strip_ephemeral(verdict: &mut CiVerdict) {
    for item in &mut verdict.items {
        item.ephemeral = EphemeralExecution::default();
    }
}

/// Canonical JSON of a verdict with all ephemeral evidence stripped.
///
/// Object keys are sorted recursively and cold/warm timings, temp roots and
/// retry attempts are removed, so the output is identical for runs that differ
/// only in host timing, concurrent task order, temp roots or retry counts.
/// Items are NOT reordered here: [`compute_verdict`] sorts them by `id`
/// before the verdict is produced, and re-sorting at render time could mask a
/// verdict that was tampered with after computation.
#[must_use]
pub fn canonical_semantic_json(verdict: &CiVerdict) -> String {
    let mut stripped = verdict.clone();
    strip_ephemeral(&mut stripped);
    let mut value = serde_json::to_value(&stripped)
        .unwrap_or_else(|error| serde_json::json!({"serialization_error": error.to_string()}));
    sort_value_keys(&mut value);
    value.to_string()
}

/// Semantic digest of a verdict (`blake3:<hex>`).
///
/// Computed over [`canonical_semantic_json`]; stable across item declaration
/// order and ephemeral evidence, and changed by any semantic field.
#[must_use]
pub fn semantic_digest_of(verdict: &CiVerdict) -> String {
    crate::ContentRevision::of_bytes(canonical_semantic_json(verdict).as_bytes()).0
}

impl CiVerdict {
    /// Return a copy of this verdict with a freshly computed
    /// [`semantic_digest`](Self::semantic_digest).
    #[must_use]
    pub fn with_digest(self) -> CiVerdict {
        let digest = semantic_digest_of(&self);
        let mut verdict = self;
        verdict.semantic_digest = digest;
        verdict
    }
}

/// Render a verdict as deterministic JSON (pretty-printed, sorted keys).
///
/// # Errors
///
/// Returns [`CiReportError::Serialize`] when the verdict cannot be
/// serialized.
pub fn render_json(verdict: &CiVerdict) -> Result<String, CiReportError> {
    let canonical = canonical_semantic_json(verdict);
    let value: serde_json::Value = serde_json::from_str(&canonical)
        .map_err(|error| CiReportError::Serialize(error.to_string()))?;
    serde_json::to_string_pretty(&value)
        .map_err(|error| CiReportError::Serialize(error.to_string()))
}

/// Render a verdict as deterministic Markdown.
///
/// Items appear in sorted id order; ephemeral timings never appear in the
/// output. Regression findings and coverage gaps are both listed when
/// present.
#[must_use]
pub fn render_markdown(verdict: &CiVerdict) -> String {
    let mut out = String::new();
    out.push_str("# CI Verdict Report\n\n");
    out.push_str(&format!("- schema: {}\n", verdict.schema_version));
    out.push_str(&format!(
        "- exit_code: {} ({})\n",
        verdict.exit_code.as_i32(),
        verdict.exit_code.as_str()
    ));
    out.push_str(&format!("- raw_child_exit: {}\n", verdict.raw_child_exit));
    out.push_str(&format!(
        "- items: {} total, {} passed, {} failed, {} inconclusive\n",
        verdict.item_count, verdict.passed_items, verdict.failed_items, verdict.inconclusive_items
    ));
    out.push_str(&format!("- semantic_digest: {}\n", verdict.semantic_digest));

    out.push_str("\n## Items\n\n");
    if verdict.items.is_empty() {
        out.push_str("No sample items were compared.\n");
    } else {
        out.push_str("| id | name | verdict | result_digest |\n");
        out.push_str("| --- | --- | --- | --- |\n");
        for item in &verdict.items {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                escape_md(&item.id),
                escape_md(&item.name),
                item.verdict.as_str(),
                item.result_digest.as_deref().unwrap_or("-")
            ));
        }
    }

    out.push_str("\n## Regression Findings\n\n");
    if verdict.findings.is_empty() {
        out.push_str("None.\n");
    } else {
        out.push_str("| item | check | kind | detail |\n");
        out.push_str("| --- | --- | --- | --- |\n");
        for finding in &verdict.findings {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                finding.item_id.as_deref().unwrap_or("-"),
                escape_md(&finding.check_id),
                finding_kind_str(finding.kind),
                escape_md(&finding.detail)
            ));
        }
    }

    out.push_str("\n## Coverage Gaps\n\n");
    if verdict.gaps.is_empty() {
        out.push_str("None.\n");
    } else {
        out.push_str("| item | code | detail |\n");
        out.push_str("| --- | --- | --- |\n");
        for gap in &verdict.gaps {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                gap.item_id.as_deref().unwrap_or("-"),
                gap.code.as_str(),
                escape_md(&gap.detail)
            ));
        }
    }

    out
}

/// Render a verdict as deterministic JUnit XML.
///
/// One `<testcase>` per item (in sorted id order); failing items emit
/// `<failure>` children and inconclusive items emit `<skipped>` children
/// carrying the machine reason codes. Ephemeral timings never appear.
#[must_use]
pub fn render_junit_xml(verdict: &CiVerdict) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(&format!(
        "<testsuite name=\"diffspan-ci-verdict\" tests=\"{}\" failures=\"{}\" skipped=\"{}\">\n",
        verdict.item_count, verdict.failed_items, verdict.inconclusive_items
    ));
    for item in &verdict.items {
        out.push_str(&format!(
            "  <testcase classname=\"diffspan.ci\" name=\"{}\">\n",
            escape_xml(&item.id)
        ));
        match item.verdict {
            ItemVerdict::Pass => {}
            ItemVerdict::Regression => {
                let detail = verdict
                    .findings
                    .iter()
                    .find(|finding| finding.item_id.as_deref() == Some(item.id.as_str()))
                    .map(|finding| finding.detail.clone())
                    .unwrap_or_else(|| "regression".to_string());
                out.push_str(&format!(
                    "    <failure message=\"{}\"/>\n",
                    escape_xml(&detail)
                ));
            }
            ItemVerdict::Inconclusive => {
                let codes: Vec<String> = verdict
                    .gaps
                    .iter()
                    .filter(|gap| gap.item_id.as_deref() == Some(item.id.as_str()))
                    .map(|gap| gap.code.as_str().to_string())
                    .collect();
                let message = if codes.is_empty() {
                    "inconclusive".to_string()
                } else {
                    codes.join(",")
                };
                out.push_str(&format!(
                    "    <skipped message=\"{}\"/>\n",
                    escape_xml(&message)
                ));
            }
        }
        out.push_str("  </testcase>\n");
    }
    out.push_str("</testsuite>\n");
    out
}

/// Render a verdict in the requested format and write it to `path`.
///
/// # Errors
///
/// Returns [`CiReportError::Serialize`] when rendering fails and
/// [`CiReportError::Io`] when the write fails. The caller must treat any
/// error as a failed CI step; a report is never written silently.
pub fn write_report(
    verdict: &CiVerdict,
    path: &Path,
    format: ReportFormat,
) -> Result<(), CiReportError> {
    let rendered = match format {
        ReportFormat::Json => render_json(verdict)?,
        ReportFormat::Markdown => render_markdown(verdict),
        ReportFormat::JunitXml => render_junit_xml(verdict),
    };
    let mut file = std::fs::File::create(path).map_err(CiReportError::Io)?;
    file.write_all(rendered.as_bytes())
        .map_err(CiReportError::Io)?;
    file.flush().map_err(CiReportError::Io)?;
    Ok(())
}

/// Output format of [`write_report`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportFormat {
    /// Deterministic pretty-printed JSON with sorted keys.
    Json,
    /// Deterministic Markdown summary.
    Markdown,
    /// Deterministic JUnit XML.
    JunitXml,
}

/// Sort object keys of a JSON value recursively (arrays keep order).
fn sort_value_keys(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(String, serde_json::Value)> =
                std::mem::take(map).into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (_key, child) in entries.iter_mut() {
                sort_value_keys(child);
            }
            *map = entries.into_iter().collect();
        }
        serde_json::Value::Array(items) => {
            for child in items.iter_mut() {
                sort_value_keys(child);
            }
        }
        _ => {}
    }
}

fn finding_kind_str(kind: FailureKind) -> &'static str {
    match kind {
        FailureKind::CheckFailed => "check_failed",
        FailureKind::NotRun => "not_run",
        FailureKind::ChildFailure => "child_failure",
    }
}

fn escape_md(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn escape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(id: &str, ran: bool, passed: bool, reason: Option<&str>) -> RawChildCheck {
        RawChildCheck {
            id: id.to_string(),
            name: format!("check {id}"),
            ran,
            passed,
            failure_reason: reason.map(str::to_string),
        }
    }

    fn item(id: &str, checks: Vec<RawChildCheck>) -> ItemReport {
        ItemReport {
            id: id.to_string(),
            name: format!("item {id}"),
            verdict: ItemVerdict::Pass,
            checks,
            effective_rules: None,
            result_digest: Some("blake3:abc".to_string()),
            ephemeral: EphemeralExecution::default(),
        }
    }

    fn passing_run() -> CiRunInput {
        let items = vec![
            item("b", vec![check("c1", true, true, None)]),
            item("a", vec![check("c1", true, true, None)]),
        ];
        CiRunInput {
            raw_child_exit: 0,
            raw_child_stdout: String::new(),
            raw_child_stderr: String::new(),
            child_failed: false,
            child_failure_reason: None,
            items,
        }
    }

    #[test]
    fn passing_run_yields_exit_zero() {
        let verdict = compute_verdict(&passing_run());
        assert_eq!(verdict.exit_code, CiExitCode::Pass);
        assert_eq!(verdict.exit_code.as_i32(), 0);
        assert_eq!(verdict.passed_items, 2);
        assert_eq!(verdict.findings.len(), 0);
        assert_eq!(verdict.gaps.len(), 0);
        assert_eq!(verdict.items[0].id, "a");
        assert_eq!(verdict.items[1].id, "b");
    }

    #[test]
    fn child_zero_with_two_of_six_failures_is_regression() {
        // 2 of 6 checks fail while the child process itself exits 0.
        let mut failing = item(
            "alpha",
            vec![
                check("c1", true, true, None),
                check("c2", true, true, None),
                check("c3", true, false, None),
                check("c4", true, true, None),
                check("c5", true, true, None),
                check("c6", true, false, Some("threshold exceeded")),
            ],
        );
        failing.result_digest = Some("blake3:def".to_string());
        let input = CiRunInput {
            raw_child_exit: 0,
            raw_child_stdout: "ok".to_string(),
            raw_child_stderr: String::new(),
            child_failed: false,
            child_failure_reason: None,
            items: vec![failing],
        };
        let verdict = compute_verdict(&input);
        assert_eq!(verdict.exit_code, CiExitCode::RegressionExceeded);
        assert_ne!(verdict.exit_code.as_i32(), 0);
        assert_eq!(verdict.raw_child_exit, 0);
        assert_eq!(verdict.findings.len(), 2);
        assert_eq!(verdict.failed_items, 1);
    }

    #[test]
    fn regression_and_gap_are_both_retained() {
        let input = CiRunInput {
            raw_child_exit: 0,
            raw_child_stdout: String::new(),
            raw_child_stderr: String::new(),
            child_failed: false,
            child_failure_reason: None,
            items: vec![item(
                "mixed",
                vec![
                    check("c1", true, false, None),
                    check("c2", true, false, Some("limit")),
                ],
            )],
        };
        let verdict = compute_verdict(&input);
        assert_eq!(verdict.exit_code, CiExitCode::RegressionExceeded);
        assert_eq!(verdict.findings.len(), 1);
        assert_eq!(verdict.gaps.len(), 1);
        assert_eq!(verdict.gaps[0].code, GapCode::Limit);
    }

    #[test]
    fn all_gap_reasons_map_to_distinct_codes_and_exit_two() {
        for (reason, expected) in [
            ("limit", GapCode::Limit),
            ("cancel", GapCode::Cancel),
            ("missing_page", GapCode::MissingPage),
            ("unknown_rule_version", GapCode::UnknownRuleVersion),
            ("short_results", GapCode::ShortResults),
            ("empty_sample_set", GapCode::EmptySampleSet),
        ] {
            let verdict = compute_verdict(&CiRunInput {
                raw_child_exit: 0,
                raw_child_stdout: String::new(),
                raw_child_stderr: String::new(),
                child_failed: false,
                child_failure_reason: None,
                items: vec![item("g", vec![check("c1", true, false, Some(reason))])],
            });
            assert_eq!(verdict.exit_code, CiExitCode::InconclusiveGap, "{reason}");
            assert_eq!(verdict.exit_code.as_i32(), 2, "{reason}");
            assert_eq!(verdict.gaps[0].code, expected, "{reason}");
            assert_eq!(verdict.gaps[0].item_id.as_deref(), Some("g"));
        }
        // Distinct machine reason codes across the six gap classes.
        let codes: std::collections::HashSet<&str> =
            ALL_GAP_CODES.iter().map(|code| code.as_str()).collect();
        assert_eq!(codes.len(), ALL_GAP_CODES.len());
    }

    #[test]
    fn empty_sample_set_is_inconclusive_gap() {
        let verdict = compute_verdict(&CiRunInput::default());
        assert_eq!(verdict.exit_code, CiExitCode::InconclusiveGap);
        assert_eq!(verdict.gaps.len(), 1);
        assert_eq!(verdict.gaps[0].code, GapCode::EmptySampleSet);
        assert_eq!(verdict.gaps[0].item_id, None);
    }

    #[test]
    fn non_zero_raw_child_exit_forces_input_or_runtime_error() {
        let mut input = passing_run();
        input.raw_child_exit = 7;
        let verdict = compute_verdict(&input);
        assert_eq!(verdict.exit_code, CiExitCode::InputOrRuntimeError);
        assert_eq!(verdict.exit_code.as_i32(), 3);
        assert_eq!(verdict.raw_child_exit, 7);
    }

    #[test]
    fn missing_result_digest_is_short_results_gap() {
        let mut item = item("no-evidence", vec![check("c1", true, true, None)]);
        item.result_digest = None;
        let verdict = compute_verdict(&CiRunInput {
            raw_child_exit: 0,
            raw_child_stdout: String::new(),
            raw_child_stderr: String::new(),
            child_failed: false,
            child_failure_reason: None,
            items: vec![item],
        });
        assert_eq!(verdict.exit_code, CiExitCode::InconclusiveGap);
        assert_eq!(verdict.gaps[0].code, GapCode::ShortResults);
        assert_eq!(verdict.items[0].verdict, ItemVerdict::Inconclusive);
    }

    #[test]
    fn semantic_digest_ignores_declaration_order_and_ephemeral() {
        let base = passing_run();
        let a = compute_verdict(&base);

        let mut reordered = passing_run();
        reordered.items.reverse();
        let b = compute_verdict(&reordered);
        assert_eq!(a.semantic_digest, b.semantic_digest);

        let mut timed = compute_verdict(&base);
        for item in &mut timed.items {
            item.ephemeral = EphemeralExecution {
                cold_ms: Some(120),
                warm_ms: Some(5),
                temp_root: Some("/tmp/run-xyz".to_string()),
                retry_attempts: Some(2),
            };
        }
        let mut c = timed.clone();
        strip_ephemeral(&mut c);
        assert_eq!(a.semantic_digest, c.semantic_digest);
        // The rendered JSON carries no ephemeral evidence either.
        let json = render_json(&timed).unwrap();
        assert!(!json.contains("cold_ms"));
        assert!(!json.contains("temp_root"));
        assert!(!json.contains("retry_attempts"));
    }

    #[test]
    fn semantic_digest_flips_on_verdict_change() {
        let base = compute_verdict(&passing_run());
        let mut changed = base.clone();
        changed.items[0].verdict = ItemVerdict::Regression;
        assert_ne!(base.semantic_digest, semantic_digest_of(&changed));
    }

    #[test]
    fn semantic_digest_flips_on_digest_change() {
        let base = compute_verdict(&passing_run());
        let mut input = passing_run();
        input.items[1].result_digest = Some("blake3:other".to_string());
        let changed = compute_verdict(&input);
        assert_ne!(base.semantic_digest, changed.semantic_digest);
    }

    #[test]
    fn renderers_agree_across_orders_and_never_leak_ephemeral() {
        let base = compute_verdict(&passing_run());

        let mut timed = compute_verdict(&passing_run());
        for item in &mut timed.items {
            item.ephemeral = EphemeralExecution {
                cold_ms: Some(99),
                warm_ms: Some(1),
                temp_root: Some("C:\\temp\\abc".to_string()),
                retry_attempts: Some(3),
            };
        }
        let md = render_markdown(&timed);
        assert!(!md.contains("99"));
        assert!(!md.contains("C:\\temp\\abc"));
        assert!(!md.contains("retry"));

        let json_a = render_json(&base).unwrap();
        let json_b = render_json(&timed).unwrap();
        assert_eq!(json_a, json_b);

        let mut reversed = passing_run();
        reversed.items.reverse();
        let verdict_rev = compute_verdict(&reversed);
        assert_eq!(render_json(&verdict_rev).unwrap(), json_a);
        assert_eq!(render_markdown(&verdict_rev), md);
        assert_eq!(render_junit_xml(&verdict_rev), render_junit_xml(&timed));
    }

    #[test]
    fn write_report_fails_on_missing_parent_directory() {
        let verdict = compute_verdict(&passing_run());
        let missing = std::env::temp_dir().join("definitely-missing-dir-9f3k2");
        let target = missing.join("verdict.json");
        let error = write_report(&verdict, &target, ReportFormat::Json)
            .expect_err("write into a missing directory must fail");
        assert!(matches!(error, CiReportError::Io(_)));
    }

    #[test]
    fn write_report_roundtrips_json() {
        let verdict = compute_verdict(&passing_run());
        let unique = format!(
            "diff-sdk-ci-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("verdict.json");
        write_report(&verdict, &target, ReportFormat::Json).unwrap();
        let text = std::fs::read_to_string(&target).unwrap();
        let decoded: CiVerdict = serde_json::from_str(&text).unwrap();
        assert_eq!(decoded.exit_code, verdict.exit_code);
        assert_eq!(decoded.semantic_digest, verdict.semantic_digest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn junit_xml_marks_regression_and_skipped_items() {
        let input = CiRunInput {
            raw_child_exit: 0,
            raw_child_stdout: String::new(),
            raw_child_stderr: String::new(),
            child_failed: false,
            child_failure_reason: None,
            items: vec![
                item("ok", vec![check("c1", true, true, None)]),
                item("bad", vec![check("c1", true, false, None)]),
                item("gap", vec![check("c1", true, false, Some("cancel"))]),
            ],
        };
        let verdict = compute_verdict(&input);
        let xml = render_junit_xml(&verdict);
        assert!(xml.contains("<failure"));
        assert!(xml.contains("<skipped"));
        assert!(xml.contains("cancel"));
        assert!(!xml.contains("cold_ms"));
    }
}
