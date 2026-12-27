//! Multi-metric evaluation budget gates and per-sample regression attribution.
//!
//! This lane turns raw baseline-vs-candidate metric observations into a
//! machine-decidable release decision:
//!
//! * [`evaluate_metrics`] applies per-metric direction ([`MetricDirection`]),
//!   unit ([`MetricUnit`]) and allowed degradation budgets
//!   ([`MetricBudgetDecl`]) to one metric observation pair and computes the
//!   exact percentage-point delta and relative percentage delta without any
//!   rounding or unit confusion. A `HigherBetter` metric may not degrade by
//!   more than its `max_pp_degradation` / `max_relative_degradation` budget;
//!   a `LowerBetter` metric may not grow beyond it. When the baseline value
//!   is `0.0` the relative delta is `None` (no division by zero) and only the
//!   percentage-point budget applies. One metric blowing its budget
//!   (`MetricOutcome::Exceeded`) makes the whole run
//!   [`GateVerdict::Blocked`](GateVerdict::Blocked) regardless of every other
//!   metric improving. Supplying no declarations and no observations covers
//!   zero metrics and yields
//!   [`GateVerdict::InsufficientCoverage`](GateVerdict::InsufficientCoverage),
//!   never a pass.
//! * [`attribute_regression`] attributes a run-level metric change to
//!   per-sample / per-group / per-metric contributors, emitting the top-N
//!   contributors with bilateral baseline/candidate references while
//!   preserving the total contributor count and explicit completeness flags.
//!   An overall mean improvement never hides a critical-group regression: a
//!   group named in `critical_group_names` with a direction-adverse change is
//!   always reported. All-zero datasets, missing per-sample loss metrics,
//!   missing samples, truncated contributor output and threshold breaches
//!   coexisting can never produce an unconditional pass: zero samples
//!   (`sample_count == 0`) yield
//!   [`AttributionVerdict::InsufficientCoverage`](AttributionVerdict::InsufficientCoverage);
//!   otherwise the run verdict is either
//!   [`AttributionVerdict::Blocked`] (a breach exists) or
//!   [`AttributionVerdict::PassedIncompleteData`] (no breach, but data is
//!   incomplete). A plain [`AttributionVerdict::Passed`] requires complete
//!   data and no breaches.
//!
//! The gate report schema is [`EVAL_THRESHOLDS_SCHEMA_VERSION`]. The module
//! depends on `serde` and `std` only; sample payload alignment lives in the
//! `eval_baseline` lane and is not re-implemented here.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Version of the evaluation budget-gate report schema.
pub const EVAL_THRESHOLDS_SCHEMA_VERSION: &str = "diff-sdk/eval-thresholds/1";

/// Improvement direction a metric is judged under.
///
/// Direction decides which delta sign is an improvement: for a
/// [`MetricDirection::HigherBetter`] metric an increase is an improvement and
/// a decrease is degradation; for [`MetricDirection::LowerBetter`] the reverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricDirection {
    /// Larger values are better (for example accuracy).
    HigherBetter,
    /// Smaller values are better (for example latency, cost).
    LowerBetter,
}

impl MetricDirection {
    /// Snake-case direction name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            MetricDirection::HigherBetter => "higher_better",
            MetricDirection::LowerBetter => "lower_better",
        }
    }

    /// Whether a positive delta is an improvement under this direction.
    pub fn positive_is_improvement(self) -> bool {
        matches!(self, MetricDirection::HigherBetter)
    }
}

impl fmt::Display for MetricDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Unit a metric value is reported in.
///
/// The unit participates in unit-confusion prevention: a metric whose baseline
/// and candidate values are reported in different units (for example a
/// `PercentagePoints` baseline against a `Fraction` candidate) refuses
/// evaluation instead of silently mixing scales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricUnit {
    /// Percentage points on a `[0.0, 100.0]` scale (for example accuracy).
    PercentagePoints,
    /// Raw ratio in `[0.0, 1.0]`.
    Fraction,
    /// Wall-clock milliseconds (for example latency).
    Milliseconds,
    /// Counted tokens.
    Tokens,
    /// Monetary cost (for example per-run spend).
    CurrencyCost,
    /// Raw, unscaled value.
    Raw,
}

impl MetricUnit {
    /// Snake-case unit name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            MetricUnit::PercentagePoints => "percentage_points",
            MetricUnit::Fraction => "fraction",
            MetricUnit::Milliseconds => "milliseconds",
            MetricUnit::Tokens => "tokens",
            MetricUnit::CurrencyCost => "currency_cost",
            MetricUnit::Raw => "raw",
        }
    }
}

impl fmt::Display for MetricUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One metric observation recorded by a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricObservation {
    /// Stable metric name (for example `accuracy`); not an internal task or
    /// gate identifier.
    pub name: String,
    /// Observed metric value.
    pub value: f64,
    /// Unit the value is reported in.
    pub unit: MetricUnit,
}

/// One metric declared by a budget gate, with its direction and allowed
/// degradation budgets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricBudgetDecl {
    /// Stable metric name the budget applies to.
    pub name: String,
    /// Human-readable label for reports.
    pub label: String,
    /// Improvement direction of the metric.
    pub direction: MetricDirection,
    /// Unit both sides' values must be reported in.
    pub unit: MetricUnit,
    /// Largest allowed degradation, in percentage points
    /// (`candidate_value - baseline_value` under the direction sign). `None`
    /// means the percentage-point budget is unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pp_degradation: Option<f64>,
    /// Largest allowed degradation as a relative fraction of the baseline
    /// value (`0.05` means 5%). `None` means the relative budget is unbounded;
    /// a `0.0` baseline makes the relative delta undefined, in which case only
    /// the percentage-point budget applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_relative_degradation: Option<f64>,
}

/// One metric's baseline-vs-candidate observation pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricObservationPair {
    /// Stable metric name the pair belongs to.
    pub name: String,
    /// Baseline-side observation.
    pub baseline: MetricObservation,
    /// Candidate-side observation.
    pub candidate: MetricObservation,
}

/// Per-metric verdict of one budget evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricOutcome {
    /// No degradation, or degradation inside the allowed budget.
    WithinBudget,
    /// Degradation exceeded the allowed budget.
    Exceeded,
    /// The metric could not be evaluated (unit mismatch, non-finite value,
    /// missing declaration). This is never a pass.
    Invalid,
}

impl MetricOutcome {
    /// Snake-case outcome name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            MetricOutcome::WithinBudget => "within_budget",
            MetricOutcome::Exceeded => "exceeded",
            MetricOutcome::Invalid => "invalid",
        }
    }
}

impl fmt::Display for MetricOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which budget dimension a breach was measured against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetDimension {
    /// The percentage-point budget was breached.
    PercentagePoints,
    /// The relative (fraction-of-baseline) budget was breached.
    Relative,
}

impl BudgetDimension {
    /// Snake-case dimension name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetDimension::PercentagePoints => "percentage_points",
            BudgetDimension::Relative => "relative",
        }
    }
}

impl fmt::Display for BudgetDimension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One budget breach found by [`evaluate_metrics`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetBreach {
    /// Name of the breached metric.
    pub metric: String,
    /// Which budget dimension was breached.
    pub dimension: BudgetDimension,
    /// Observed degradation in percentage points (direction-aware, signed so
    /// positive means degradation).
    pub observed_pp: f64,
    /// Allowed degradation budget in percentage points, when declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_pp: Option<f64>,
    /// Observed degradation as a relative fraction of the baseline, when the
    /// baseline is non-zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_relative: Option<f64>,
    /// Allowed relative degradation budget, when declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_relative: Option<f64>,
    /// Human-readable explanation for reports.
    pub detail: String,
}

/// Result of one multi-metric budget evaluation.
///
/// The overall gate verdict is the most severe class present: any
/// [`MetricOutcome::Exceeded`] or [`MetricOutcome::Invalid`] metric yields
/// [`GateVerdict::Blocked`]; only when every metric is
/// [`MetricOutcome::WithinBudget`] is the verdict [`GateVerdict::Passed`].
/// When zero metrics are evaluated (no declarations and no observations), the
/// verdict is [`GateVerdict::InsufficientCoverage`]. Other metrics improving
/// never offsets a breached metric.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetGateReport {
    /// Report schema version (`diff-sdk/eval-thresholds/1`).
    pub schema_version: String,
    /// Overall gate verdict.
    pub verdict: GateVerdict,
    /// Per-metric evaluation results, sorted by metric name.
    pub metrics: Vec<MetricBudgetResult>,
    /// Budget breaches found, sorted by metric name then dimension.
    pub breaches: Vec<BudgetBreach>,
    /// Number of metrics evaluated.
    pub metric_count: usize,
    /// Number of metrics within budget.
    pub within_budget_count: usize,
    /// Number of metrics that exceeded their budget.
    pub exceeded_count: usize,
    /// Number of metrics that could not be evaluated.
    pub invalid_count: usize,
}

/// One metric's exact deltas and budget verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricBudgetResult {
    /// Stable metric name.
    pub name: String,
    /// Human-readable label.
    pub label: String,
    /// Improvement direction the metric is judged under.
    pub direction: MetricDirection,
    /// Unit both sides reported in.
    pub unit: MetricUnit,
    /// Baseline value.
    pub baseline_value: f64,
    /// Candidate value.
    pub candidate_value: f64,
    /// Exact percentage-point delta (`candidate - baseline`), unsigned by
    /// direction: positive means the value grew, negative means it shrank.
    pub delta_pp: f64,
    /// Exact relative percentage delta as a fraction of the baseline value
    /// (`(candidate - baseline) / baseline`), when the baseline is non-zero.
    /// `None` when the baseline is `0.0` (relative delta undefined) — never
    /// substituted with a fabricated number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative_delta: Option<f64>,
    /// Whether the delta is an improvement under the metric direction.
    pub improved: bool,
    /// Whether the delta is degradation under the metric direction (the
    /// complement of `improved` for non-zero deltas; `false` when the value
    /// is unchanged).
    pub degraded: bool,
    /// Largest allowed degradation in percentage points, when declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_pp: Option<f64>,
    /// Largest allowed relative degradation, when declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_relative: Option<f64>,
    /// Per-metric verdict.
    pub outcome: MetricOutcome,
    /// Breaches for this metric (empty when within budget or invalid).
    pub breaches: Vec<BudgetBreach>,
    /// Why the metric could not be evaluated, when `outcome` is
    /// [`MetricOutcome::Invalid`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
}

/// Overall machine verdict of a budget gate run.
///
/// [`GateVerdict::Passed`] is unconditional: it requires complete data and no
/// breaches. [`GateVerdict::PassedIncompleteData`],
/// [`GateVerdict::InsufficientCoverage`] and [`GateVerdict::Blocked`] are the
/// only non-pass outcomes; an all-zero dataset, missing loss metrics, missing
/// samples, truncated output, zero evaluated metrics or any threshold breach
/// can never yield a plain pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateVerdict {
    /// Every metric is within budget and the data is complete.
    Passed,
    /// No threshold was breached, but the data is incomplete (missing
    /// samples, missing metrics, truncated output or an empty dataset).
    PassedIncompleteData,
    /// No metric declarations and no metric observations were supplied, so
    /// zero metrics were evaluated. This is never a pass.
    InsufficientCoverage,
    /// At least one metric exceeded its budget or could not be evaluated.
    Blocked,
}

impl GateVerdict {
    /// Snake-case verdict name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            GateVerdict::Passed => "passed",
            GateVerdict::PassedIncompleteData => "passed_incomplete_data",
            GateVerdict::InsufficientCoverage => "insufficient_coverage",
            GateVerdict::Blocked => "blocked",
        }
    }

    /// Whether this verdict is an unconditional pass.
    pub fn is_unconditional_pass(self) -> bool {
        matches!(self, GateVerdict::Passed)
    }
}

impl fmt::Display for GateVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Evaluate one metric observation pair against its declared budget.
///
/// The percentage-point delta is computed exactly as
/// `candidate_value - baseline_value` (no rounding, no unit conversion), and
/// the relative delta exactly as `(candidate_value - baseline_value) /
/// baseline_value` when the baseline is non-zero. Direction decides which sign
/// counts as degradation:
///
/// * [`MetricDirection::HigherBetter`]: a negative delta degrades by
///   `-delta_pp` percentage points.
/// * [`MetricDirection::LowerBetter`]: a positive delta degrades by
///   `+delta_pp` percentage points.
///
/// A degradation breaches the gate when it strictly exceeds any declared
/// budget (`max_pp_degradation` in percentage points or
/// `max_relative_degradation` as a fraction of the baseline). A zero baseline
/// makes the relative delta `None`; only the percentage-point budget applies.
///
/// Unit confusion is refused: when the baseline and candidate units differ, or
/// a value is not finite, or the metric has no budget declaration, the result
/// is [`MetricOutcome::Invalid`] — never a pass.
#[must_use]
pub fn evaluate_metric(
    pair: &MetricObservationPair,
    decl: &MetricBudgetDecl,
) -> MetricBudgetResult {
    let mut breaches: Vec<BudgetBreach> = Vec::new();
    let mut invalid_reason: Option<String> = None;

    let unit_conflict = pair.baseline.unit != pair.candidate.unit;
    let non_finite = !pair.baseline.value.is_finite() || !pair.candidate.value.is_finite();
    if unit_conflict {
        invalid_reason = Some(format!(
            "unit mismatch: baseline `{}` vs candidate `{}`",
            pair.baseline.unit.as_str(),
            pair.candidate.unit.as_str()
        ));
    } else if non_finite {
        invalid_reason = Some("metric value is not finite".to_string());
    }

    let delta_pp = pair.candidate.value - pair.baseline.value;
    let relative_delta = if pair.baseline.value != 0.0 {
        Some(delta_pp / pair.baseline.value)
    } else {
        None
    };
    let improved = if decl.direction.positive_is_improvement() {
        delta_pp > 0.0
    } else {
        delta_pp < 0.0
    };
    let degraded = if decl.direction.positive_is_improvement() {
        delta_pp < 0.0
    } else {
        delta_pp > 0.0
    };

    let outcome = if invalid_reason.is_some() {
        MetricOutcome::Invalid
    } else if degraded {
        // Degradation magnitude: positive means worse under the direction.
        let degradation_pp = if decl.direction.positive_is_improvement() {
            -delta_pp
        } else {
            delta_pp
        };
        let degradation_relative = relative_delta.map(|relative| {
            if decl.direction.positive_is_improvement() {
                -relative
            } else {
                relative
            }
        });
        if let Some(allowed_pp) = decl.max_pp_degradation {
            if degradation_pp > allowed_pp {
                breaches.push(BudgetBreach {
                    metric: decl.name.clone(),
                    dimension: BudgetDimension::PercentagePoints,
                    observed_pp: degradation_pp,
                    allowed_pp: Some(allowed_pp),
                    observed_relative: degradation_relative,
                    allowed_relative: decl.max_relative_degradation,
                    detail: format!(
                        "`{}` degraded by {degradation_pp}pp, exceeding the {allowed_pp}pp budget",
                        decl.name
                    ),
                });
            }
        }
        if let (Some(allowed_relative), Some(observed_relative)) =
            (decl.max_relative_degradation, degradation_relative)
        {
            if observed_relative > allowed_relative {
                breaches.push(BudgetBreach {
                    metric: decl.name.clone(),
                    dimension: BudgetDimension::Relative,
                    observed_pp: degradation_pp,
                    allowed_pp: decl.max_pp_degradation,
                    observed_relative: Some(observed_relative),
                    allowed_relative: Some(allowed_relative),
                    detail: format!(
                        "`{}` degraded by {observed_relative} of baseline, exceeding the {allowed_relative} relative budget",
                        decl.name
                    ),
                });
            }
        }
        if breaches.is_empty() {
            MetricOutcome::WithinBudget
        } else {
            MetricOutcome::Exceeded
        }
    } else {
        MetricOutcome::WithinBudget
    };

    MetricBudgetResult {
        name: decl.name.clone(),
        label: decl.label.clone(),
        direction: decl.direction,
        unit: decl.unit,
        baseline_value: pair.baseline.value,
        candidate_value: pair.candidate.value,
        delta_pp,
        relative_delta,
        improved,
        degraded,
        allowed_pp: decl.max_pp_degradation,
        allowed_relative: decl.max_relative_degradation,
        outcome,
        breaches: breaches.clone(),
        invalid_reason,
    }
}

/// Evaluate every metric of a run against its declared budget.
///
/// # Verdict rules
///
/// * Any [`MetricOutcome::Exceeded`] or [`MetricOutcome::Invalid`] metric
///   makes the overall verdict [`GateVerdict::Blocked`]. Improvements on
///   other metrics never offset a breach.
/// * A metric observation without a budget declaration is
///   [`MetricOutcome::Invalid`] (`blocked`), never silently skipped.
/// * A declared budget without observations is not a breach; data
///   completeness for the run as a whole is judged by
///   [`attribute_regression`].
/// * When no declarations and no observations are supplied, zero metrics are
///   covered: the verdict is [`GateVerdict::InsufficientCoverage`], never
///   [`GateVerdict::Passed`]. Empty observations with at least one
///   declaration still classify each declared metric as
///   [`MetricOutcome::Invalid`] and therefore block.
///
/// Results are sorted by metric name; breaches are sorted by
/// `(metric, dimension)`.
#[must_use]
pub fn evaluate_metrics(
    decls: &[MetricBudgetDecl],
    pairs: &[MetricObservationPair],
) -> BudgetGateReport {
    let mut results: Vec<MetricBudgetResult> = Vec::new();
    let mut seen_names = std::collections::BTreeSet::new();

    for decl in decls {
        if !seen_names.insert(decl.name.as_str()) {
            continue;
        }
        match pairs.iter().find(|pair| pair.name == decl.name) {
            Some(pair) => results.push(evaluate_metric(pair, decl)),
            None => results.push(MetricBudgetResult {
                name: decl.name.clone(),
                label: decl.label.clone(),
                direction: decl.direction,
                unit: decl.unit,
                baseline_value: 0.0,
                candidate_value: 0.0,
                delta_pp: 0.0,
                relative_delta: None,
                improved: false,
                degraded: false,
                allowed_pp: decl.max_pp_degradation,
                allowed_relative: decl.max_relative_degradation,
                outcome: MetricOutcome::Invalid,
                breaches: Vec::new(),
                invalid_reason: Some("metric observation is missing".to_string()),
            }),
        }
    }
    for pair in pairs {
        if decls.iter().any(|decl| decl.name == pair.name) {
            continue;
        }
        results.push(MetricBudgetResult {
            name: pair.name.clone(),
            label: pair.name.clone(),
            direction: MetricDirection::HigherBetter,
            unit: pair.baseline.unit,
            baseline_value: pair.baseline.value,
            candidate_value: pair.candidate.value,
            delta_pp: pair.candidate.value - pair.baseline.value,
            relative_delta: if pair.baseline.value != 0.0 {
                Some((pair.candidate.value - pair.baseline.value) / pair.baseline.value)
            } else {
                None
            },
            improved: false,
            degraded: false,
            allowed_pp: None,
            allowed_relative: None,
            outcome: MetricOutcome::Invalid,
            breaches: Vec::new(),
            invalid_reason: Some("metric has no budget declaration".to_string()),
        });
    }
    results.sort_by(|a, b| a.name.cmp(&b.name));

    let mut breaches: Vec<BudgetBreach> = results
        .iter()
        .flat_map(|result| result.breaches.iter().cloned())
        .collect();
    breaches
        .sort_by(|a, b| (&a.metric, a.dimension.as_str()).cmp(&(&b.metric, b.dimension.as_str())));

    let exceeded_count = results
        .iter()
        .filter(|result| result.outcome == MetricOutcome::Exceeded)
        .count();
    let invalid_count = results
        .iter()
        .filter(|result| result.outcome == MetricOutcome::Invalid)
        .count();
    let within_budget_count = results.len() - exceeded_count - invalid_count;

    let verdict = if results.is_empty() {
        // Zero metric declarations and zero observations: nothing was
        // evaluated, so an empty gate must never pass.
        GateVerdict::InsufficientCoverage
    } else if exceeded_count > 0 || invalid_count > 0 {
        GateVerdict::Blocked
    } else {
        GateVerdict::Passed
    };

    BudgetGateReport {
        schema_version: EVAL_THRESHOLDS_SCHEMA_VERSION.to_string(),
        verdict,
        metric_count: results.len(),
        within_budget_count,
        exceeded_count,
        invalid_count,
        metrics: results,
        breaches,
    }
}

/// Group key of one per-sample contributor: `(group, metric)`.
///
/// The group is an arbitrary caller-assigned label (for example a sample
/// cohort name); it is never an internal task or gate identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ContributorKey {
    /// Group the sample belongs to.
    pub group: String,
    /// Metric the sample value belongs to.
    pub metric: String,
}

/// Direction-aware per-sample metric change of one group/metric.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContributorDelta {
    /// Contributor key this delta belongs to.
    pub key: ContributorKey,
    /// Direction the metric is judged under.
    pub direction: MetricDirection,
    /// Baseline-side mean value of the group/metric.
    pub baseline_mean: f64,
    /// Candidate-side mean value of the group/metric.
    pub candidate_mean: f64,
    /// Exact mean change (`candidate_mean - baseline_mean`).
    pub mean_delta: f64,
    /// Direction-aware degradation magnitude: positive means worse.
    pub degradation: f64,
    /// Whether the change is an improvement under the direction.
    pub improved: bool,
    /// Whether the change is degradation under the direction.
    pub degraded: bool,
    /// Number of baseline samples that carried this metric.
    pub baseline_sample_count: usize,
    /// Number of candidate samples that carried this metric.
    pub candidate_sample_count: usize,
    /// Whether the contributor's data is complete (both sides carried the
    /// metric for the same samples). Incomplete contributors are reported but
    /// flagged, never silently dropped.
    pub complete: bool,
    /// Bilateral reference: baseline sample ids that contributed, sorted.
    pub baseline_refs: Vec<String>,
    /// Bilateral reference: candidate sample ids that contributed, sorted.
    pub candidate_refs: Vec<String>,
}

/// One top-N contributor in an attribution report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContributorEntry {
    /// Zero-based rank in the contributor list (0 is the most severe).
    pub rank: usize,
    /// The attributed delta.
    pub delta: ContributorDelta,
}

/// One data-completeness flag of an attribution run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletenessFlag {
    /// No samples were supplied on either side.
    EmptyDataset,
    /// At least one baseline sample is missing on the candidate side.
    MissingSamples,
    /// At least one metric value is missing on a sample that should carry it.
    MissingLossMetrics,
    /// The contributor list was truncated to the requested top-N.
    TruncatedOutput,
    /// All-zero baseline and candidate values: no measurable change exists.
    AllZeroDataset,
}

impl CompletenessFlag {
    /// Snake-case flag name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            CompletenessFlag::EmptyDataset => "empty_dataset",
            CompletenessFlag::MissingSamples => "missing_samples",
            CompletenessFlag::MissingLossMetrics => "missing_loss_metrics",
            CompletenessFlag::TruncatedOutput => "truncated_output",
            CompletenessFlag::AllZeroDataset => "all_zero_dataset",
        }
    }
}

impl fmt::Display for CompletenessFlag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Overall verdict of an attribution run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionVerdict {
    /// Complete data and no regression: an unconditional pass.
    Passed,
    /// No regression, but the data is incomplete (see `completeness_flags`).
    PassedIncompleteData,
    /// Zero samples were supplied (`sample_count == 0`), so there is no
    /// evaluation coverage. This is never a pass.
    InsufficientCoverage,
    /// At least one contributor regressed beyond its budget, or a critical
    /// group regressed, or the data is too incomplete to conclude.
    Blocked,
}

impl AttributionVerdict {
    /// Snake-case verdict name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            AttributionVerdict::Passed => "passed",
            AttributionVerdict::PassedIncompleteData => "passed_incomplete_data",
            AttributionVerdict::InsufficientCoverage => "insufficient_coverage",
            AttributionVerdict::Blocked => "blocked",
        }
    }

    /// Whether this verdict is an unconditional pass.
    pub fn is_unconditional_pass(self) -> bool {
        matches!(self, AttributionVerdict::Passed)
    }
}

impl fmt::Display for AttributionVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-sample / per-group / per-metric attribution of a run-level metric
/// change.
///
/// The report always carries the total contributor count (before top-N
/// truncation), explicit completeness flags, and the top-N contributors with
/// bilateral baseline/candidate references. An overall mean improvement never
/// hides a critical-group regression: a group named in
/// [`AttributionInput::critical_group_names`] whose mean change is
/// direction-adverse is always present in `contributors` (even beyond the
/// top-N), and forces [`AttributionVerdict::Blocked`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalAttributionReport {
    /// Report schema version (`diff-sdk/eval-thresholds/1`).
    pub schema_version: String,
    /// Overall attribution verdict.
    pub verdict: AttributionVerdict,
    /// Total number of contributors before top-N truncation.
    pub total_contributor_count: usize,
    /// Number of contributors included in `contributors`.
    pub included_contributor_count: usize,
    /// Top-N contributors, ranked by degradation magnitude (most severe
    /// first); critical-group contributors are appended after the ranked
    /// contributors so they are never lost to truncation.
    pub contributors: Vec<ContributorEntry>,
    /// Explicit completeness flags (empty when the data is complete).
    pub completeness_flags: Vec<CompletenessFlag>,
    /// Run-level mean of the primary metric, per side, when a primary metric
    /// is declared. `None` when no samples exist.
    pub overall_mean_baseline: Option<f64>,
    /// Run-level candidate mean of the primary metric.
    pub overall_mean_candidate: Option<f64>,
    /// Direction-aware run-level mean change of the primary metric; positive
    /// means degradation. `None` when no samples exist.
    pub overall_mean_degradation: Option<f64>,
    /// Whether the overall mean improved under the primary metric's direction.
    pub overall_improved: bool,
    /// Human-readable attribution summary for reports.
    pub summary: String,
}

/// One per-sample metric observation of a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SampleMetricObservation {
    /// Stable sample identifier; a stable label, not an internal task or gate
    /// identifier.
    pub sample_id: String,
    /// Caller-assigned group label the sample belongs to.
    pub group: String,
    /// Metric name this observation belongs to.
    pub metric: String,
    /// Baseline-side value. `None` means the metric is missing on the
    /// baseline side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<f64>,
    /// Candidate-side value. `None` means the metric is missing on the
    /// candidate side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<f64>,
}

/// One metric the attribution run judges, with its direction, unit and the
/// per-metric degradation budget that makes a contributor a breach.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttributionMetricDecl {
    /// Stable metric name.
    pub name: String,
    /// Improvement direction.
    pub direction: MetricDirection,
    /// Unit the values are reported in.
    pub unit: MetricUnit,
    /// Largest allowed per-contributor degradation in percentage points.
    /// `None` means unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pp_degradation: Option<f64>,
    /// Largest allowed per-contributor relative degradation (fraction of the
    /// baseline mean). `None` means unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_relative_degradation: Option<f64>,
}

/// Full input of one attribution run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttributionInput {
    /// Metrics the attribution judges; the first entry is the primary metric
    /// whose run-level mean is reported on [`EvalAttributionReport`].
    pub metrics: Vec<AttributionMetricDecl>,
    /// Per-sample observations across all groups.
    pub samples: Vec<SampleMetricObservation>,
    /// Group names treated as critical: any direction-adverse change in one
    /// of these groups blocks the run regardless of the overall mean.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub critical_group_names: Vec<String>,
    /// How many contributors to include in the top-N list. `0` means every
    /// contributor is included (no truncation).
    pub top_n: usize,
}

/// Attribute a run-level metric change to per-sample / per-group /
/// per-metric contributors.
///
/// # Attribution rules
///
/// * Contributors are keyed by `(group, metric)`; each contributor's mean is
///   the arithmetic mean of the values its samples carry on each side, and
///   `degradation` is the direction-aware magnitude (`positive = worse`).
/// * A contributor is a breach when its degradation strictly exceeds the
///   metric's declared per-contributor budget (percentage points or relative
///   fraction of the baseline mean).
/// * Any breach, or any direction-adverse change in a
///   [`AttributionInput::critical_group_names`] group, forces
///   [`AttributionVerdict::Blocked`]; the overall mean improving never hides
///   it.
/// * Zero samples (`sample_count == 0`) yield
///   [`AttributionVerdict::InsufficientCoverage`], never a pass or
///   [`AttributionVerdict::PassedIncompleteData`], while the
///   [`CompletenessFlag::EmptyDataset`] flag is still reported.
/// * Incomplete data — an empty dataset, samples present on one side only,
///   missing per-sample loss metrics, an all-zero dataset, or a truncated
///   contributor list — forces
///   [`AttributionVerdict::PassedIncompleteData`] when nothing is blocked, so
///   the verdict is never an unconditional pass.
/// * `contributors` is ranked by degradation magnitude (most severe first),
///   capped at `top_n` when `top_n > 0`, with critical-group contributors
///   appended after the ranked list so truncation can never hide them. Every
///   entry carries bilateral `baseline_refs` / `candidate_refs` sample-id
///   references, and `total_contributor_count` always reflects the pre-
///   truncation total.
#[must_use]
pub fn attribute_regression(input: &AttributionInput) -> EvalAttributionReport {
    let mut flags: Vec<CompletenessFlag> = Vec::new();

    // Bucket per-sample observations by (group, metric).
    let mut buckets: BTreeMap<ContributorKey, Vec<&SampleMetricObservation>> = BTreeMap::new();
    for sample in &input.samples {
        let key = ContributorKey {
            group: sample.group.clone(),
            metric: sample.metric.clone(),
        };
        buckets.entry(key).or_default().push(sample);
    }

    if input.samples.is_empty() {
        flags.push(CompletenessFlag::EmptyDataset);
    }

    // Missing samples: a sample id present on one side but not the other.
    let mut baseline_ids: BTreeMap<&str, bool> = BTreeMap::new();
    let mut candidate_ids: BTreeMap<&str, bool> = BTreeMap::new();
    let mut missing_samples = false;
    let mut missing_loss_metrics = false;
    for sample in &input.samples {
        if sample.baseline.is_some() {
            *baseline_ids
                .entry(sample.sample_id.as_str())
                .or_insert(false) = true;
        }
        if sample.candidate.is_some() {
            *candidate_ids
                .entry(sample.sample_id.as_str())
                .or_insert(false) = true;
        }
        if sample.baseline.is_none() || sample.candidate.is_none() {
            missing_loss_metrics = true;
        }
    }
    for id in baseline_ids.keys() {
        if !candidate_ids.contains_key(*id) {
            missing_samples = true;
        }
    }
    for id in candidate_ids.keys() {
        if !baseline_ids.contains_key(*id) {
            missing_samples = true;
        }
    }
    if missing_samples {
        flags.push(CompletenessFlag::MissingSamples);
    }
    if missing_loss_metrics {
        flags.push(CompletenessFlag::MissingLossMetrics);
    }

    // Build contributors.
    let mut contributors: Vec<ContributorDelta> = Vec::new();
    let mut all_zero = !input.samples.is_empty();
    for (key, samples) in &buckets {
        let decl = input
            .metrics
            .iter()
            .find(|metric| metric.name == key.metric);
        let direction = decl
            .map(|metric| metric.direction)
            .unwrap_or(MetricDirection::HigherBetter);

        let baseline_values: Vec<f64> = samples
            .iter()
            .filter_map(|sample| sample.baseline)
            .collect();
        let candidate_values: Vec<f64> = samples
            .iter()
            .filter_map(|sample| sample.candidate)
            .collect();

        let baseline_mean = if baseline_values.is_empty() {
            0.0
        } else {
            baseline_values.iter().sum::<f64>() / baseline_values.len() as f64
        };
        let candidate_mean = if candidate_values.is_empty() {
            0.0
        } else {
            candidate_values.iter().sum::<f64>() / candidate_values.len() as f64
        };

        if samples.iter().any(|sample| {
            sample
                .baseline
                .zip(sample.candidate)
                .is_none_or(|(baseline, candidate)| baseline != 0.0 || candidate != 0.0)
        }) {
            all_zero = false;
        }

        let mean_delta = candidate_mean - baseline_mean;
        let degradation = if direction.positive_is_improvement() {
            -mean_delta
        } else {
            mean_delta
        };
        let improved = degradation < 0.0;
        let degraded = degradation > 0.0;

        let complete = !baseline_values.is_empty()
            && !candidate_values.is_empty()
            && baseline_values.len() == candidate_values.len();

        let mut baseline_refs: Vec<String> = samples
            .iter()
            .filter(|sample| sample.baseline.is_some())
            .map(|sample| sample.sample_id.clone())
            .collect();
        baseline_refs.sort();
        let mut candidate_refs: Vec<String> = samples
            .iter()
            .filter(|sample| sample.candidate.is_some())
            .map(|sample| sample.sample_id.clone())
            .collect();
        candidate_refs.sort();

        contributors.push(ContributorDelta {
            key: key.clone(),
            direction,
            baseline_mean,
            candidate_mean,
            mean_delta,
            degradation,
            improved,
            degraded,
            baseline_sample_count: baseline_values.len(),
            candidate_sample_count: candidate_values.len(),
            complete,
            baseline_refs,
            candidate_refs,
        });
    }

    if all_zero && !input.samples.is_empty() {
        flags.push(CompletenessFlag::AllZeroDataset);
    }

    // Rank by degradation magnitude (most severe first), then by key for
    // determinism.
    contributors.sort_by(|a, b| {
        b.degradation
            .partial_cmp(&a.degradation)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.key.cmp(&b.key))
    });

    let total_contributor_count = contributors.len();

    // Critical-group contributors are always reported; the rest are capped at
    // top_n.
    let critical: Vec<&ContributorDelta> = contributors
        .iter()
        .filter(|delta| {
            input
                .critical_group_names
                .iter()
                .any(|name| name == &delta.key.group)
        })
        .collect();
    let is_critical = |delta: &ContributorDelta| {
        input
            .critical_group_names
            .iter()
            .any(|name| name == &delta.key.group)
    };

    let mut included: Vec<ContributorDelta> = Vec::new();
    let mut truncated = false;
    if input.top_n == 0 {
        included = contributors.clone();
    } else {
        let mut ranked = 0usize;
        for delta in &contributors {
            if is_critical(delta) {
                continue;
            }
            if ranked < input.top_n {
                included.push((*delta).clone());
                ranked += 1;
            } else {
                truncated = true;
            }
        }
        // Append critical-group contributors after the ranked list so
        // truncation never hides them.
        for delta in critical {
            included.push((*delta).clone());
        }
    }
    if truncated {
        flags.push(CompletenessFlag::TruncatedOutput);
    }

    // Breach detection: per-contributor budget, plus any direction-adverse
    // change in a critical group.
    let mut blocked = false;
    for delta in &contributors {
        let decl = input
            .metrics
            .iter()
            .find(|metric| metric.name == delta.key.metric);
        if let Some(decl) = decl {
            if !delta.degraded {
                continue;
            }
            if let Some(allowed_pp) = decl.max_pp_degradation {
                if delta.degradation > allowed_pp {
                    blocked = true;
                }
            }
            if let Some(allowed_relative) = decl.max_relative_degradation {
                if delta.baseline_mean != 0.0 {
                    let relative = delta.degradation / delta.baseline_mean;
                    if relative > allowed_relative {
                        blocked = true;
                    }
                }
            }
        }
        if is_critical(delta) && delta.degraded {
            blocked = true;
        }
    }

    // Overall mean of the primary metric.
    let primary = input.metrics.first();
    let (overall_mean_baseline, overall_mean_candidate) = match primary {
        Some(decl) => {
            let baseline_values: Vec<f64> = input
                .samples
                .iter()
                .filter(|sample| sample.metric == decl.name)
                .filter_map(|sample| sample.baseline)
                .collect();
            let candidate_values: Vec<f64> = input
                .samples
                .iter()
                .filter(|sample| sample.metric == decl.name)
                .filter_map(|sample| sample.candidate)
                .collect();
            let baseline_mean = if baseline_values.is_empty() {
                None
            } else {
                Some(baseline_values.iter().sum::<f64>() / baseline_values.len() as f64)
            };
            let candidate_mean = if candidate_values.is_empty() {
                None
            } else {
                Some(candidate_values.iter().sum::<f64>() / candidate_values.len() as f64)
            };
            (baseline_mean, candidate_mean)
        }
        None => (None, None),
    };
    let overall_mean_degradation = match (overall_mean_baseline, overall_mean_candidate) {
        (Some(baseline), Some(candidate)) => Some(match primary {
            Some(decl) if decl.direction.positive_is_improvement() => baseline - candidate,
            Some(_) | None => candidate - baseline,
        }),
        _ => None,
    };
    let overall_improved = overall_mean_degradation.is_some_and(|degradation| degradation < 0.0);

    let verdict = if input.samples.is_empty() {
        // Zero samples: there is no coverage to conclude anything from, so an
        // empty attribution must never be reported as a pass (nor as
        // incomplete-data pass).
        AttributionVerdict::InsufficientCoverage
    } else if blocked {
        AttributionVerdict::Blocked
    } else if flags.is_empty() {
        AttributionVerdict::Passed
    } else {
        AttributionVerdict::PassedIncompleteData
    };

    let summary = if input.samples.is_empty() {
        "insufficient coverage: no samples supplied; evaluation is blocked".to_string()
    } else if blocked {
        "regression or critical-group degradation detected; run is blocked".to_string()
    } else if flags.is_empty() {
        "no regression detected; data is complete".to_string()
    } else {
        format!(
            "no regression detected; data is incomplete ({})",
            flags
                .iter()
                .map(|flag| flag.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    EvalAttributionReport {
        schema_version: EVAL_THRESHOLDS_SCHEMA_VERSION.to_string(),
        verdict,
        total_contributor_count,
        included_contributor_count: included.len(),
        contributors: included
            .into_iter()
            .enumerate()
            .map(|(rank, delta)| ContributorEntry { rank, delta })
            .collect(),
        completeness_flags: flags,
        overall_mean_baseline,
        overall_mean_candidate,
        overall_mean_degradation,
        overall_improved,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decl(name: &str) -> MetricBudgetDecl {
        MetricBudgetDecl {
            name: name.to_string(),
            label: name.to_string(),
            direction: MetricDirection::HigherBetter,
            unit: MetricUnit::PercentagePoints,
            max_pp_degradation: Some(1.0),
            max_relative_degradation: None,
        }
    }

    fn pair(name: &str, baseline: f64, candidate: f64) -> MetricObservationPair {
        MetricObservationPair {
            name: name.to_string(),
            baseline: MetricObservation {
                name: name.to_string(),
                value: baseline,
                unit: MetricUnit::PercentagePoints,
            },
            candidate: MetricObservation {
                name: name.to_string(),
                value: candidate,
                unit: MetricUnit::PercentagePoints,
            },
        }
    }

    #[test]
    fn evaluate_metrics_empty_inputs_never_pass() {
        let report = evaluate_metrics(&[], &[]);
        assert_eq!(report.verdict, GateVerdict::InsufficientCoverage);
        assert!(!report.verdict.is_unconditional_pass());
        assert_ne!(report.verdict, GateVerdict::Passed);
        assert_eq!(report.metric_count, 0);
        assert_eq!(report.within_budget_count, 0);
        assert_eq!(report.exceeded_count, 0);
        assert_eq!(report.invalid_count, 0);
        assert!(report.metrics.is_empty());
        assert!(report.breaches.is_empty());

        // Declarations with zero observations still block as Invalid metrics.
        let no_observations = evaluate_metrics(&[decl("accuracy")], &[]);
        assert_eq!(no_observations.verdict, GateVerdict::Blocked);
        assert!(!no_observations.verdict.is_unconditional_pass());
        assert_eq!(no_observations.invalid_count, 1);

        // Observations with zero declarations block as undeclared metrics.
        let no_declarations = evaluate_metrics(&[], &[pair("accuracy", 90.0, 91.0)]);
        assert_eq!(no_declarations.verdict, GateVerdict::Blocked);
        assert_eq!(no_declarations.invalid_count, 1);
    }

    #[test]
    fn attribute_regression_zero_samples_is_insufficient_coverage() {
        let report = attribute_regression(&AttributionInput {
            metrics: vec![AttributionMetricDecl {
                name: "quality".to_string(),
                direction: MetricDirection::HigherBetter,
                unit: MetricUnit::PercentagePoints,
                max_pp_degradation: Some(2.0),
                max_relative_degradation: None,
            }],
            samples: Vec::new(),
            critical_group_names: Vec::new(),
            top_n: 0,
        });
        assert_eq!(report.verdict, AttributionVerdict::InsufficientCoverage);
        assert_ne!(report.verdict, AttributionVerdict::Passed);
        assert_ne!(report.verdict, AttributionVerdict::PassedIncompleteData);
        assert!(!report.verdict.is_unconditional_pass());
        assert!(report
            .completeness_flags
            .contains(&CompletenessFlag::EmptyDataset));
        assert_eq!(report.total_contributor_count, 0);
        assert_eq!(report.included_contributor_count, 0);
        assert!(report.contributors.is_empty());
        assert!(report.overall_mean_baseline.is_none());
        assert!(report.overall_mean_candidate.is_none());
        assert!(report.overall_mean_degradation.is_none());
    }
}
