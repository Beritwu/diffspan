//! Cross-run evaluation timeline and offline rule-pinned replay verification.
//!
//! Two cooperating halves:
//!
//! * **Directed evaluation timeline** ([`EvalHistoryTimeline`]): preserves
//!   directed lineage edges `(baseline -> candidate, rule_version,
//!   model_alias)` across evaluation runs, compares adjacent runs and
//!   arbitrary run pairs through the SDK `compare` path, marks the first
//!   boundary crossing interval, and distinguishes `A -> B` regression,
//!   `B -> C` recovery, branched baselines and model renames. Traversal and
//!   ordering are derived strictly from directed edges (roots, outgoing edge
//!   order and hop depth), never from wall-clock timestamps.
//! * **Offline rule-pinned replay** ([`replay_eval_offline`]): pins the
//!   engine revision, the input dataset manifest digest and the threshold
//!   rules inside an isolated directory, and recomputes historical verdicts
//!   deterministically through [`evaluate_metrics`]. Results are archived as
//!   content-addressed records: updating threshold rules produces a new result
//!   record while every prior archived conclusion stays byte-for-byte
//!   unchanged. A missing referenced sample, a corrupt manifest digest, or a
//!   missing authorization returns the structured
//!   [`ReplayStatus::Unverifiable`] status and is never reported as a pass.
//!
//! The module depends only on the crate's own compare/threshold/digest
//! surfaces, `serde`, `serde_json` and `std`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::eval_baseline::{canonical_digest_bytes, canonical_digest_text, format_digest_hex};
use crate::eval_thresholds::evaluate_metrics;
/// Re-exported threshold-evaluation types reused by the replay and timeline
/// surface so consumers can build requests and inspect verdicts through one
/// module import.
pub use crate::eval_thresholds::{
    BudgetGateReport, GateVerdict, MetricBudgetDecl, MetricDirection, MetricObservation,
    MetricObservationPair, MetricUnit,
};
use crate::{
    compare, ByteInput, BytesVerdict, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    ResponseStatus, SdkRequest, SourceInput,
};

/// Version of the evaluation-history timeline and offline replay schema.
pub const EVAL_HISTORY_REPLAY_SCHEMA_VERSION: &str = "diff-sdk/eval-history-replay/1";

/// Fixed manifest file name inside an isolated replay directory.
pub const REPLAY_MANIFEST_FILE: &str = "manifest.json";

/// Fixed results subdirectory name inside an isolated replay directory.
pub const REPLAY_RESULTS_DIR: &str = "results";

// ---------------------------------------------------------------------------
// Directed evaluation timeline
// ---------------------------------------------------------------------------

/// One absolute metric boundary applied when classifying run transitions.
///
/// For [`MetricDirection::HigherBetter`], a value strictly below `boundary`
/// breaches; for [`MetricDirection::LowerBetter`], a value strictly above
/// `boundary` breaches. Equality is inside the boundary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalMetricBoundary {
    /// Metric name this boundary applies to.
    pub metric: String,
    /// Improvement direction that decides which side breaches.
    pub direction: MetricDirection,
    /// Unit both the boundary and the observed metric values use.
    pub unit: MetricUnit,
    /// Boundary value.
    pub boundary: f64,
}

impl EvalMetricBoundary {
    /// Build a boundary declaration for one metric.
    pub fn new(
        metric: impl Into<String>,
        direction: MetricDirection,
        unit: MetricUnit,
        boundary: f64,
    ) -> Self {
        Self {
            metric: metric.into(),
            direction,
            unit,
            boundary,
        }
    }

    /// Whether `observation` violates this boundary.
    ///
    /// Unit mismatches and non-finite values fail closed and are treated as
    /// breaching so that missing evidence can never look like a pass.
    pub fn is_breached_by(&self, observation: &MetricObservation) -> bool {
        if observation.unit != self.unit || !observation.value.is_finite() {
            return true;
        }
        match self.direction {
            MetricDirection::HigherBetter => observation.value < self.boundary,
            MetricDirection::LowerBetter => observation.value > self.boundary,
        }
    }
}

/// One canonical sample payload of an evaluation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalRunSample {
    /// Stable sample identifier within the run.
    pub sample_id: String,
    /// Canonical sample input text.
    pub input_text: String,
    /// Canonical sample output text.
    pub output_text: String,
}

/// One evaluation run recorded in a timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalRunRecord {
    /// Stable run identifier unique within one timeline.
    pub run_id: String,
    /// Rule version the run was evaluated under.
    pub rule_version: String,
    /// Model alias the run was produced with; aliases may change on a rename.
    pub model_alias: String,
    /// Wall-clock observation time in milliseconds since the Unix epoch.
    ///
    /// Informational only: timeline traversal, boundary crossing selection and
    /// transition classification never read this field.
    pub recorded_at_ms: i64,
    /// Per-sample payloads of the run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<EvalRunSample>,
    /// Run-level metric observations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<MetricObservation>,
}

/// One directed lineage edge between two evaluation runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalTransition {
    /// Baseline run id the directed edge leaves.
    pub baseline_id: String,
    /// Candidate run id the directed edge points to.
    pub candidate_id: String,
    /// Rule version pinned on this directed edge.
    pub rule_version: String,
    /// Model alias recorded for the candidate side of this edge.
    pub model_alias: String,
}

impl EvalTransition {
    /// Build a directed transition edge.
    pub fn new(
        baseline_id: impl Into<String>,
        candidate_id: impl Into<String>,
        rule_version: impl Into<String>,
        model_alias: impl Into<String>,
    ) -> Self {
        Self {
            baseline_id: baseline_id.into(),
            candidate_id: candidate_id.into(),
            rule_version: rule_version.into(),
            model_alias: model_alias.into(),
        }
    }
}

/// Why a timeline mutation or lookup was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineError {
    /// A run with the same id was registered twice.
    DuplicateRun {
        /// The duplicated run id.
        run_id: String,
    },
    /// A transition referenced a run id that is not registered.
    UnknownRun {
        /// The missing run id.
        run_id: String,
        /// Where the unknown id was referenced from.
        referenced_by: String,
    },
    /// The same directed `(baseline, candidate)` pair was added twice.
    DuplicateTransition {
        /// Baseline run id of the duplicate edge.
        baseline_id: String,
        /// Candidate run id of the duplicate edge.
        candidate_id: String,
    },
    /// A transition tried to link a run to itself.
    SelfTransition {
        /// The run id used on both sides of the edge.
        run_id: String,
    },
}

/// Classification of one directed transition against the pinned boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionOutcome {
    /// At least one boundary was newly crossed (within -> breached) and none
    /// was recovered.
    Regression,
    /// At least one breached boundary was recovered (breached -> within) and
    /// none was newly crossed.
    Recovery,
    /// Both newly crossed and recovered boundaries occurred on one edge.
    Mixed,
    /// No boundary changed state on this edge.
    Stable,
}

/// Payload comparison of one arbitrary or adjacent run pair through `compare`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunPairComparison {
    /// Baseline run id of the pair.
    pub baseline_id: String,
    /// Candidate run id of the pair.
    pub candidate_id: String,
    /// Terminal status of the underlying compare response.
    pub status: ResponseStatus,
    /// Whether the canonical run payloads compared identical.
    pub payloads_identical: bool,
    /// Number of located changes reported by the compare result.
    pub located_changes: usize,
    /// Request id echoed by the compare response for traceability.
    pub compare_request_id: String,
    /// Why the comparison could not produce a pair result, if it could not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison_error: Option<String>,
}

/// One evaluated directed transition: edge identity, rename detection, boundary
/// classification and payload comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluatedTransition {
    /// Baseline run id the directed edge leaves.
    pub baseline_id: String,
    /// Candidate run id the directed edge points to.
    pub candidate_id: String,
    /// Rule version preserved from the edge.
    pub rule_version: String,
    /// Model alias preserved from the edge.
    pub model_alias: String,
    /// Whether the baseline and candidate runs carry different model aliases.
    /// A rename keeps the directed lineage edge intact.
    pub model_renamed: bool,
    /// Boundary classification of the edge.
    pub outcome: TransitionOutcome,
    /// Metrics newly breaching on this edge (baseline within, candidate
    /// breached).
    pub crossed_boundaries: Vec<String>,
    /// Metrics recovered on this edge (baseline breached, candidate within).
    pub recovered_boundaries: Vec<String>,
    /// Payload comparison of the linked run pair through `compare`.
    pub comparison: RunPairComparison,
}

/// A baseline run with more than one outgoing directed edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchPoint {
    /// Baseline run id that branches.
    pub baseline_id: String,
    /// Candidate run ids of the outgoing edges in transition insertion order.
    pub candidates: Vec<String>,
}

/// First boundary crossing interval found by directed traversal from roots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoundaryCrossing {
    /// Metric that crossed its boundary.
    pub metric: String,
    /// Baseline run id of the crossing interval.
    pub baseline_id: String,
    /// Candidate run id of the crossing interval.
    pub candidate_id: String,
    /// Baseline metric value when the metric was present on the baseline.
    pub baseline_value: Option<f64>,
    /// Candidate metric value that breached the boundary.
    pub candidate_value: f64,
    /// Pinned boundary value.
    pub boundary: f64,
    /// Improvement direction of the boundary.
    pub direction: MetricDirection,
    /// Unit of the boundary.
    pub unit: MetricUnit,
    /// Rule version pinned on the crossing edge.
    pub rule_version: String,
    /// Model alias pinned on the crossing edge.
    pub model_alias: String,
    /// Zero-based index of the crossing edge in transition insertion order.
    pub transition_index: usize,
    /// Directed hop distance from a root run (a root-to-child edge is hop 1).
    pub hop: usize,
}

/// Directed lineage graph across evaluation runs, with boundary classification.
///
/// Runs and directed transitions are stored in registration order. The graph
/// never reorders runs by `recorded_at_ms`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EvalHistoryTimeline {
    boundaries: Vec<EvalMetricBoundary>,
    runs: Vec<EvalRunRecord>,
    transitions: Vec<EvalTransition>,
}

impl EvalHistoryTimeline {
    /// Build an empty timeline with the given boundary declarations.
    pub fn new(boundaries: Vec<EvalMetricBoundary>) -> Self {
        Self {
            boundaries,
            runs: Vec::new(),
            transitions: Vec::new(),
        }
    }

    /// Register one evaluation run.
    ///
    /// # Errors
    ///
    /// Returns [`TimelineError::DuplicateRun`] when `run_id` is already
    /// registered.
    pub fn add_run(&mut self, run: EvalRunRecord) -> Result<(), TimelineError> {
        if self
            .runs
            .iter()
            .any(|existing| existing.run_id == run.run_id)
        {
            return Err(TimelineError::DuplicateRun { run_id: run.run_id });
        }
        self.runs.push(run);
        Ok(())
    }

    /// Record one directed transition, preserving both direction and insertion
    /// order.
    ///
    /// # Errors
    ///
    /// Returns [`TimelineError::UnknownRun`] when either endpoint is not
    /// registered, [`TimelineError::SelfTransition`] when both endpoints are
    /// the same run, or [`TimelineError::DuplicateTransition`] when the exact
    /// directed pair already exists.
    pub fn add_transition(&mut self, transition: EvalTransition) -> Result<(), TimelineError> {
        if transition.baseline_id == transition.candidate_id {
            return Err(TimelineError::SelfTransition {
                run_id: transition.baseline_id,
            });
        }
        if self.run(&transition.baseline_id).is_none() {
            return Err(TimelineError::UnknownRun {
                run_id: transition.baseline_id,
                referenced_by: "transition.baseline_id".to_string(),
            });
        }
        if self.run(&transition.candidate_id).is_none() {
            return Err(TimelineError::UnknownRun {
                run_id: transition.candidate_id,
                referenced_by: "transition.candidate_id".to_string(),
            });
        }
        if self.transitions.iter().any(|edge| {
            edge.baseline_id == transition.baseline_id
                && edge.candidate_id == transition.candidate_id
        }) {
            return Err(TimelineError::DuplicateTransition {
                baseline_id: transition.baseline_id,
                candidate_id: transition.candidate_id,
            });
        }
        self.transitions.push(transition);
        Ok(())
    }

    /// All registered runs in registration order.
    pub fn runs(&self) -> &[EvalRunRecord] {
        &self.runs
    }

    /// Look up one run by id.
    pub fn run(&self, run_id: &str) -> Option<&EvalRunRecord> {
        self.runs.iter().find(|run| run.run_id == run_id)
    }

    /// All directed transitions in insertion order.
    pub fn transitions(&self) -> &[EvalTransition] {
        &self.transitions
    }

    /// Boundary declarations pinned on the timeline.
    pub fn boundaries(&self) -> &[EvalMetricBoundary] {
        &self.boundaries
    }

    /// Compare any two registered runs through the SDK `compare` path.
    ///
    /// # Errors
    ///
    /// Returns [`TimelineError::UnknownRun`] when either run id is not
    /// registered.
    pub fn compare_pair(
        &self,
        baseline_id: &str,
        candidate_id: &str,
    ) -> Result<RunPairComparison, TimelineError> {
        let baseline = self
            .run(baseline_id)
            .ok_or_else(|| TimelineError::UnknownRun {
                run_id: baseline_id.to_string(),
                referenced_by: "compare_pair.baseline_id".to_string(),
            })?;
        let candidate = self
            .run(candidate_id)
            .ok_or_else(|| TimelineError::UnknownRun {
                run_id: candidate_id.to_string(),
                referenced_by: "compare_pair.candidate_id".to_string(),
            })?;
        Ok(compare_runs(baseline, candidate))
    }

    /// Compare every adjacent (directly linked) run pair through the SDK
    /// `compare` path, in transition insertion order.
    pub fn compare_adjacent(&self) -> Vec<RunPairComparison> {
        self.transitions
            .iter()
            .filter_map(|edge| {
                let baseline = self.run(&edge.baseline_id)?;
                let candidate = self.run(&edge.candidate_id)?;
                Some(compare_runs(baseline, candidate))
            })
            .collect()
    }

    /// Evaluate every directed transition in insertion order.
    pub fn evaluate_transitions(&self) -> Vec<EvaluatedTransition> {
        let mut evaluated = Vec::with_capacity(self.transitions.len());
        for edge in &self.transitions {
            let (Some(baseline), Some(candidate)) =
                (self.run(&edge.baseline_id), self.run(&edge.candidate_id))
            else {
                continue;
            };
            evaluated.push(self.evaluate_edge(edge, baseline, candidate));
        }
        evaluated
    }

    /// Runs with more than one outgoing directed edge, in registration order.
    pub fn branch_points(&self) -> Vec<BranchPoint> {
        let mut outgoing: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for edge in &self.transitions {
            outgoing
                .entry(edge.baseline_id.as_str())
                .or_default()
                .push(edge.candidate_id.clone());
        }
        let mut points = Vec::new();
        for run in &self.runs {
            if let Some(candidates) = outgoing
                .get(run.run_id.as_str())
                .filter(|candidates| candidates.len() > 1)
            {
                points.push(BranchPoint {
                    baseline_id: run.run_id.clone(),
                    candidates: candidates.clone(),
                });
            }
        }
        points
    }

    /// Mark the first boundary crossing interval reached by directed traversal
    /// from root runs (runs with no incoming edge).
    ///
    /// Traversal is breadth-first by directed hop depth, breaking ties by root
    /// registration order and transition insertion order. Wall-clock
    /// timestamps are never consulted. An edge crosses when a metric that did
    /// not breach on its baseline breaches on its candidate.
    pub fn first_boundary_crossing(&self) -> Option<BoundaryCrossing> {
        let mut incoming: BTreeSet<&str> = BTreeSet::new();
        for edge in &self.transitions {
            incoming.insert(edge.candidate_id.as_str());
        }
        let mut outgoing: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (index, edge) in self.transitions.iter().enumerate() {
            outgoing
                .entry(edge.baseline_id.as_str())
                .or_default()
                .push(index);
        }

        let mut queue: VecDeque<(&str, usize)> = VecDeque::new();
        let mut enqueued: BTreeSet<&str> = BTreeSet::new();
        let mut depths: BTreeMap<&str, usize> = BTreeMap::new();
        for run in &self.runs {
            if !incoming.contains(run.run_id.as_str()) && enqueued.insert(run.run_id.as_str()) {
                depths.insert(run.run_id.as_str(), 0);
                queue.push_back((run.run_id.as_str(), 0));
            }
        }

        let mut visited_edges: BTreeSet<usize> = BTreeSet::new();
        while let Some((run_id, depth)) = queue.pop_front() {
            let Some(edge_indices) = outgoing.get(run_id) else {
                continue;
            };
            for &edge_index in edge_indices {
                if !visited_edges.insert(edge_index) {
                    continue;
                }
                let edge = &self.transitions[edge_index];
                let Some(baseline) = self.run(&edge.baseline_id) else {
                    continue;
                };
                let Some(candidate) = self.run(&edge.candidate_id) else {
                    continue;
                };
                let next_hop = depth + 1;
                if let Some(crossing) =
                    self.crossing_for_edge(edge, edge_index, next_hop, baseline, candidate)
                {
                    return Some(crossing);
                }
                if enqueued.insert(edge.candidate_id.as_str()) {
                    depths.insert(edge.candidate_id.as_str(), next_hop);
                    queue.push_back((edge.candidate_id.as_str(), next_hop));
                }
            }
        }

        // Fallback for graphs without roots (for example a cycle).
        for (edge_index, edge) in self.transitions.iter().enumerate() {
            if visited_edges.contains(&edge_index) {
                continue;
            }
            let Some(baseline) = self.run(&edge.baseline_id) else {
                continue;
            };
            let Some(candidate) = self.run(&edge.candidate_id) else {
                continue;
            };
            let hop = depths
                .get(edge.baseline_id.as_str())
                .map_or(1, |depth| depth + 1);
            if let Some(crossing) =
                self.crossing_for_edge(edge, edge_index, hop, baseline, candidate)
            {
                return Some(crossing);
            }
        }
        None
    }

    fn evaluate_edge(
        &self,
        edge: &EvalTransition,
        baseline: &EvalRunRecord,
        candidate: &EvalRunRecord,
    ) -> EvaluatedTransition {
        let comparison = compare_runs(baseline, candidate);
        let baseline_breached = breached_metrics(baseline, &self.boundaries);
        let candidate_breached = breached_metrics(candidate, &self.boundaries);
        let crossed_boundaries: Vec<String> = candidate_breached
            .difference(&baseline_breached)
            .cloned()
            .collect();
        let recovered_boundaries: Vec<String> = baseline_breached
            .difference(&candidate_breached)
            .cloned()
            .collect();
        let outcome = if !crossed_boundaries.is_empty() && !recovered_boundaries.is_empty() {
            TransitionOutcome::Mixed
        } else if !crossed_boundaries.is_empty() {
            TransitionOutcome::Regression
        } else if !recovered_boundaries.is_empty() {
            TransitionOutcome::Recovery
        } else {
            TransitionOutcome::Stable
        };
        EvaluatedTransition {
            baseline_id: edge.baseline_id.clone(),
            candidate_id: edge.candidate_id.clone(),
            rule_version: edge.rule_version.clone(),
            model_alias: edge.model_alias.clone(),
            model_renamed: baseline.model_alias != candidate.model_alias,
            outcome,
            crossed_boundaries,
            recovered_boundaries,
            comparison,
        }
    }

    fn crossing_for_edge(
        &self,
        edge: &EvalTransition,
        transition_index: usize,
        hop: usize,
        baseline: &EvalRunRecord,
        candidate: &EvalRunRecord,
    ) -> Option<BoundaryCrossing> {
        let baseline_breached = breached_metrics(baseline, &self.boundaries);
        for boundary in &self.boundaries {
            let Some(candidate_observation) = candidate
                .metrics
                .iter()
                .find(|observation| observation.name == boundary.metric)
            else {
                continue;
            };
            if boundary.is_breached_by(candidate_observation)
                && !baseline_breached.contains(&boundary.metric)
            {
                let baseline_value = baseline
                    .metrics
                    .iter()
                    .find(|observation| observation.name == boundary.metric)
                    .map(|observation| observation.value);
                return Some(BoundaryCrossing {
                    metric: boundary.metric.clone(),
                    baseline_id: edge.baseline_id.clone(),
                    candidate_id: edge.candidate_id.clone(),
                    baseline_value,
                    candidate_value: candidate_observation.value,
                    boundary: boundary.boundary,
                    direction: boundary.direction,
                    unit: boundary.unit,
                    rule_version: edge.rule_version.clone(),
                    model_alias: edge.model_alias.clone(),
                    transition_index,
                    hop,
                });
            }
        }
        None
    }
}

fn breached_metrics(run: &EvalRunRecord, boundaries: &[EvalMetricBoundary]) -> BTreeSet<String> {
    let mut breached = BTreeSet::new();
    for boundary in boundaries {
        if let Some(observation) = run
            .metrics
            .iter()
            .find(|observation| observation.name == boundary.metric)
        {
            if boundary.is_breached_by(observation) {
                breached.insert(boundary.metric.clone());
            }
        }
    }
    breached
}

fn canonical_run_payload(run: &EvalRunRecord) -> String {
    let mut samples: Vec<&EvalRunSample> = run.samples.iter().collect();
    samples.sort_by(|a, b| a.sample_id.cmp(&b.sample_id));
    let mut payload = String::new();
    for sample in samples {
        let _ = writeln!(
            payload,
            "{}\t{}\t{}",
            sample.sample_id, sample.input_text, sample.output_text
        );
    }
    payload
}

fn compare_runs(baseline: &EvalRunRecord, candidate: &EvalRunRecord) -> RunPairComparison {
    let baseline_payload = canonical_run_payload(baseline);
    let candidate_payload = canonical_run_payload(candidate);
    let request_id = format!(
        "eval-history-{}",
        format_digest_hex(canonical_digest_text(&format!(
            "{}->{}",
            baseline.run_id, candidate.run_id
        )))
    );
    let sdk_request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            request_id.clone(),
            "evaluation-history",
            CompareMode::Exact,
            SourceInput::new("eval-run-baseline"),
            SourceInput::new("eval-run-candidate"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8(&baseline_payload),
            right: ByteInput::utf8(&candidate_payload),
        },
    };
    let response = compare(&sdk_request);
    let echoed_id = response
        .request_id
        .clone()
        .unwrap_or_else(|| request_id.clone());
    match (&response.status, &response.outcome) {
        (ResponseStatus::Completed, CompareOutcome::Pair { result }) => RunPairComparison {
            baseline_id: baseline.run_id.clone(),
            candidate_id: candidate.run_id.clone(),
            status: response.status,
            payloads_identical: result.bytes.verdict == BytesVerdict::Same,
            located_changes: result.changes.len(),
            compare_request_id: echoed_id,
            comparison_error: None,
        },
        #[cfg(feature = "directory")]
        (status, CompareOutcome::Directory { .. }) => RunPairComparison {
            baseline_id: baseline.run_id.clone(),
            candidate_id: candidate.run_id.clone(),
            status: *status,
            payloads_identical: false,
            located_changes: 0,
            compare_request_id: echoed_id,
            comparison_error: Some(
                "directory outcome cannot describe inline run payloads".to_string(),
            ),
        },
        (status, outcome) => {
            let detail = match outcome {
                CompareOutcome::Error { error } => {
                    format!("compare error `{}`: {}", error.code.as_str(), error.message)
                }
                #[cfg(feature = "directory")]
                CompareOutcome::Directory { .. } => "unexpected directory outcome".to_string(),
                CompareOutcome::Pair { .. } => "compare did not complete".to_string(),
            };
            RunPairComparison {
                baseline_id: baseline.run_id.clone(),
                candidate_id: candidate.run_id.clone(),
                status: *status,
                payloads_identical: false,
                located_changes: 0,
                compare_request_id: echoed_id,
                comparison_error: Some(detail),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Offline rule-pinned replay
// ---------------------------------------------------------------------------

/// Authorization grant required before an offline replay may verify evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayAuthorization {
    /// Principal requesting the offline replay.
    pub principal: String,
    /// Grant identifier authorizing the replay.
    pub grant_id: String,
}

impl ReplayAuthorization {
    /// Whether both principal and grant id are non-empty after trimming.
    pub fn is_present(&self) -> bool {
        !self.principal.trim().is_empty() && !self.grant_id.trim().is_empty()
    }
}

/// One referenced synthetic sample of a replay dataset manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayManifestEntry {
    /// Stable sample identifier.
    pub sample_id: String,
    /// Safe path of the sample file relative to the isolated directory.
    pub relative_path: String,
    /// Canonical content digest of the sample file bytes.
    pub content_digest: String,
}

/// Input dataset manifest pinned inside an isolated replay directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayDatasetManifest {
    /// Stable dataset identifier.
    pub dataset_id: String,
    /// Canonical digest over `dataset_id` and every manifest entry.
    pub digest: String,
    /// Referenced synthetic sample entries.
    pub entries: Vec<ReplayManifestEntry>,
}

/// Compute the canonical digest of a replay dataset manifest.
///
/// The digest covers `dataset_id` and every entry sorted by `(sample_id,
/// relative_path)`; it never depends on entry order or the declared `digest`
/// field.
pub fn compute_manifest_digest(manifest: &ReplayDatasetManifest) -> String {
    let mut entries: Vec<&ReplayManifestEntry> = manifest.entries.iter().collect();
    entries.sort_by(|a, b| {
        a.sample_id
            .cmp(&b.sample_id)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });
    let mut text = String::new();
    let _ = writeln!(text, "dataset={}", manifest.dataset_id);
    for entry in entries {
        let _ = writeln!(
            text,
            "{}\t{}\t{}",
            entry.sample_id, entry.relative_path, entry.content_digest
        );
    }
    format_digest_hex(canonical_digest_text(&text))
}

/// Recompute and store the canonical manifest digest, returning the new value.
pub fn seal_manifest_digest(manifest: &mut ReplayDatasetManifest) -> String {
    manifest.digest = compute_manifest_digest(manifest);
    manifest.digest.clone()
}

/// Compute the canonical content digest of raw sample file bytes.
pub fn replay_content_digest(bytes: &[u8]) -> String {
    format_digest_hex(canonical_digest_bytes(bytes))
}

/// One synthetic sample evidence file referenced by a replay manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplaySampleEvidence {
    /// Sample identifier; must match the manifest entry.
    pub sample_id: String,
    /// Canonical sample input text.
    pub input_text: String,
    /// Canonical sample output text.
    pub output_text: String,
    /// Baseline-side metric observations recorded for this sample.
    #[serde(default)]
    pub baseline_metrics: Vec<MetricObservation>,
    /// Candidate-side metric observations recorded for this sample.
    #[serde(default)]
    pub candidate_metrics: Vec<MetricObservation>,
}

/// Request for one offline, rule-pinned replay verification.
#[derive(Debug, Clone, PartialEq)]
pub struct OfflineReplayRequest {
    /// Isolated directory holding `manifest.json`, the referenced sample files
    /// and the archived `results/` records.
    pub isolated_dir: PathBuf,
    /// Engine revision pinned into the replay result record.
    pub engine_revision: String,
    /// Rule version pinned into the replay result record.
    pub rule_version: String,
    /// Threshold rules to apply; sorted canonically by metric name before
    /// evaluation and pinning.
    pub thresholds: Vec<MetricBudgetDecl>,
    /// Authorization grant; missing or blank authorization yields
    /// [`ReplayStatus::Unverifiable`].
    pub authorization: Option<ReplayAuthorization>,
}

/// Overall status of an offline replay attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayStatus {
    /// Every piece of evidence verified and the historical verdict was
    /// recomputed deterministically.
    Verified,
    /// Evidence was missing, corrupt or unauthorized; this is never a pass.
    Unverifiable,
}

/// Why an offline replay could not verify its evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnverifiableReason {
    /// No authorization grant, or a grant with a blank principal or id.
    MissingAuthorization,
    /// No engine revision was pinned on the request.
    MissingEngineRevision,
    /// The dataset manifest file is missing or unreadable.
    MissingManifest,
    /// The manifest digest does not match its canonical content digest.
    CorruptManifestDigest,
    /// The manifest is structurally invalid (empty, duplicate ids or unsafe
    /// relative paths).
    InvalidManifest,
    /// A sample referenced by the manifest file is missing on disk.
    MissingSyntheticSample,
    /// A sample file's content digest does not match the manifest entry.
    CorruptSampleDigest,
    /// A sample file could not be parsed or disagrees with its manifest entry.
    InvalidSampleData,
    /// Metric units are inconsistent across samples or across sides.
    InconsistentMetricUnits,
    /// Threshold rules are empty, duplicated or contain invalid numbers.
    InvalidThresholdRules,
    /// The archived result record could not be written or read back.
    ArchiveWriteFailed,
    /// An existing archived record with the same id disagrees with the
    /// recomputed result.
    ArchiveConflict,
}

/// Content-addressed archived conclusion of one offline replay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayResultRecord {
    /// Schema version (`diff-sdk/eval-history-replay/1`).
    pub schema_version: String,
    /// Deterministic result record id derived from the pinned inputs.
    pub result_id: String,
    /// Engine revision pinned into this result.
    pub engine_revision: String,
    /// Rule version pinned into this result.
    pub rule_version: String,
    /// Dataset manifest digest pinned into this result.
    pub manifest_digest: String,
    /// Canonical threshold rules pinned into this result.
    pub thresholds: Vec<MetricBudgetDecl>,
    /// Recomputed gate verdict.
    pub verdict: GateVerdict,
    /// Full recomputed gate report.
    pub gate_report: BudgetGateReport,
}

/// Report returned by [`replay_eval_offline`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OfflineReplayReport {
    /// Schema version (`diff-sdk/eval-history-replay/1`).
    pub schema_version: String,
    /// Verification status; [`ReplayStatus::Unverifiable`] is never a pass.
    pub status: ReplayStatus,
    /// Recomputed result record when the replay verified its evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ReplayResultRecord>,
    /// Structured reason when the status is [`ReplayStatus::Unverifiable`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unverifiable_reason: Option<UnverifiableReason>,
    /// Human-readable diagnostic detail.
    pub detail: String,
    /// Whether this replay created a new archived result record.
    pub created_new_record: bool,
    /// Result record ids that existed before this replay and were left
    /// untouched.
    pub preserved_prior_records: Vec<String>,
    /// Path of the archived record when the replay verified its evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_record_path: Option<String>,
}

fn unverifiable(
    reason: UnverifiableReason,
    detail: impl Into<String>,
    preserved_prior_records: Vec<String>,
) -> OfflineReplayReport {
    OfflineReplayReport {
        schema_version: EVAL_HISTORY_REPLAY_SCHEMA_VERSION.to_string(),
        status: ReplayStatus::Unverifiable,
        result: None,
        unverifiable_reason: Some(reason),
        detail: detail.into(),
        created_new_record: false,
        preserved_prior_records,
        archived_record_path: None,
    }
}

struct MetricAccumulator {
    baseline_values: Vec<f64>,
    candidate_values: Vec<f64>,
    baseline_unit: Option<MetricUnit>,
    candidate_unit: Option<MetricUnit>,
}

fn aggregate_metric_pairs(
    samples: &[ReplaySampleEvidence],
) -> Result<Vec<MetricObservationPair>, (UnverifiableReason, String)> {
    let mut accumulators: BTreeMap<String, MetricAccumulator> = BTreeMap::new();
    for sample in samples {
        for observation in &sample.baseline_metrics {
            if observation.name.trim().is_empty() || !observation.value.is_finite() {
                return Err((
                    UnverifiableReason::InvalidSampleData,
                    format!(
                        "sample `{}` has a baseline observation with an empty name or non-finite value",
                        sample.sample_id
                    ),
                ));
            }
            let accumulator = accumulators
                .entry(observation.name.clone())
                .or_insert_with(|| MetricAccumulator {
                    baseline_values: Vec::new(),
                    candidate_values: Vec::new(),
                    baseline_unit: None,
                    candidate_unit: None,
                });
            match accumulator.baseline_unit {
                None => accumulator.baseline_unit = Some(observation.unit),
                Some(unit) if unit != observation.unit => {
                    return Err((
                        UnverifiableReason::InconsistentMetricUnits,
                        format!(
                            "metric `{}` has conflicting baseline units across samples",
                            observation.name
                        ),
                    ));
                }
                Some(_) => {}
            }
            accumulator.baseline_values.push(observation.value);
        }
        for observation in &sample.candidate_metrics {
            if observation.name.trim().is_empty() || !observation.value.is_finite() {
                return Err((
                    UnverifiableReason::InvalidSampleData,
                    format!(
                        "sample `{}` has a candidate observation with an empty name or non-finite value",
                        sample.sample_id
                    ),
                ));
            }
            let accumulator = accumulators
                .entry(observation.name.clone())
                .or_insert_with(|| MetricAccumulator {
                    baseline_values: Vec::new(),
                    candidate_values: Vec::new(),
                    baseline_unit: None,
                    candidate_unit: None,
                });
            match accumulator.candidate_unit {
                None => accumulator.candidate_unit = Some(observation.unit),
                Some(unit) if unit != observation.unit => {
                    return Err((
                        UnverifiableReason::InconsistentMetricUnits,
                        format!(
                            "metric `{}` has conflicting candidate units across samples",
                            observation.name
                        ),
                    ));
                }
                Some(_) => {}
            }
            accumulator.candidate_values.push(observation.value);
        }
    }

    let mut pairs = Vec::new();
    for (name, accumulator) in accumulators {
        let (Some(baseline_unit), Some(candidate_unit)) =
            (accumulator.baseline_unit, accumulator.candidate_unit)
        else {
            return Err((
                UnverifiableReason::InvalidSampleData,
                format!("metric `{name}` is present on only one side of the dataset"),
            ));
        };
        if baseline_unit != candidate_unit {
            return Err((
                UnverifiableReason::InconsistentMetricUnits,
                format!("metric `{name}` reports different units on baseline and candidate sides"),
            ));
        }
        if accumulator.baseline_values.is_empty() || accumulator.candidate_values.is_empty() {
            return Err((
                UnverifiableReason::InvalidSampleData,
                format!("metric `{name}` has observations on only one side"),
            ));
        }
        let baseline_mean = accumulator.baseline_values.iter().sum::<f64>()
            / accumulator.baseline_values.len() as f64;
        let candidate_mean = accumulator.candidate_values.iter().sum::<f64>()
            / accumulator.candidate_values.len() as f64;
        pairs.push(MetricObservationPair {
            name: name.clone(),
            baseline: MetricObservation {
                name: name.clone(),
                value: baseline_mean,
                unit: baseline_unit,
            },
            candidate: MetricObservation {
                name,
                value: candidate_mean,
                unit: candidate_unit,
            },
        });
    }
    Ok(pairs)
}

fn validate_thresholds(thresholds: &[MetricBudgetDecl]) -> Result<(), String> {
    if thresholds.is_empty() {
        return Err("at least one threshold rule must be pinned".to_string());
    }
    let mut names = BTreeSet::new();
    for decl in thresholds {
        if decl.name.trim().is_empty() {
            return Err("threshold metric name is empty".to_string());
        }
        if !names.insert(decl.name.as_str()) {
            return Err(format!("threshold metric `{}` is duplicated", decl.name));
        }
        for (label, value) in [
            ("max_pp_degradation", decl.max_pp_degradation),
            ("max_relative_degradation", decl.max_relative_degradation),
        ] {
            if let Some(value) = value {
                if !value.is_finite() || value < 0.0 {
                    return Err(format!(
                        "threshold `{}` metric `{}` is not a finite non-negative number",
                        decl.name, label
                    ));
                }
            }
        }
    }
    Ok(())
}

fn is_safe_relative_path(path: &str) -> bool {
    if path.trim().is_empty() {
        return false;
    }
    let parsed = Path::new(path);
    if parsed.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for component in parsed.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            _ => return false,
        }
    }
    has_normal
}

fn list_result_ids(results_dir: &Path) -> Vec<String> {
    let mut ids = Vec::new();
    let Ok(entries) = fs::read_dir(results_dir) else {
        return ids;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) {
            ids.push(stem.to_string());
        }
    }
    ids.sort();
    ids
}

#[derive(Serialize)]
struct ReplayPin<'a> {
    engine_revision: &'a str,
    rule_version: &'a str,
    manifest_digest: &'a str,
    thresholds: &'a [MetricBudgetDecl],
}

/// Replay a historical verdict offline under pinned engine revision, dataset
/// manifest and threshold rules.
///
/// The isolated directory must contain [`REPLAY_MANIFEST_FILE`] and the
/// sample files it references. Validated results are archived as
/// content-addressed records under [`REPLAY_RESULTS_DIR`]; an existing record
/// is never overwritten and prior records are never modified, so changing the
/// threshold rules creates a new result record while old archived conclusions
/// stay unchanged.
///
/// A missing authorization, a missing referenced synthetic sample, or a
/// corrupt manifest digest returns [`ReplayStatus::Unverifiable`] with a
/// structured [`UnverifiableReason`] and never passes.
pub fn replay_eval_offline(request: &OfflineReplayRequest) -> OfflineReplayReport {
    let results_dir = request.isolated_dir.join(REPLAY_RESULTS_DIR);
    let prior_records = list_result_ids(&results_dir);

    let Some(authorization) = &request.authorization else {
        return unverifiable(
            UnverifiableReason::MissingAuthorization,
            "offline replay requires an authorization grant",
            prior_records,
        );
    };
    if !authorization.is_present() {
        return unverifiable(
            UnverifiableReason::MissingAuthorization,
            "authorization principal and grant id must both be non-empty",
            prior_records,
        );
    }
    if request.engine_revision.trim().is_empty() {
        return unverifiable(
            UnverifiableReason::MissingEngineRevision,
            "offline replay requires a pinned engine revision",
            prior_records,
        );
    }
    if let Err(detail) = validate_thresholds(&request.thresholds) {
        return unverifiable(
            UnverifiableReason::InvalidThresholdRules,
            detail,
            prior_records,
        );
    }
    let mut thresholds = request.thresholds.clone();
    thresholds.sort_by(|a, b| a.name.cmp(&b.name));

    let manifest_path = request.isolated_dir.join(REPLAY_MANIFEST_FILE);
    let manifest_bytes = match fs::read(&manifest_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return unverifiable(
                UnverifiableReason::MissingManifest,
                format!("manifest file `{}` is missing", manifest_path.display()),
                prior_records,
            );
        }
        Err(error) => {
            return unverifiable(
                UnverifiableReason::MissingManifest,
                format!(
                    "manifest file `{}` could not be read: {error}",
                    manifest_path.display()
                ),
                prior_records,
            );
        }
    };
    let manifest: ReplayDatasetManifest = match serde_json::from_slice(&manifest_bytes) {
        Ok(manifest) => manifest,
        Err(error) => {
            return unverifiable(
                UnverifiableReason::InvalidManifest,
                format!("manifest could not be parsed: {error}"),
                prior_records,
            );
        }
    };
    let computed_digest = compute_manifest_digest(&manifest);
    if !manifest
        .digest
        .trim()
        .eq_ignore_ascii_case(&computed_digest)
    {
        return unverifiable(
            UnverifiableReason::CorruptManifestDigest,
            format!(
                "manifest digest mismatch: declared `{}`, computed `{computed_digest}`",
                manifest.digest
            ),
            prior_records,
        );
    }
    if manifest.entries.is_empty() {
        return unverifiable(
            UnverifiableReason::InvalidManifest,
            "manifest references no samples",
            prior_records,
        );
    }
    let mut seen_ids = BTreeSet::new();
    for entry in &manifest.entries {
        if entry.sample_id.trim().is_empty() || !seen_ids.insert(entry.sample_id.as_str()) {
            return unverifiable(
                UnverifiableReason::InvalidManifest,
                format!(
                    "manifest sample id `{}` is empty or duplicated",
                    entry.sample_id
                ),
                prior_records,
            );
        }
        if !is_safe_relative_path(&entry.relative_path) {
            return unverifiable(
                UnverifiableReason::InvalidManifest,
                format!(
                    "manifest sample `{}` has an unsafe relative path `{}`",
                    entry.sample_id, entry.relative_path
                ),
                prior_records,
            );
        }
        if entry.content_digest.trim().is_empty() {
            return unverifiable(
                UnverifiableReason::InvalidManifest,
                format!(
                    "manifest sample `{}` has an empty content digest",
                    entry.sample_id
                ),
                prior_records,
            );
        }
    }

    let mut entries: Vec<&ReplayManifestEntry> = manifest.entries.iter().collect();
    entries.sort_by(|a, b| a.sample_id.cmp(&b.sample_id));
    let mut samples = Vec::with_capacity(entries.len());
    for entry in entries {
        let sample_path = request.isolated_dir.join(&entry.relative_path);
        let bytes = match fs::read(&sample_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return unverifiable(
                    UnverifiableReason::MissingSyntheticSample,
                    format!(
                        "referenced sample `{}` is missing at `{}`",
                        entry.sample_id,
                        sample_path.display()
                    ),
                    prior_records,
                );
            }
            Err(error) => {
                return unverifiable(
                    UnverifiableReason::InvalidSampleData,
                    format!(
                        "referenced sample `{}` could not be read: {error}",
                        entry.sample_id
                    ),
                    prior_records,
                );
            }
        };
        let digest = replay_content_digest(&bytes);
        if !digest.eq_ignore_ascii_case(entry.content_digest.trim()) {
            return unverifiable(
                UnverifiableReason::CorruptSampleDigest,
                format!(
                    "sample `{}` digest mismatch: declared `{}`, computed `{digest}`",
                    entry.sample_id, entry.content_digest
                ),
                prior_records,
            );
        }
        let evidence: ReplaySampleEvidence = match serde_json::from_slice(&bytes) {
            Ok(evidence) => evidence,
            Err(error) => {
                return unverifiable(
                    UnverifiableReason::InvalidSampleData,
                    format!("sample `{}` could not be parsed: {error}", entry.sample_id),
                    prior_records,
                );
            }
        };
        if evidence.sample_id != entry.sample_id {
            return unverifiable(
                UnverifiableReason::InvalidSampleData,
                format!(
                    "sample file for `{}` declares sample id `{}`",
                    entry.sample_id, evidence.sample_id
                ),
                prior_records,
            );
        }
        samples.push(evidence);
    }

    let pairs = match aggregate_metric_pairs(&samples) {
        Ok(pairs) => pairs,
        Err((reason, detail)) => return unverifiable(reason, detail, prior_records),
    };
    if pairs.is_empty() {
        return unverifiable(
            UnverifiableReason::InvalidSampleData,
            "dataset samples carry no metric observations",
            prior_records,
        );
    }

    let gate_report = evaluate_metrics(&thresholds, &pairs);
    let verdict = gate_report.verdict;
    let pin = ReplayPin {
        engine_revision: &request.engine_revision,
        rule_version: &request.rule_version,
        manifest_digest: &manifest.digest,
        thresholds: &thresholds,
    };
    let pin_json = match serde_json::to_string(&pin) {
        Ok(json) => json,
        Err(error) => {
            return unverifiable(
                UnverifiableReason::InvalidThresholdRules,
                format!("threshold pin could not be serialized: {error}"),
                prior_records,
            );
        }
    };
    let result_id = format!(
        "replay-{}",
        format_digest_hex(canonical_digest_text(&pin_json))
    );
    let record = ReplayResultRecord {
        schema_version: EVAL_HISTORY_REPLAY_SCHEMA_VERSION.to_string(),
        result_id: result_id.clone(),
        engine_revision: request.engine_revision.clone(),
        rule_version: request.rule_version.clone(),
        manifest_digest: manifest.digest.trim().to_string(),
        thresholds,
        verdict,
        gate_report,
    };

    if let Err(error) = fs::create_dir_all(&results_dir) {
        return unverifiable(
            UnverifiableReason::ArchiveWriteFailed,
            format!(
                "results directory `{}` could not be created: {error}",
                results_dir.display()
            ),
            prior_records,
        );
    }
    let record_path = results_dir.join(format!("{result_id}.json"));
    let mut created_new_record = false;
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&record_path)
    {
        Ok(mut file) => {
            let bytes = match serde_json::to_vec_pretty(&record) {
                Ok(bytes) => bytes,
                Err(error) => {
                    let _ = fs::remove_file(&record_path);
                    return unverifiable(
                        UnverifiableReason::ArchiveWriteFailed,
                        format!("result record could not be serialized: {error}"),
                        prior_records,
                    );
                }
            };
            if let Err(error) = file.write_all(&bytes) {
                let _ = fs::remove_file(&record_path);
                return unverifiable(
                    UnverifiableReason::ArchiveWriteFailed,
                    format!("result record could not be written: {error}"),
                    prior_records,
                );
            }
            created_new_record = true;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing_bytes = match fs::read(&record_path) {
                Ok(bytes) => bytes,
                Err(read_error) => {
                    return unverifiable(
                        UnverifiableReason::ArchiveWriteFailed,
                        format!(
                            "existing result record `{}` could not be read: {read_error}",
                            record_path.display()
                        ),
                        prior_records,
                    );
                }
            };
            let existing: ReplayResultRecord = match serde_json::from_slice(&existing_bytes) {
                Ok(existing) => existing,
                Err(parse_error) => {
                    return unverifiable(
                        UnverifiableReason::ArchiveConflict,
                        format!(
                            "existing result record `{}` could not be parsed: {parse_error}",
                            record_path.display()
                        ),
                        prior_records,
                    );
                }
            };
            if existing.result_id != record.result_id
                || existing.verdict != record.verdict
                || existing.thresholds != record.thresholds
                || existing.manifest_digest != record.manifest_digest
                || existing.engine_revision != record.engine_revision
                || existing.rule_version != record.rule_version
            {
                return unverifiable(
                    UnverifiableReason::ArchiveConflict,
                    format!(
                        "existing result record `{}` disagrees with the recomputed result",
                        record_path.display()
                    ),
                    prior_records,
                );
            }
        }
        Err(error) => {
            return unverifiable(
                UnverifiableReason::ArchiveWriteFailed,
                format!(
                    "result record `{}` could not be created: {error}",
                    record_path.display()
                ),
                prior_records,
            );
        }
    }

    OfflineReplayReport {
        schema_version: EVAL_HISTORY_REPLAY_SCHEMA_VERSION.to_string(),
        status: ReplayStatus::Verified,
        result: Some(record),
        unverifiable_reason: None,
        detail: if created_new_record {
            format!("offline replay verified and archived result `{result_id}`")
        } else {
            format!("offline replay verified and reused archived result `{result_id}`")
        },
        created_new_record,
        preserved_prior_records: prior_records,
        archived_record_path: Some(record_path.to_string_lossy().into_owned()),
    }
}
