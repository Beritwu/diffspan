//! Frozen evaluation baseline identity, drift detection and sample pairing.
//!
//! This lane guarantees that an evaluation run can be traced back to the exact
//! frozen baseline it was measured against, and that baseline-vs-candidate
//! sample rows are compared only when they genuinely align:
//!
//! * [`EvalBaselineManifest`] freezes the identity of one evaluation baseline:
//!   dataset, model, prompt template, generation parameters, run batch, metric
//!   units, canonical input/output content digests, the rule version and the
//!   expected sample manifest. [`validate_manifest`] refuses to accept a
//!   manifest with missing digests, an empty/missing expected sample manifest
//!   or malformed metric units.
//! * [`check_identity_drift`] compares a new manifest against the frozen one
//!   and reports every drift (dataset, rule version, parameter, digest, metric
//!   unit) as requiring a fresh baseline re-evaluation.
//! * [`payload_matches_baseline`] detects identical sample payload content even
//!   across a file rename: the comparison keys off canonical content digests,
//!   never off file names.
//! * [`pair_eval_samples`] aligns baseline and candidate sample records by
//!   `(sample_id, model_variant, repeat_round)`, enumerates added, missing,
//!   duplicate and malformed rows with explicit exclusion reasons and exact
//!   aligned denominators, and delegates every aligned payload comparison to
//!   [`diff_sdk::compare`]. Shuffled row order and fields listed in the ignore
//!   rules never trigger false mismatches; one missing plus one duplicated
//!   sample (identical total row count!) is reported as a coverage gap; and
//!   unpaired rows are never counted as metric improvements.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::{
    compare, ByteInput, BytesVerdict, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    ResponseStatus, SdkRequest, SourceInput,
};
use serde::{Deserialize, Serialize};

/// Version of the evaluation-baseline schema written into every report.
pub const EVAL_BASELINE_SCHEMA_VERSION: &str = "diff-sdk/eval-baseline/1";

/// Deterministic FNV-1a 64-bit offset basis.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Digest algorithm identifier emitted with every canonical digest.
pub const DIGEST_ALGORITHM: &str = "fnv1a64";

/// Compute the canonical FNV-1a 64-bit digest of raw bytes.
///
/// The digest is content-addressed and stable across file renames: it depends
/// only on the bytes, never on a name, path or timestamp.
pub fn canonical_digest_bytes(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Compute the canonical FNV-1a 64-bit digest of a UTF-8 string.
pub fn canonical_digest_text(text: &str) -> u64 {
    canonical_digest_bytes(text.as_bytes())
}

/// Format a 64-bit digest as its lower-case 16-digit hex representation.
pub fn format_digest_hex(digest: u64) -> String {
    let mut out = String::with_capacity(16);
    let _ = write!(&mut out, "{digest:016x}");
    out
}

/// Parse a lower-case (or upper-case) 16-digit hex digest string.
///
/// Returns `None` when the string is not exactly 16 hexadecimal digits.
pub fn parse_digest_hex(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.len() != 16 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(trimmed, 16).ok()
}

/// Unit a metric is reported in. Two runs are only comparable when their
/// metric units match exactly; a unit mismatch blocks comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalMetricUnit {
    /// Raw metric value, unscaled.
    Raw,
    /// Milliseconds of latency.
    Milliseconds,
    /// Fraction in `[0.0, 1.0]`.
    Fraction,
    /// Percentage in `[0.0, 100.0]`.
    Percent,
    /// Tokens counted.
    Tokens,
}

impl EvalMetricUnit {
    /// Snake-case unit name as used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            EvalMetricUnit::Raw => "raw",
            EvalMetricUnit::Milliseconds => "milliseconds",
            EvalMetricUnit::Fraction => "fraction",
            EvalMetricUnit::Percent => "percent",
            EvalMetricUnit::Tokens => "tokens",
        }
    }
}

/// One metric entry recorded by an evaluation run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalMetricEntry {
    /// Stable metric name (for example `exact_match_rate`).
    pub name: String,
    /// Observed metric value.
    pub value: f64,
    /// Unit the value is reported in.
    pub unit: EvalMetricUnit,
}

/// Frozen generation parameters of one evaluation run.
///
/// Parameters participate in baseline identity: changing any parameter after
/// the freeze drifts the baseline and requires re-evaluation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EvalRunParams {
    /// Sampling temperature; `None` when not applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    /// Nucleus-sampling top-p; `None` when not applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    /// Maximum generated tokens; `None` means unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    /// Random seed; `None` means the run was not seeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
}

/// Frozen identity and measurement context of one evaluation baseline.
///
/// Every digest is computed over canonical content (see
/// [`canonical_digest_text`]); identity never depends on file names, so a
/// renamed sample file with identical content is still the same baseline
/// ([`payload_matches_baseline`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalBaselineManifest {
    /// Schema version (`diff-sdk/eval-baseline/1`).
    pub schema_version: String,
    /// Stable baseline identifier frozen at creation.
    pub baseline_id: String,
    /// Dataset the baseline was built from.
    pub dataset: String,
    /// Model the baseline outputs were produced with.
    pub model: String,
    /// Prompt template identifier used for generation.
    pub prompt_template: String,
    /// Frozen generation parameters.
    pub params: EvalRunParams,
    /// Batch the frozen run was executed in.
    pub run_batch: String,
    /// Canonical digest of the concatenated canonical inputs, in `sample_id`
    /// order. `None` means the digest was never recorded; validation refuses
    /// to accept it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_input_digest: Option<String>,
    /// Canonical digest of the concatenated canonical outputs, in `sample_id`
    /// order. `None` means the digest was never recorded; validation refuses
    /// to accept it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_output_digest: Option<String>,
    /// Rule version the baseline was evaluated under.
    pub rule_version: String,
    /// Metric units the baseline reports; compared verbatim against the
    /// candidate side before any metric comparison.
    pub metric_units: Vec<EvalMetricEntry>,
    /// Expected sample manifest: the sample ids the frozen baseline must
    /// cover. An empty list blocks comparison.
    pub expected_sample_ids: Vec<String>,
}

impl EvalBaselineManifest {
    /// Build a manifest skeleton with the current schema version and no
    /// digests, sample manifest or metric units recorded.
    pub fn new(baseline_id: impl Into<String>) -> Self {
        Self {
            schema_version: EVAL_BASELINE_SCHEMA_VERSION.to_string(),
            baseline_id: baseline_id.into(),
            dataset: String::new(),
            model: String::new(),
            prompt_template: String::new(),
            params: EvalRunParams::default(),
            run_batch: String::new(),
            canonical_input_digest: None,
            canonical_output_digest: None,
            rule_version: String::new(),
            metric_units: Vec::new(),
            expected_sample_ids: Vec::new(),
        }
    }

    /// Recompute and record both canonical digests from the concatenated
    /// `(sample_id, content)` pairs in ascending `sample_id` order.
    ///
    /// Concatenation order is derived from content, never from the caller's
    /// row order, so shuffled manifests hash identically.
    pub fn set_digests_from_samples(&mut self, samples: &[EvalSampleRecord]) {
        let mut ordered: Vec<&EvalSampleRecord> = samples.iter().collect();
        ordered.sort_by(|a, b| a.sample_id.cmp(&b.sample_id));
        let mut input_text = String::new();
        let mut output_text = String::new();
        for sample in ordered {
            let _ = writeln!(input_text, "{}\t{}", sample.sample_id, sample.input_text);
            let _ = writeln!(output_text, "{}\t{}", sample.sample_id, sample.output_text);
        }
        self.canonical_input_digest = Some(format_digest_hex(canonical_digest_text(&input_text)));
        self.canonical_output_digest = Some(format_digest_hex(canonical_digest_text(&output_text)));
    }
}

/// Why a manifest was refused as a frozen baseline identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineRefusalReason {
    /// One or more structural problems were found (see `details`).
    Invalid,
    /// A canonical digest was missing or not a valid 16-digit hex digest.
    MissingDigest,
    /// The expected sample manifest was empty or missing.
    EmptySampleManifest,
    /// Metric units are missing, malformed or duplicated.
    MetricUnitMismatch,
}

/// Structured refusal describing why comparison against a baseline is blocked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineRefusal {
    /// Refusal classification.
    pub reason: BaselineRefusalReason,
    /// Human-readable explanation.
    pub message: String,
    /// Field paths involved, when applicable.
    pub fields: Vec<String>,
}

impl BaselineRefusal {
    /// Build a refusal with only `reason` and `message`.
    pub fn new(reason: BaselineRefusalReason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
            fields: Vec::new(),
        }
    }

    /// Append one involved field path to the refusal.
    pub fn with_field(mut self, field: impl Into<String>) -> Self {
        self.fields.push(field.into());
        self
    }
}

/// Validate a manifest as a usable frozen baseline identity.
///
/// # Errors
///
/// Returns a structured [`BaselineRefusal`] when digests are missing or
/// malformed, when the expected sample manifest is empty, or when metric
/// units are missing, duplicated or have an unknown unit name.
pub fn validate_manifest(manifest: &EvalBaselineManifest) -> Result<(), BaselineRefusal> {
    if manifest.baseline_id.trim().is_empty() {
        return Err(BaselineRefusal::new(
            BaselineRefusalReason::Invalid,
            "manifest baseline_id is empty",
        )
        .with_field("baseline_id"));
    }
    for digest_field in [
        (
            "canonical_input_digest",
            manifest.canonical_input_digest.as_deref(),
        ),
        (
            "canonical_output_digest",
            manifest.canonical_output_digest.as_deref(),
        ),
    ] {
        match digest_field.1 {
            None => {
                return Err(BaselineRefusal::new(
                    BaselineRefusalReason::MissingDigest,
                    format!("{} is missing; comparison is blocked", digest_field.0),
                )
                .with_field(digest_field.0));
            }
            Some(text) if parse_digest_hex(text).is_none() => {
                return Err(BaselineRefusal::new(
                    BaselineRefusalReason::MissingDigest,
                    format!("{} is not a valid 16-digit hex digest", digest_field.0),
                )
                .with_field(digest_field.0));
            }
            Some(_) => {}
        }
    }
    if manifest.expected_sample_ids.is_empty() {
        return Err(BaselineRefusal::new(
            BaselineRefusalReason::EmptySampleManifest,
            "expected_sample_ids is empty; comparison is blocked",
        )
        .with_field("expected_sample_ids"));
    }
    let mut seen_units = BTreeSet::new();
    for (index, entry) in manifest.metric_units.iter().enumerate() {
        if entry.name.trim().is_empty() {
            return Err(BaselineRefusal::new(
                BaselineRefusalReason::MetricUnitMismatch,
                format!("metric entry {index} has an empty name"),
            )
            .with_field("metric_units"));
        }
        if !seen_units.insert(entry.name.as_str()) {
            return Err(BaselineRefusal::new(
                BaselineRefusalReason::MetricUnitMismatch,
                format!("metric unit `{}` is duplicated", entry.name),
            )
            .with_field("metric_units"));
        }
    }
    if manifest.metric_units.is_empty() {
        return Err(BaselineRefusal::new(
            BaselineRefusalReason::MetricUnitMismatch,
            "metric_units is empty; comparison is blocked",
        )
        .with_field("metric_units"));
    }
    Ok(())
}

/// One identity or measurement drift between a frozen and a new manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineDrift {
    /// Frozen manifest field that drifted.
    pub field: String,
    /// Value recorded in the frozen manifest.
    pub frozen: String,
    /// Value recorded in the new manifest.
    pub observed: String,
}

/// Result of comparing a new manifest against the frozen baseline identity.
///
/// Metric-unit compatibility is checked at manifest level with
/// [`ensure_metric_units_match`], which blocks comparison outright; this
/// report additionally surfaces the unit drift as a named entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftReport {
    /// Whether any drift was detected; when `true`, the baseline must be
    /// re-evaluated before the new results may be compared against it.
    pub reevaluation_required: bool,
    /// Every drift found, in deterministic field order.
    pub drifts: Vec<BaselineDrift>,
}

fn option_text(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "<none>".to_string())
}

fn params_text(params: &EvalRunParams) -> String {
    format!(
        "temperature={:?};top_p={:?};max_output_tokens={:?};seed={:?}",
        params.temperature, params.top_p, params.max_output_tokens, params.seed
    )
}

fn units_text(units: &[EvalMetricEntry]) -> String {
    let mut entries: Vec<String> = units
        .iter()
        .map(|entry| format!("{}:{}", entry.name, entry.unit.as_str()))
        .collect();
    entries.sort();
    entries.join(",")
}

/// Compare a candidate manifest against the frozen baseline identity.
///
/// Any difference in dataset, model, prompt template, parameters, run batch,
/// rule version, canonical digests or metric units sets
/// [`DriftReport::reevaluation_required`]: the frozen baseline no longer
/// describes the candidate and must be re-evaluated.
pub fn check_identity_drift(
    frozen: &EvalBaselineManifest,
    candidate: &EvalBaselineManifest,
) -> DriftReport {
    let mut drifts = Vec::new();
    if frozen.baseline_id != candidate.baseline_id {
        drifts.push(BaselineDrift {
            field: "baseline_id".to_string(),
            frozen: frozen.baseline_id.clone(),
            observed: candidate.baseline_id.clone(),
        });
    }
    if frozen.dataset != candidate.dataset {
        drifts.push(BaselineDrift {
            field: "dataset".to_string(),
            frozen: frozen.dataset.clone(),
            observed: candidate.dataset.clone(),
        });
    }
    if frozen.model != candidate.model {
        drifts.push(BaselineDrift {
            field: "model".to_string(),
            frozen: frozen.model.clone(),
            observed: candidate.model.clone(),
        });
    }
    if frozen.prompt_template != candidate.prompt_template {
        drifts.push(BaselineDrift {
            field: "prompt_template".to_string(),
            frozen: frozen.prompt_template.clone(),
            observed: candidate.prompt_template.clone(),
        });
    }
    if frozen.params != candidate.params {
        drifts.push(BaselineDrift {
            field: "params".to_string(),
            frozen: params_text(&frozen.params),
            observed: params_text(&candidate.params),
        });
    }
    if frozen.run_batch != candidate.run_batch {
        drifts.push(BaselineDrift {
            field: "run_batch".to_string(),
            frozen: frozen.run_batch.clone(),
            observed: candidate.run_batch.clone(),
        });
    }
    if frozen.canonical_input_digest.as_deref() != candidate.canonical_input_digest.as_deref() {
        drifts.push(BaselineDrift {
            field: "canonical_input_digest".to_string(),
            frozen: option_text(&frozen.canonical_input_digest),
            observed: option_text(&candidate.canonical_input_digest),
        });
    }
    if frozen.canonical_output_digest.as_deref() != candidate.canonical_output_digest.as_deref() {
        drifts.push(BaselineDrift {
            field: "canonical_output_digest".to_string(),
            frozen: option_text(&frozen.canonical_output_digest),
            observed: option_text(&candidate.canonical_output_digest),
        });
    }
    if frozen.rule_version != candidate.rule_version {
        drifts.push(BaselineDrift {
            field: "rule_version".to_string(),
            frozen: frozen.rule_version.clone(),
            observed: candidate.rule_version.clone(),
        });
    }
    if units_text(&frozen.metric_units) != units_text(&candidate.metric_units) {
        drifts.push(BaselineDrift {
            field: "metric_units".to_string(),
            frozen: units_text(&frozen.metric_units),
            observed: units_text(&candidate.metric_units),
        });
    }
    DriftReport {
        reevaluation_required: !drifts.is_empty(),
        drifts,
    }
}

/// Check whether a manifest's recorded metric units match another manifest's
/// verbatim.
///
/// # Errors
///
/// Returns a [`BaselineRefusal`] with reason [`BaselineRefusalReason::MetricUnitMismatch`]
/// when the sorted metric names or units differ between the two manifests.
pub fn ensure_metric_units_match(
    baseline: &EvalBaselineManifest,
    candidate: &EvalBaselineManifest,
) -> Result<(), BaselineRefusal> {
    if units_text(&baseline.metric_units) == units_text(&candidate.metric_units) {
        Ok(())
    } else {
        Err(BaselineRefusal::new(
            BaselineRefusalReason::MetricUnitMismatch,
            format!(
                "metric units mismatch: baseline [{}] vs candidate [{}]",
                units_text(&baseline.metric_units),
                units_text(&candidate.metric_units)
            ),
        )
        .with_field("metric_units"))
    }
}

/// One baseline or candidate sample row of an evaluation run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalSampleRecord {
    /// Stable sample identifier within the run.
    pub sample_id: String,
    /// Model variant the row was produced with.
    pub model_variant: String,
    /// Repeat round of the sample (0-based when the run repeats a sample).
    pub repeat_round: u32,
    /// File name the payload was stored under. Names are display-only;
    /// identity is content-addressed.
    pub file_name: String,
    /// Canonical input content.
    pub input_text: String,
    /// Canonical output content.
    pub output_text: String,
    /// Per-row metric values recorded by the run.
    pub metrics: Vec<EvalMetricEntry>,
}

impl EvalSampleRecord {
    /// Build a minimal sample record with empty metrics.
    pub fn new(
        sample_id: impl Into<String>,
        model_variant: impl Into<String>,
        repeat_round: u32,
        input_text: impl Into<String>,
        output_text: impl Into<String>,
    ) -> Self {
        Self {
            sample_id: sample_id.into(),
            model_variant: model_variant.into(),
            repeat_round,
            file_name: String::new(),
            input_text: input_text.into(),
            output_text: output_text.into(),
            metrics: Vec::new(),
        }
    }

    /// Canonical content digest of `(input_text, output_text)`.
    ///
    /// Rename-invariant: identical content under a different `file_name`
    /// yields the same digest.
    pub fn payload_digest(&self) -> u64 {
        canonical_digest_text(&format!("{}\u{1}{},", self.input_text, self.output_text))
    }
}

/// Alignment key of one sample row: `(sample_id, model_variant, repeat_round)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EvalSampleKey {
    /// Sample identifier.
    pub sample_id: String,
    /// Model variant.
    pub model_variant: String,
    /// Repeat round.
    pub repeat_round: u32,
}

impl EvalSampleKey {
    /// Build the alignment key of a sample record.
    pub fn of(record: &EvalSampleRecord) -> Self {
        Self {
            sample_id: record.sample_id.clone(),
            model_variant: record.model_variant.clone(),
            repeat_round: record.repeat_round,
        }
    }
}

/// Why a candidate row was excluded from aligned comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionReason {
    /// The row is structurally malformed (empty `sample_id` or `model_variant`).
    MalformedRow,
    /// The alignment key appeared more than once; only the first occurrence
    /// (in file order) participates in pairing.
    DuplicateRow,
    /// The row has no baseline counterpart (added by the candidate).
    AddedRow,
    /// The candidate-side metric units differ from the frozen baseline's.
    MetricUnitMismatch,
}

/// One excluded candidate row with its explicit reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExcludedRow {
    /// Zero-based row index in candidate file order.
    pub row_index: usize,
    /// Sample id of the row when parseable.
    pub sample_id: String,
    /// Why the row was excluded.
    pub reason: ExclusionReason,
    /// Human-readable explanation.
    pub detail: String,
}

/// Alignment status of one baseline key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingStatus {
    /// Baseline and candidate rows aligned and payloads were compared.
    Paired,
    /// The baseline row has no candidate counterpart (missing sample).
    Missing,
}

/// Outcome of comparing one aligned payload pair through [`diff_sdk::compare`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairingOutcome {
    /// Whether the payloads were identical after ignoring configured fields.
    pub payloads_identical: bool,
    /// Why the payloads differ, when they differ.
    pub mismatch_reason: Option<String>,
    /// The compare request id used for this pair, echoed for traceability.
    pub compare_request_id: String,
}

/// One aligned baseline/candidate pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlignedPair {
    /// Alignment key of the pair.
    pub key: EvalSampleKey,
    /// Whether the row is paired or missing on the candidate side.
    pub status: PairingStatus,
    /// Payload comparison outcome; `None` for [`PairingStatus::Missing`].
    pub comparison: Option<PairingOutcome>,
}

/// Exact, denominator-carrying coverage of one baseline-vs-candidate pairing.
///
/// `unpaired_baseline` and `unpaired_candidate` are NEVER counted as metric
/// improvement or regression: only [`AlignedPair::comparison`] on
/// [`PairingStatus::Paired`] rows contributes to any metric delta.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SampleCoverageReport {
    /// Schema version (`diff-sdk/eval-baseline/1`).
    pub schema_version: String,
    /// Alignment key of every baseline row, in deterministic order.
    pub baseline_keys: Vec<EvalSampleKey>,
    /// Keys present on both sides, in deterministic order.
    pub aligned_keys: Vec<EvalSampleKey>,
    /// Keys present only in the baseline (missing samples).
    pub missing_in_candidate: Vec<EvalSampleKey>,
    /// Keys present only in the candidate (added samples).
    pub added_in_candidate: Vec<EvalSampleKey>,
    /// Candidate rows excluded from pairing, with reasons.
    pub excluded_rows: Vec<ExcludedRow>,
    /// Aligned pairs with comparison outcomes.
    pub pairs: Vec<AlignedPair>,
    /// Exact aligned denominator: count of [`PairingStatus::Paired`] rows.
    pub aligned_denominator: usize,
    /// Count of baseline rows without a candidate counterpart.
    pub unpaired_baseline: usize,
    /// Count of candidate rows without a baseline counterpart.
    pub unpaired_candidate: usize,
    /// Count of paired rows whose payloads are identical.
    pub payloads_identical: usize,
    /// Count of paired rows whose payloads differ.
    pub payloads_differing: usize,
    /// Whether coverage is complete: every expected baseline sample is paired
    /// and nothing was added, duplicated or excluded.
    pub coverage_complete: bool,
    /// Human-readable coverage gaps (missing, added, duplicate, malformed).
    pub coverage_gaps: Vec<String>,
}

fn strip_ignored_lines(text: &str, ignore_rules: &[String]) -> String {
    if ignore_rules.is_empty() {
        return text.to_string();
    }
    let mut kept: Vec<&str> = Vec::with_capacity(text.lines().count());
    for line in text.lines() {
        let trimmed = line.trim_start();
        let ignored = ignore_rules.iter().any(|rule| {
            let rule = rule.trim();
            !rule.is_empty() && trimmed.starts_with(rule)
        });
        if !ignored {
            kept.push(line);
        }
    }
    kept.join("\n")
}

fn payload_request_id(key: &EvalSampleKey) -> String {
    format!(
        "eval-payload-{}",
        format_digest_hex(canonical_digest_text(&format!("{key:?}")))
    )
}

fn compare_payloads(
    key: &EvalSampleKey,
    baseline: &EvalSampleRecord,
    candidate: &EvalSampleRecord,
    ignore_rules: &[String],
) -> PairingOutcome {
    let baseline_input = strip_ignored_lines(&baseline.input_text, ignore_rules);
    let baseline_output = strip_ignored_lines(&baseline.output_text, ignore_rules);
    let candidate_input = strip_ignored_lines(&candidate.input_text, ignore_rules);
    let candidate_output = strip_ignored_lines(&candidate.output_text, ignore_rules);
    let request_id = payload_request_id(key);
    let sdk_request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            request_id.clone(),
            key.sample_id.clone(),
            CompareMode::Exact,
            SourceInput::new("eval-baseline"),
            SourceInput::new("eval-candidate"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8(&format!("{baseline_input}\n{baseline_output}\n")),
            right: ByteInput::utf8(&format!("{candidate_input}\n{candidate_output}\n")),
        },
    };
    let response = compare(&sdk_request);
    match (&response.status, &response.outcome) {
        (ResponseStatus::Completed, CompareOutcome::Pair { result }) => {
            let identical = result.bytes.verdict == BytesVerdict::Same;
            PairingOutcome {
                payloads_identical: identical,
                mismatch_reason: if identical {
                    None
                } else {
                    Some(format!(
                        "payload differs; {} located change(s)",
                        result.changes.len()
                    ))
                },
                compare_request_id: response.request_id.unwrap_or_else(|| request_id.clone()),
            }
        }
        (status, outcome) => {
            let outcome_kind = match outcome {
                CompareOutcome::Pair { .. } => "pair",
                CompareOutcome::Error { .. } => "error",
                #[cfg(feature = "directory")]
                CompareOutcome::Directory { .. } => "directory",
            };
            PairingOutcome {
                payloads_identical: false,
                mismatch_reason: Some(format!(
                    "compare returned status `{}` with `{outcome_kind}` outcome",
                    status.as_str()
                )),
                compare_request_id: response.request_id.unwrap_or_else(|| request_id.clone()),
            }
        }
    }
}

/// Pair baseline and candidate sample rows and verify coverage.
///
/// Rows align on `(sample_id, model_variant, repeat_round)`; row order and the
/// fields named in `ignore_rules` never affect the result. Malformed rows
/// (empty `sample_id` or `model_variant`), duplicate alignment keys and rows
/// without a counterpart are enumerated as exclusions with explicit reasons;
/// the aligned denominator counts only fully paired rows.
///
/// When `candidate_metric_units` is supplied and differs from the frozen
/// baseline's units, every aligned row is excluded with
/// [`ExclusionReason::MetricUnitMismatch`] instead of being compared; when it
/// is `None`, no unit check runs (callers gate with
/// [`ensure_metric_units_match`] at the manifest level).
///
/// The function itself never fails: coverage gaps (including the equal-count
/// one-missing-plus-one-duplicated case) are reported inside the
/// [`SampleCoverageReport`].
pub fn pair_eval_samples(
    baseline: &EvalBaselineManifest,
    baseline_samples: &[EvalSampleRecord],
    candidate_samples: &[EvalSampleRecord],
    candidate_metric_units: Option<&[EvalMetricEntry]>,
    ignore_rules: &[String],
) -> SampleCoverageReport {
    let mut baseline_index: BTreeMap<EvalSampleKey, (usize, &EvalSampleRecord)> = BTreeMap::new();
    for (index, record) in baseline_samples.iter().enumerate() {
        if record.sample_id.trim().is_empty() || record.model_variant.trim().is_empty() {
            continue;
        }
        baseline_index
            .entry(EvalSampleKey::of(record))
            .or_insert((index, record));
    }

    let mut excluded_rows = Vec::new();
    let mut candidate_index: BTreeMap<EvalSampleKey, (usize, &EvalSampleRecord)> = BTreeMap::new();
    for (index, record) in candidate_samples.iter().enumerate() {
        if record.sample_id.trim().is_empty() || record.model_variant.trim().is_empty() {
            excluded_rows.push(ExcludedRow {
                row_index: index,
                sample_id: record.sample_id.clone(),
                reason: ExclusionReason::MalformedRow,
                detail: "sample_id or model_variant is empty".to_string(),
            });
            continue;
        }
        let key = EvalSampleKey::of(record);
        if candidate_index.contains_key(&key) {
            excluded_rows.push(ExcludedRow {
                row_index: index,
                sample_id: key.sample_id.clone(),
                reason: ExclusionReason::DuplicateRow,
                detail: format!(
                    "alignment key ({}, {}, round {}) appeared more than once",
                    key.sample_id, key.model_variant, key.repeat_round
                ),
            });
            continue;
        }
        let _ = &key;
        candidate_index.insert(key, (index, record));
    }

    let mut pairs = Vec::new();
    let mut aligned_keys = Vec::new();
    let mut missing_in_candidate = Vec::new();
    let mut aligned_denominator = 0usize;
    let mut payloads_identical = 0usize;
    let mut payloads_differing = 0usize;

    for (key, (_, baseline_record)) in &baseline_index {
        // Metric-unit compatibility is a manifest-level property; evaluate it
        // once and reuse it for every aligned row.
        let units_ok = match candidate_metric_units {
            Some(units) => {
                let candidate_units = EvalBaselineManifest {
                    schema_version: EVAL_BASELINE_SCHEMA_VERSION.to_string(),
                    baseline_id: baseline.baseline_id.clone(),
                    dataset: baseline.dataset.clone(),
                    model: baseline.model.clone(),
                    prompt_template: baseline.prompt_template.clone(),
                    params: EvalRunParams::default(),
                    run_batch: baseline.run_batch.clone(),
                    canonical_input_digest: baseline.canonical_input_digest.clone(),
                    canonical_output_digest: baseline.canonical_output_digest.clone(),
                    rule_version: baseline.rule_version.clone(),
                    metric_units: units.to_vec(),
                    expected_sample_ids: baseline.expected_sample_ids.clone(),
                };
                ensure_metric_units_match(baseline, &candidate_units).is_ok()
            }
            // No unit declaration supplied: pair anyway. The caller's contract
            // surface is the manifest-level `ensure_metric_units_match`.
            None => true,
        };
        match candidate_index.get(key) {
            None => {
                missing_in_candidate.push(key.clone());
                pairs.push(AlignedPair {
                    key: key.clone(),
                    status: PairingStatus::Missing,
                    comparison: None,
                });
            }
            Some((_, candidate_record)) => {
                if !units_ok {
                    excluded_rows.push(ExcludedRow {
                        row_index: candidate_index[key].0,
                        sample_id: key.sample_id.clone(),
                        reason: ExclusionReason::MetricUnitMismatch,
                        detail: "candidate metric units differ from the frozen baseline units"
                            .to_string(),
                    });
                    pairs.push(AlignedPair {
                        key: key.clone(),
                        status: PairingStatus::Missing,
                        comparison: None,
                    });
                    continue;
                }
                aligned_keys.push(key.clone());
                aligned_denominator += 1;
                let outcome =
                    compare_payloads(key, baseline_record, candidate_record, ignore_rules);
                if outcome.payloads_identical {
                    payloads_identical += 1;
                } else {
                    payloads_differing += 1;
                }
                pairs.push(AlignedPair {
                    key: key.clone(),
                    status: PairingStatus::Paired,
                    comparison: Some(outcome),
                });
            }
        }
    }

    let mut added_in_candidate = Vec::new();
    for key in candidate_index.keys() {
        if !baseline_index.contains_key(key) {
            added_in_candidate.push(key.clone());
            excluded_rows.push(ExcludedRow {
                row_index: candidate_index[key].0,
                sample_id: key.sample_id.clone(),
                reason: ExclusionReason::AddedRow,
                detail: format!(
                    "alignment key ({}, {}, round {}) has no baseline counterpart",
                    key.sample_id, key.model_variant, key.repeat_round
                ),
            });
        }
    }

    excluded_rows.sort_by_key(|row| row.row_index);
    let unpaired_baseline = missing_in_candidate.len();
    let unpaired_candidate = added_in_candidate.len()
        + excluded_rows
            .iter()
            .filter(|row| {
                matches!(
                    row.reason,
                    ExclusionReason::MalformedRow
                        | ExclusionReason::DuplicateRow
                        | ExclusionReason::MetricUnitMismatch
                )
            })
            .count();

    let mut coverage_gaps = Vec::new();
    for key in &missing_in_candidate {
        coverage_gaps.push(format!(
            "missing sample ({}, {}, round {}) in candidate",
            key.sample_id, key.model_variant, key.repeat_round
        ));
    }
    for key in &added_in_candidate {
        coverage_gaps.push(format!(
            "added sample ({}, {}, round {}) absent from baseline",
            key.sample_id, key.model_variant, key.repeat_round
        ));
    }
    for row in &excluded_rows {
        if matches!(
            row.reason,
            ExclusionReason::DuplicateRow | ExclusionReason::MalformedRow
        ) {
            coverage_gaps.push(format!("excluded row {}: {}", row.row_index, row.detail));
        }
    }
    let expected_missing: Vec<String> = baseline
        .expected_sample_ids
        .iter()
        .filter(|id| {
            !baseline_index
                .values()
                .any(|(_, record)| &record.sample_id == *id)
        })
        .cloned()
        .collect();
    for id in expected_missing {
        coverage_gaps.push(format!(
            "expected sample `{id}` never appeared in baseline rows"
        ));
    }

    let coverage_complete = coverage_gaps.is_empty() && unpaired_candidate == 0;

    SampleCoverageReport {
        schema_version: EVAL_BASELINE_SCHEMA_VERSION.to_string(),
        baseline_keys: baseline_index.keys().cloned().collect(),
        aligned_keys,
        missing_in_candidate,
        added_in_candidate,
        excluded_rows,
        pairs,
        aligned_denominator,
        unpaired_baseline,
        unpaired_candidate,
        payloads_identical,
        payloads_differing,
        coverage_complete,
        coverage_gaps,
    }
}

/// Detect identical payload content across a file rename.
///
/// Identity is decided by canonical content digests only: two records with
/// equal [`EvalSampleRecord::payload_digest`] values match even when their
/// `file_name` fields differ.
pub fn payload_matches_baseline(baseline: &EvalSampleRecord, candidate: &EvalSampleRecord) -> bool {
    baseline.payload_digest() == candidate.payload_digest()
}
