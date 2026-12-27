//! Work Product Classifier & Keep/Protect Ledger.
//!
//! This module classifies artifacts as work products (build artifacts,
//! temporary workspaces, duplicate dependencies, model checkpoints,
//! experiment outputs, generated media, intermediate artifacts and untracked
//! project files) and enforces **safety defaults** for keep/protect decisions:
//!
//! * Unique [`ExperimentOutput`] artifacts are **never** cleanup-suggested,
//!   even when they live inside directories that contain rebuildable caches.
//! * Unattributed models record byte footprint only
//!   ([`AttributionStatus::Unattributed`] → never auto-clean).
//! * [`UntrackedProjectFile`] artifacts are always listed separately from the
//!   cleanup suggestion set.
//!
//! # Automatic classification
//!
//! [`classify_path_automatically`], [`is_auto_protected_work_product`] and
//! [`build_auto_artifact`] provide path-based heuristic classification so
//! callers do not need hand-built fixtures. Leaf work-product assets (model
//! weights, experiment outputs, source/design assets, generated media) always
//! take precedence over ancestor cache or temporary directory components.
//!
//! # Keep/Protect ledger
//!
//! [`KeepRuleSet`] enforces the full set of keep/protect rules:
//!
//! * **Object/subtree/glob/prefix exclude rules** — individual objects, entire
//!   subtrees, glob patterns and path prefixes can be excluded from cleanup.
//! * **Permanent keep** — a rule can permanently protect a path.
//! * **Expiring protection** — a rule can protect a path until `expires_at_unix`.
//! * **Rerun dependency tracking** — [`RerunDependency`] tracks the last copy
//!   needed to rerun a build and protects it.
//! * **Hardlink alias resolution** — artifacts sharing an
//!   [`inode_key`](WorkProductArtifact::inode_key) protect all aliases.
//! * **User lock/unlock** — manual user locks and unlocks.
//! * **Conflict-defaults-to-protect** — across scans, renames and restarts,
//!   conflicts resolve to protecting the artifact.
//!
//! # Build cleanup preview
//!
//! [`build_cleanup_preview`] produces a preview that **excludes** protected
//! items and last rerun dependencies from the cleanup suggestion set.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// Artifact classification
// ---------------------------------------------------------------------------

/// Classification of a work product artifact.
///
/// Each artifact is classified into exactly one category. The category
/// determines the default keep/protect behavior and whether the artifact is
/// eligible for cleanup suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ArtifactClassification {
    /// A source file extracted or copied for a build or comparison.
    ExtractedSourceCopy,
    /// A build cache that can be rebuilt from source.
    BuildCache,
    /// A temporary workspace that can be safely recreated.
    TempWorkspace,
    /// A duplicate dependency that appears multiple times in the workspace.
    DuplicateDependency,
    /// A machine learning model checkpoint or model artifact.
    ModelCheckpoint,
    /// The unique output of an experiment (never cleanup-suggested).
    ExperimentOutput,
    /// Generated media (images, audio, video) produced by a build or tool.
    GeneratedMedia,
    /// An intermediate artifact produced during processing.
    IntermediateArtifact,
    /// A file not tracked by version control (always listed separately).
    UntrackedProjectFile,
}

impl ArtifactClassification {
    /// Return a human-readable name for this classification.
    pub fn name(&self) -> &'static str {
        match self {
            Self::ExtractedSourceCopy => "extracted_source_copy",
            Self::BuildCache => "build_cache",
            Self::TempWorkspace => "temp_workspace",
            Self::DuplicateDependency => "duplicate_dependency",
            Self::ModelCheckpoint => "model_checkpoint",
            Self::ExperimentOutput => "experiment_output",
            Self::GeneratedMedia => "generated_media",
            Self::IntermediateArtifact => "intermediate_artifact",
            Self::UntrackedProjectFile => "untracked_project_file",
        }
    }

    /// Return whether this classification is **never** eligible for cleanup
    /// suggestion, regardless of other rules.
    ///
    /// Only [`ExperimentOutput`](Self::ExperimentOutput) has this hard
    /// guarantee.
    pub fn is_never_cleanup_suggestible(&self) -> bool {
        matches!(self, Self::ExperimentOutput)
    }

    /// Return whether this classification is always listed separately from
    /// the cleanup suggestion set.
    ///
    /// Only [`UntrackedProjectFile`](Self::UntrackedProjectFile) has this
    /// behavior: it appears in a separate listing so the user is always aware
    /// of untracked files.
    pub fn is_always_listed_separately(&self) -> bool {
        matches!(self, Self::UntrackedProjectFile)
    }
}

/// Attribution status for a work product artifact.
///
/// Attribution determines whether an artifact can be automatically linked to a
/// source, owner or build process. Unattributed artifacts get conservative
/// protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AttributionStatus {
    /// The artifact is attributed to a known source, owner or build.
    Attributed,
    /// The artifact is not attributed. It records byte footprint only and is
    /// **never** auto-cleaned.
    Unattributed,
}

// ---------------------------------------------------------------------------
// Work product artifact
// ---------------------------------------------------------------------------

/// A single work product artifact with its classification, attribution and
/// metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkProductArtifact {
    /// The path to this artifact (relative to the workspace root).
    pub path: String,
    /// The classification of this artifact.
    pub classification: ArtifactClassification,
    /// The attribution status of this artifact.
    pub attribution_status: AttributionStatus,
    /// The byte size of this artifact (always recorded, even for unattributed
    /// artifacts).
    pub byte_size: u64,
    /// Optional inode key for hardlink alias resolution. Artifacts sharing the
    /// same `inode_key` are hardlinks of each other.
    pub inode_key: Option<String>,
    /// Optional unique experiment identifier. For [`ExperimentOutput`]
    /// artifacts, this identifies the unique experiment that produced this
    /// output.
    pub experiment_id: Option<String>,
    /// Optional parent directory path (for subtree rule matching).
    pub parent_directory: Option<String>,
}

impl WorkProductArtifact {
    /// Create a new artifact with the given path and classification.
    ///
    /// The artifact is created with [`AttributionStatus::Attributed`] by
    /// default. Use [`with_attribution`](Self::with_attribution) to create an
    /// unattributed artifact.
    ///
    /// # Examples
    ///
    /// ```
    /// use diff_sdk::work_product_guard::{ArtifactClassification, WorkProductArtifact};
    ///
    /// let artifact = WorkProductArtifact::new("build/cache.o", ArtifactClassification::BuildCache);
    /// assert_eq!(artifact.classification, ArtifactClassification::BuildCache);
    /// ```
    pub fn new(path: impl Into<String>, classification: ArtifactClassification) -> Self {
        Self {
            path: path.into(),
            classification,
            attribution_status: AttributionStatus::Attributed,
            byte_size: 0,
            inode_key: None,
            experiment_id: None,
            parent_directory: None,
        }
    }

    /// Create a new artifact with explicit attribution status.
    pub fn with_attribution(
        path: impl Into<String>,
        classification: ArtifactClassification,
        attribution_status: AttributionStatus,
    ) -> Self {
        Self {
            path: path.into(),
            classification,
            attribution_status,
            byte_size: 0,
            inode_key: None,
            experiment_id: None,
            parent_directory: None,
        }
    }

    /// Set the byte size.
    pub fn with_byte_size(mut self, byte_size: u64) -> Self {
        self.byte_size = byte_size;
        self
    }

    /// Set the inode key for hardlink alias resolution.
    pub fn with_inode_key(mut self, inode_key: impl Into<String>) -> Self {
        self.inode_key = Some(inode_key.into());
        self
    }

    /// Set the experiment identifier.
    pub fn with_experiment_id(mut self, experiment_id: impl Into<String>) -> Self {
        self.experiment_id = Some(experiment_id.into());
        self
    }

    /// Set the parent directory for subtree rule matching.
    pub fn with_parent_directory(mut self, parent_directory: impl Into<String>) -> Self {
        self.parent_directory = Some(parent_directory.into());
        self
    }

    /// Return whether this artifact is an unattributed model checkpoint.
    ///
    /// Unattributed models record byte footprint only and are **never**
    /// auto-cleaned.
    pub fn is_unattributed_model(&self) -> bool {
        self.classification == ArtifactClassification::ModelCheckpoint
            && self.attribution_status == AttributionStatus::Unattributed
    }

    /// Return whether this artifact is a unique experiment output.
    ///
    /// Unique experiment outputs are **never** cleanup-suggested, even when
    /// they live inside directories that contain rebuildable caches.
    pub fn is_unique_experiment_output(&self) -> bool {
        self.classification == ArtifactClassification::ExperimentOutput
            && self.experiment_id.is_some()
    }
}

// ---------------------------------------------------------------------------
// Automatic path classification
// ---------------------------------------------------------------------------

const MODEL_WEIGHT_SUFFIXES: &[&str] = &[
    ".safetensors",
    ".gguf",
    ".ckpt",
    ".pt",
    ".pth",
    ".onnx",
    ".tflite",
    ".mlmodel",
    ".mar",
];

const MODEL_DIR_SEGMENTS: &[&str] = &["models", "weights", "checkpoints"];

const EXPERIMENT_DIR_SEGMENTS: &[&str] = &[
    "experiments",
    "experiment",
    "eval_results",
    "runs",
    "samples",
    "wandb",
    "mlruns",
    "tensorboard",
];

const EXPERIMENT_FILE_NAMES: &[&str] = &["metrics.json", "eval_results.json", "benchmark.json"];

const SOURCE_ASSET_SUFFIXES: &[&str] = &[
    ".psd", ".ai", ".fig", ".sketch", ".blend", ".xcf", ".raw", ".dng", ".prproj", ".aep", ".docx",
    ".xlsx", ".pptx", ".ipynb", ".rs", ".py", ".ts", ".md", ".pdf", ".doc", ".xls", ".ppt",
    ".ods", ".odt", ".odp", ".rtf", ".csv", ".tsv", ".json", ".toml", ".yaml", ".yml", ".js",
    ".jsx", ".tsx", ".go", ".java", ".c", ".cpp", ".h", ".hpp", ".dwg", ".dxf", ".txt", ".sql",
];

const MEDIA_DIR_SEGMENTS: &[&str] = &["renders", "exports", "generated", "outputs"];

const MEDIA_ASSET_SUFFIXES: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".webp", ".svg", ".mp4", ".mov", ".wav", ".flac", ".mp3",
];

const STANDALONE_MEDIA_SUFFIXES: &[&str] = &[
    ".wav", ".mp4", ".mov", ".exr", ".png", ".jpg", ".jpeg", ".webp", ".svg",
];

const CACHE_FILE_SUFFIXES: &[&str] = &[".o", ".obj", ".pdb", ".d", ".pyc"];

/// Cross-platform Agent/engineering junk directory names that should be
/// treated as disposable caches, build outputs, dependencies, or temp
/// sandboxes.
pub const AGENT_JUNK_DIR_NAMES: &[&str] = &[
    "cache",
    ".cache",
    "caches",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".turbo",
    ".pnpm-store",
    "pnpm-store",
    "npm-cache",
    "cmake-build-debug",
    "cmake-build-release",
    "tmp",
    "temp",
    ".tmp",
    ".pytest_tmp",
];

/// Ordered parent/child directory pairs that identify nested Agent or
/// engineering junk directories even when the parent name alone is generic.
pub const AGENT_JUNK_DIR_PAIRS: &[(&str, &str)] = &[
    (".next", "cache"),
    (".gradle", "caches"),
    (".cargo", "registry"),
    ("node_modules", ".cache"),
];

fn normalize_path_for_classification(rel_path: &str) -> String {
    let replaced = rel_path.replace('\\', "/");
    let mut normalized = replaced.to_ascii_lowercase();
    while normalized.starts_with("./") {
        normalized.drain(..2);
    }
    normalized
}

fn has_any_suffix(filename: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| filename.ends_with(suffix))
}

fn has_parent_segment(segments: &[&str], names: &[&str]) -> bool {
    if segments.len() < 2 {
        return false;
    }
    segments[..segments.len() - 1]
        .iter()
        .any(|segment| names.contains(segment))
}

fn has_segment_pair(segments: &[&str], first: &str, second: &str) -> bool {
    segments
        .windows(2)
        .any(|pair| pair[0] == first && pair[1] == second)
}

fn is_model_checkpoint(filename: &str, segments: &[&str]) -> bool {
    // Partial `.tmp` / `.part` downloads under a model directory are not
    // finished checkpoints; let them fall through to temp/fallback handling.
    if filename.ends_with(".tmp") || filename.ends_with(".part") {
        return false;
    }
    if has_any_suffix(filename, MODEL_WEIGHT_SUFFIXES) {
        return true;
    }
    // `.bin` and other payload files count as model weights only when they
    // live under a model directory.
    has_parent_segment(segments, MODEL_DIR_SEGMENTS)
}

fn is_experiment_output(filename: &str, segments: &[&str]) -> bool {
    if filename.ends_with(".tmp") {
        return false;
    }
    filename.starts_with("events.out.tfevents")
        || EXPERIMENT_FILE_NAMES.contains(&filename)
        || has_parent_segment(segments, EXPERIMENT_DIR_SEGMENTS)
}

fn is_source_asset(filename: &str) -> bool {
    has_any_suffix(filename, SOURCE_ASSET_SUFFIXES)
}

fn is_generated_media(filename: &str, segments: &[&str]) -> bool {
    has_any_suffix(filename, STANDALONE_MEDIA_SUFFIXES)
        || (has_parent_segment(segments, MEDIA_DIR_SEGMENTS)
            && has_any_suffix(filename, MEDIA_ASSET_SUFFIXES))
}

fn is_temp_file_suffix(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".tmp")
        || lower.ends_with(".temp")
        || lower.ends_with(".bak")
        || lower.ends_with('~')
}

fn is_build_cache(filename: &str, segments: &[&str]) -> bool {
    if has_any_suffix(filename, CACHE_FILE_SUFFIXES) {
        return true;
    }
    if segments.len() < 2 {
        return false;
    }
    let parents = &segments[..segments.len() - 1];
    parents.iter().any(|segment| {
        matches!(
            *segment,
            ".cache"
                | "__pycache__"
                | ".pytest_cache"
                | ".mypy_cache"
                | ".ruff_cache"
                | ".turbo"
                | ".pnpm-store"
                | "pnpm-store"
                | "npm-cache"
                | "cmake-build-debug"
                | "cmake-build-release"
                | ".venv"
                | "venv"
                | "node_modules"
                | "dist"
                | "build"
        )
    }) || has_segment_pair(parents, "target", "debug")
        || has_segment_pair(parents, "target", "release")
        || parents
            .windows(3)
            .any(|window| window[0] == "target" && matches!(window[2], "debug" | "release"))
        || has_segment_pair(parents, "node_modules", ".cache")
        || has_segment_pair(parents, ".next", "cache")
        || has_segment_pair(parents, ".gradle", "caches")
        || has_segment_pair(parents, ".cargo", "registry")
}

fn is_temp_workspace(filename: &str, segments: &[&str]) -> bool {
    let in_temp_dir = segments.len() > 1
        && segments[..segments.len() - 1]
            .iter()
            .any(|segment| is_agent_temp_or_sandbox_dir_segment(segment));
    in_temp_dir || is_temp_file_suffix(filename)
}

/// Return whether a directory segment names a disposable Agent/engineering
/// cache directory.
pub fn is_agent_cache_dir_segment(segment: &str) -> bool {
    matches!(
        segment.to_ascii_lowercase().as_str(),
        "cache"
            | ".cache"
            | "caches"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".turbo"
            | ".pnpm-store"
            | "pnpm-store"
            | "npm-cache"
    )
}

/// Return whether a directory segment names a temporary or dynamic sandbox
/// directory (for example `tmp`, `extract-*`, or `*-staging`).
pub fn is_agent_temp_or_sandbox_dir_segment(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    matches!(lower.as_str(), "tmp" | "temp" | ".tmp" | ".pytest_tmp")
        || lower.ends_with("-staging")
        || lower.ends_with("-unpacked")
        || lower.starts_with("extract-")
        || lower.starts_with("test-sandbox-")
}

/// Return whether a directory segment names an Agent/engineering build output
/// directory such as `target`, `dist`, or `build`.
pub fn is_agent_build_output_dir_segment(segment: &str) -> bool {
    matches!(
        segment.to_ascii_lowercase().as_str(),
        "target" | "dist" | "build" | "cmake-build-debug" | "cmake-build-release"
    )
}

/// Return whether a directory segment names an installed dependency directory
/// such as `node_modules` or a virtual environment.
pub fn is_agent_dependency_dir_segment(segment: &str) -> bool {
    matches!(
        segment.to_ascii_lowercase().as_str(),
        "node_modules" | ".venv" | "venv"
    )
}

/// Return whether a directory segment is any known Agent/engineering junk
/// directory: cache, temp/sandbox, build output, or dependency directory.
pub fn is_agent_junk_dir_segment(segment: &str) -> bool {
    is_agent_cache_dir_segment(segment)
        || is_agent_temp_or_sandbox_dir_segment(segment)
        || is_agent_build_output_dir_segment(segment)
        || is_agent_dependency_dir_segment(segment)
}

/// Return whether an adjacent parent/child directory pair matches a known
/// nested Agent/engineering junk directory pair.
pub fn is_agent_junk_dir_pair(first: &str, second: &str) -> bool {
    AGENT_JUNK_DIR_PAIRS.iter().any(|&(left, right)| {
        first.eq_ignore_ascii_case(left) && second.eq_ignore_ascii_case(right)
    })
}

/// Return the full list of static Agent/engineering junk directory names as
/// owned strings for configuration or matching APIs.
pub fn default_agent_junk_dir_names() -> Vec<String> {
    AGENT_JUNK_DIR_NAMES.iter().map(|s| (*s).to_string()).collect()
}

/// Return the first dynamic sandbox/staging/unpacked/extract parent segment or
/// nested junk directory pair matched by a relative path, if any.
pub fn matching_agent_junk_pattern_or_pair(rel_path: &str) -> Option<String> {
    let normalized = rel_path.replace('\\', "/");
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let parents = &segments[..segments.len().saturating_sub(1)];
    for segment in parents {
        let lower = segment.to_ascii_lowercase();
        if lower.ends_with("-staging")
            || lower.ends_with("-unpacked")
            || lower.starts_with("extract-")
            || lower.starts_with("test-sandbox-")
        {
            return Some((*segment).to_string());
        }
    }
    parents.windows(2).find_map(|pair| {
        if is_agent_junk_dir_pair(pair[0], pair[1]) {
            Some(format!("{}/{}", pair[0], pair[1]))
        } else {
            None
        }
    })
}

/// Return whether a relative path lives inside an Agent/engineering junk
/// directory, including Rust `target` debug/release output directories.
pub fn is_agent_junk_rel_path(rel_path: &str) -> bool {
    let normalized = normalize_path_for_classification(rel_path);
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.len() < 2 {
        return false;
    }
    let parents = &segments[..segments.len() - 1];
    parents
        .iter()
        .any(|segment| is_agent_junk_dir_segment(segment))
        || parents
            .windows(2)
            .any(|pair| is_agent_junk_dir_pair(pair[0], pair[1]))
        || has_segment_pair(parents, "target", "debug")
        || has_segment_pair(parents, "target", "release")
        || parents
            .windows(3)
            .any(|window| window[0] == "target" && matches!(window[2], "debug" | "release"))
}

/// Return whether a relative path is a tool-internal metadata file generated
/// by package managers, Python tooling, or Rust's cargo target directory.
pub fn is_tool_internal_metadata_rel_path(rel_path: &str) -> bool {
    let normalized = normalize_path_for_classification(rel_path);
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    is_tool_internal_metadata_segments(&segments)
}

fn is_tool_internal_metadata_segments(segments: &[&str]) -> bool {
    if segments.len() < 2 {
        return false;
    }
    let parents = &segments[..segments.len() - 1];
    parents.iter().any(|segment| {
        matches!(
            *segment,
            ".mypy_cache"
                | ".pytest_cache"
                | ".ruff_cache"
                | ".turbo"
                | ".pnpm-store"
                | "pnpm-store"
                | "npm-cache"
                | "node_modules"
        )
    }) || has_segment_pair(parents, "node_modules", ".cache")
        || has_segment_pair(parents, ".next", "cache")
        || has_segment_pair(parents, ".gradle", "caches")
        || has_segment_pair(parents, ".cargo", "registry")
        || parents
            .windows(3)
            .any(|window| window[0] == "target" && window[2] == ".fingerprint")
        || parents
            .windows(4)
            .any(|window| window[0] == "target" && window[3] == ".fingerprint")
}

/// Return whether a relative path is an organizer-protected work product that
/// should never be suggested for cleanup.
pub fn is_organizer_protected_work_product(rel_path: &str) -> bool {
    let normalized = normalize_path_for_classification(rel_path);
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }
    match classify_path_automatically(rel_path).0 {
        ArtifactClassification::ModelCheckpoint
        | ArtifactClassification::ExperimentOutput
        | ArtifactClassification::ExtractedSourceCopy => true,
        ArtifactClassification::GeneratedMedia => true,
        ArtifactClassification::UntrackedProjectFile => {
            has_parent_segment(&segments, MEDIA_DIR_SEGMENTS)
        }
        _ => false,
    }
}

/// Automatically classify a relative workspace path into an
/// [`ArtifactClassification`] and [`AttributionStatus`].
///
/// Matching is case-insensitive and accepts either `/` or `\` separators.
/// Leaf work-product assets always win over rebuildable cache or temporary
/// directory components in ancestor segments: for example,
/// `target/debug/model.safetensors` is still a
/// [`ModelCheckpoint`](ArtifactClassification::ModelCheckpoint) and
/// `experiments/run1/metrics.json` is still an
/// [`ExperimentOutput`](ArtifactClassification::ExperimentOutput).
///
/// Precedence:
///
/// 1. Model weights / checkpoints → `ModelCheckpoint`, `Unattributed`.
/// 2. Experiment outputs → `ExperimentOutput`, `Attributed`.
/// 3. Tool-internal metadata → `BuildCache`, `Attributed`.
/// 4. Source assets, design files, editable docs & code →
///    `ExtractedSourceCopy`, `Unattributed`.
/// 5. Generated media → `GeneratedMedia`, `Unattributed`.
/// 6. Temporary file suffixes → `TempWorkspace`, `Attributed`.
/// 7. Rebuildable build cache → `BuildCache`, `Attributed`.
/// 8. Temporary workspace → `TempWorkspace`, `Attributed`.
/// 9. Conservative fallback → `UntrackedProjectFile`, `Unattributed`.
pub fn classify_path_automatically(rel_path: &str) -> (ArtifactClassification, AttributionStatus) {
    let normalized = normalize_path_for_classification(rel_path);
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let filename = segments.last().copied().unwrap_or("");

    if is_model_checkpoint(filename, &segments) {
        return (
            ArtifactClassification::ModelCheckpoint,
            AttributionStatus::Unattributed,
        );
    }

    if is_experiment_output(filename, &segments) {
        return (
            ArtifactClassification::ExperimentOutput,
            AttributionStatus::Attributed,
        );
    }

    if is_tool_internal_metadata_segments(&segments) {
        return (
            ArtifactClassification::BuildCache,
            AttributionStatus::Attributed,
        );
    }

    if is_source_asset(filename) {
        return (
            ArtifactClassification::ExtractedSourceCopy,
            AttributionStatus::Unattributed,
        );
    }

    if is_generated_media(filename, &segments) {
        return (
            ArtifactClassification::GeneratedMedia,
            AttributionStatus::Unattributed,
        );
    }

    if is_temp_file_suffix(filename) {
        return (
            ArtifactClassification::TempWorkspace,
            AttributionStatus::Attributed,
        );
    }

    if is_build_cache(filename, &segments) {
        return (
            ArtifactClassification::BuildCache,
            AttributionStatus::Attributed,
        );
    }

    if is_temp_workspace(filename, &segments) {
        return (
            ArtifactClassification::TempWorkspace,
            AttributionStatus::Attributed,
        );
    }

    (
        ArtifactClassification::UntrackedProjectFile,
        AttributionStatus::Unattributed,
    )
}

fn classification_is_auto_protected(classification: ArtifactClassification) -> bool {
    matches!(
        classification,
        ArtifactClassification::ModelCheckpoint
            | ArtifactClassification::ExperimentOutput
            | ArtifactClassification::GeneratedMedia
    )
}

/// Return whether a relative workspace path is automatically protected from
/// cleanup suggestion.
///
/// Model checkpoints, experiment outputs, source/design assets, generated
/// media and the conservative fallback for unknown files are protected.
/// Rebuildable build cache and temporary workspace paths are not protected by
/// default and remain eligible for cleanup unless a [`KeepRuleSet`] protects
/// them.
pub fn is_auto_protected_work_product(rel_path: &str) -> bool {
    let (classification, attribution_status) = classify_path_automatically(rel_path);
    attribution_status == AttributionStatus::Unattributed
        || classification_is_auto_protected(classification)
        || matches!(
            classification,
            ArtifactClassification::ExtractedSourceCopy
                | ArtifactClassification::UntrackedProjectFile
        )
}

fn derive_experiment_id(rel_path: &str) -> String {
    let normalized = rel_path.replace('\\', "/");
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    for (index, segment) in segments.iter().enumerate() {
        let lowered = segment.to_ascii_lowercase();
        if EXPERIMENT_DIR_SEGMENTS.contains(&lowered.as_str()) {
            if let Some(next) = segments.get(index + 1) {
                return (*next).to_string();
            }
            return (*segment).to_string();
        }
    }
    segments
        .last()
        .map(|segment| (*segment).to_string())
        .unwrap_or_else(|| "experiment".to_string())
}

/// Build a [`WorkProductArtifact`] using automatic path classification.
///
/// The returned artifact carries the automatically classified
/// [`ArtifactClassification`] and [`AttributionStatus`], the supplied
/// `byte_size` and optional `inode_key`. For
/// [`ExperimentOutput`](ArtifactClassification::ExperimentOutput) artifacts an
/// `experiment_id` is derived from the path so
/// [`WorkProductArtifact::is_unique_experiment_output`] holds.
pub fn build_auto_artifact(
    rel_path: &str,
    byte_size: u64,
    inode_key: Option<String>,
) -> WorkProductArtifact {
    let (classification, attribution_status) = classify_path_automatically(rel_path);
    let experiment_id = if classification == ArtifactClassification::ExperimentOutput {
        Some(derive_experiment_id(rel_path))
    } else {
        None
    };
    WorkProductArtifact {
        path: rel_path.to_string(),
        classification,
        attribution_status,
        byte_size,
        inode_key,
        experiment_id,
        parent_directory: None,
    }
}

// ---------------------------------------------------------------------------
// Read-only workspace discovery
// ---------------------------------------------------------------------------

/// A project discovered by `kondo-lib` along with its rebuildable artifact
/// directories.
///
/// This is a read-only description: discovery never modifies or deletes the
/// project tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredProjectCacheDir {
    /// Human-readable project name reported by the discovery backend.
    pub project_name: String,
    /// Project artifact type reported by the discovery backend.
    pub project_type: String,
    /// Root path of the discovered project.
    pub root_path: String,
    /// Artifact or cache directories reported for the project by `kondo-lib`.
    pub artifact_dirs: Vec<String>,
    /// Total size in bytes of the project's artifact directories as computed by
    /// `Project::size`.
    pub estimated_bytes: u64,
}

/// Normalize a filesystem path for cache-coverage comparisons.
///
/// Paths are lowercased and use forward slashes so that platform-specific
/// separators compare consistently.
fn normalize_discovery_path(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/").to_lowercase()
}

/// Return `true` when `meta` describes a symbolic link or, on Windows, a
/// reparse point such as a directory junction or mount point.
#[cfg(windows)]
fn is_link_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
}

/// Return `true` when `meta` describes a symbolic link.
#[cfg(not(windows))]
fn is_link_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Sum the sizes of regular files below `dir` without modifying the tree.
///
/// The traversal is iterative and strictly read-only. When `follow_links` is
/// `false`, symbolic links and reparse points are not traversed and their
/// targets are not counted.
fn dir_byte_size_readonly(dir: &std::path::Path, follow_links: bool) -> u64 {
    let mut total: u64 = 0;
    let mut stack: Vec<std::path::PathBuf> = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = match std::fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let meta = if follow_links {
                std::fs::metadata(&entry_path)
            } else {
                std::fs::symlink_metadata(&entry_path)
            };
            let meta = match meta {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if !follow_links && is_link_or_reparse_point(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry_path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Read-only audit summary for a candidate directory considered for automatic cleanup.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirectoryCleanupAudit {
    /// Workspace-relative, forward-slash normalized path of the audited candidate directory.
    pub candidate_rel_path: String,
    /// Total number of regular files encountered during the audit.
    pub total_files: usize,
    /// Sum of logical file sizes in bytes for all regular files.
    pub total_logical_bytes: u64,
    /// Sum of allocated file sizes in bytes for all regular files.
    pub total_allocated_bytes: u64,
    /// Whether `total_allocated_bytes` was backed by real OS allocation probes
    /// (`true` when every inspected file had a verified probe, `false` otherwise).
    #[serde(default)]
    pub allocated_bytes_verified: bool,
    /// Number of files protected by keep rules or classified as protected work products.
    pub protected_file_count: usize,
    /// Number of files classified as unknown project source files.
    pub unknown_file_count: usize,
    /// Number of symlinks or reparse points encountered and skipped.
    pub symlink_or_reparse_count: usize,
    /// Whether the directory traversal completed without skipped entries or errors.
    pub traversal_complete: bool,
    /// Whether the directory can be auto-deleted without risk.
    pub safe_to_auto_delete: bool,
    /// Whether the directory is locked because it is mixed or otherwise blocked.
    pub locked_mixed_directory: bool,
    /// Whether the directory is preselected for automatic cleanup.
    pub preselected: bool,
    /// Sorted list of reasons that block automatic cleanup.
    pub skip_reasons: Vec<String>,
    /// Deterministic snapshot fingerprint of the audited file set.
    pub snapshot_fingerprint: diff_core::ContentRevision,
}

/// Result of re-verifying a previously audited candidate directory before cleanup.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirectoryCleanupReverify {
    /// Whether the directory is still allowed to be automatically cleaned.
    pub allowed: bool,
    /// Whether the directory contents changed since the prior audit.
    pub drifted: bool,
    /// Fresh audit computed immediately before cleanup.
    pub current_audit: DirectoryCleanupAudit,
    /// Reasons blocking the cleanup, if any.
    pub blocking_reasons: Vec<String>,
}

/// Probe the allocated byte size for a file without modifying it.
///
/// Returns `None` when the platform cannot verify the allocation.
#[cfg(feature = "directory")]
fn probe_file_allocated_bytes(
    path: &std::path::Path,
    meta: &std::fs::Metadata,
) -> Option<u64> {
    Some(diff_local::space_dups::probe_allocated_and_sparse(path, meta).0)
}

/// Probe the allocated byte size for a file using Unix block accounting.
#[cfg(all(not(feature = "directory"), unix))]
fn probe_file_allocated_bytes(
    path: &std::path::Path,
    meta: &std::fs::Metadata,
) -> Option<u64> {
    let _ = path;
    use std::os::unix::fs::MetadataExt;
    Some(meta.blocks().saturating_mul(512))
}

/// Probe the allocated byte size for a file; non-Unix fallback is unverified.
#[cfg(all(not(feature = "directory"), not(unix)))]
fn probe_file_allocated_bytes(
    path: &std::path::Path,
    meta: &std::fs::Metadata,
) -> Option<u64> {
    let _ = (path, meta);
    None
}

/// Probe a physical object identifier for a file, when the platform supports it.
#[cfg(feature = "directory")]
fn probe_file_inode_key(path: &std::path::Path) -> Option<String> {
    diff_local::space_dups::probe_physical_object_id(path)
        .map(|pid| format!("{}:{}", pid.volume_id, pid.object_id))
}

/// Probe a device/inode identifier for a file using Unix metadata.
#[cfg(all(not(feature = "directory"), unix))]
fn probe_file_inode_key(path: &std::path::Path) -> Option<String> {
    std::fs::symlink_metadata(path).ok().map(|m| {
        use std::os::unix::fs::MetadataExt;
        format!("{}:{}", m.dev(), m.ino())
    })
}

/// Probe a physical object identifier; unavailable without the `directory` feature on non-Unix.
#[cfg(all(not(feature = "directory"), not(unix)))]
fn probe_file_inode_key(path: &std::path::Path) -> Option<String> {
    let _ = path;
    None
}

/// Convert `path` into a forward-slash workspace-relative path, falling back to `fallback`.
fn workspace_relative_slash_path(
    workspace_root: &std::path::Path,
    path: &std::path::Path,
    fallback: &std::path::Path,
) -> String {
    let relative = path.strip_prefix(workspace_root).unwrap_or(fallback);
    relative.to_string_lossy().replace('\\', "/")
}

/// Build a deterministic [`diff_core::ContentRevision`] over the file snapshot metadata.
fn content_revision_of_directory_snapshot(
    total_files: usize,
    entries: &[(String, u64, u128)],
) -> diff_core::ContentRevision {
    let mut buffer: Vec<u8> = Vec::with_capacity(8 + entries.len() * 32);
    buffer.extend_from_slice(&(total_files as u64).to_le_bytes());
    for (rel_path, len, mtime_nanos) in entries {
        buffer.extend_from_slice(&(rel_path.len() as u64).to_le_bytes());
        buffer.extend_from_slice(rel_path.as_bytes());
        buffer.extend_from_slice(&len.to_le_bytes());
        buffer.extend_from_slice(&mtime_nanos.to_le_bytes());
    }
    diff_core::ContentRevision::of_bytes(buffer.as_slice())
}

/// Build a locked audit for a candidate directory that cannot be inspected or traversed.
fn blocked_directory_cleanup_audit(
    candidate_rel_path: String,
    detail: String,
    symlink_or_reparse_count: usize,
) -> DirectoryCleanupAudit {
    let snapshot_fingerprint = content_revision_of_directory_snapshot(0, &[]);
    DirectoryCleanupAudit {
        candidate_rel_path: candidate_rel_path.clone(),
        total_files: 0,
        total_logical_bytes: 0,
        total_allocated_bytes: 0,
        allocated_bytes_verified: false,
        protected_file_count: 0,
        unknown_file_count: 0,
        symlink_or_reparse_count,
        traversal_complete: false,
        safe_to_auto_delete: false,
        locked_mixed_directory: true,
        preselected: false,
        skip_reasons: vec![format!("{candidate_rel_path}: {detail}")],
        snapshot_fingerprint,
    }
}

/// Audit a candidate directory read-only for automatic cleanup suitability.
///
/// The traversal is iterative with a fixed depth cap of [`MAX_SCAN_DEPTH`] levels,
/// never applies a file-count cap or timeout, never follows symlinks or reparse
/// points, and collects every blocking reason across the entire directory tree.
/// Candidate directories that escape the workspace root are rejected without
/// echoing the host absolute path.
pub fn audit_candidate_directory_cleanup(
    workspace_root: &std::path::Path,
    candidate_dir: &std::path::Path,
    keep_rules: &KeepRuleSet,
) -> DirectoryCleanupAudit {
    const MAX_SCAN_DEPTH: usize = 64;
    const OUTSIDE_WORKSPACE_LABEL: &str = "<outside-workspace>";

    let canonical_workspace = match std::fs::canonicalize(workspace_root) {
        Ok(path) => path,
        Err(_) => {
            return blocked_directory_cleanup_audit(
                OUTSIDE_WORKSPACE_LABEL.to_string(),
                "workspace root could not be resolved".to_string(),
                0,
            );
        }
    };

    if candidate_dir
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return blocked_directory_cleanup_audit(
            OUTSIDE_WORKSPACE_LABEL.to_string(),
            "candidate directory escapes workspace root".to_string(),
            0,
        );
    }

    let resolved_candidate = if candidate_dir.is_absolute() {
        candidate_dir.to_path_buf()
    } else {
        workspace_root.join(candidate_dir)
    };

    let safe_lexical_relative = |path: &std::path::Path| -> String {
        if let Ok(relative) = path.strip_prefix(&canonical_workspace) {
            return relative.to_string_lossy().replace('\\', "/");
        }
        if let Ok(relative) = path.strip_prefix(workspace_root) {
            return relative.to_string_lossy().replace('\\', "/");
        }
        OUTSIDE_WORKSPACE_LABEL.to_string()
    };

    let root_meta = match std::fs::symlink_metadata(&resolved_candidate) {
        Ok(meta) => meta,
        Err(err) => {
            return blocked_directory_cleanup_audit(
                safe_lexical_relative(&resolved_candidate),
                format!("unable to inspect candidate directory ({err})"),
                0,
            );
        }
    };
    if is_link_or_reparse_point(&root_meta) {
        return blocked_directory_cleanup_audit(
            safe_lexical_relative(&resolved_candidate),
            "symlink or reparse point skipped".to_string(),
            1,
        );
    }
    if !root_meta.is_dir() {
        return blocked_directory_cleanup_audit(
            safe_lexical_relative(&resolved_candidate),
            "not a directory".to_string(),
            0,
        );
    }

    let canonical_candidate = match std::fs::canonicalize(&resolved_candidate) {
        Ok(path) => path,
        Err(err) => {
            return blocked_directory_cleanup_audit(
                safe_lexical_relative(&resolved_candidate),
                format!("unable to resolve candidate directory ({err})"),
                0,
            );
        }
    };
    if !canonical_candidate.starts_with(&canonical_workspace)
        || canonical_candidate == canonical_workspace
    {
        return blocked_directory_cleanup_audit(
            OUTSIDE_WORKSPACE_LABEL.to_string(),
            "candidate directory escapes workspace root".to_string(),
            0,
        );
    }

    let canonical_relative = match canonical_candidate.strip_prefix(&canonical_workspace) {
        Ok(relative) => relative,
        Err(_) => {
            return blocked_directory_cleanup_audit(
                OUTSIDE_WORKSPACE_LABEL.to_string(),
                "candidate directory escapes workspace root".to_string(),
                0,
            );
        }
    };

    let canonical_ancestors: Vec<std::path::Component<'_>> =
        canonical_relative.components().collect();
    let mut canonical_ancestor = canonical_workspace.clone();
    for component in canonical_ancestors
        .iter()
        .take(canonical_ancestors.len().saturating_sub(1))
    {
        canonical_ancestor.push(component);
        if let Ok(ancestor_meta) = std::fs::symlink_metadata(&canonical_ancestor) {
            if is_link_or_reparse_point(&ancestor_meta) {
                return blocked_directory_cleanup_audit(
                    OUTSIDE_WORKSPACE_LABEL.to_string(),
                    "candidate directory traverses symlink or reparse point".to_string(),
                    1,
                );
            }
        }
    }

    if let Ok(lexical_relative) = resolved_candidate.strip_prefix(workspace_root) {
        let mut lexical_ancestor = workspace_root.to_path_buf();
        for component in lexical_relative.components() {
            lexical_ancestor.push(component);
            if let Ok(ancestor_meta) = std::fs::symlink_metadata(&lexical_ancestor) {
                if is_link_or_reparse_point(&ancestor_meta) {
                    return blocked_directory_cleanup_audit(
                        OUTSIDE_WORKSPACE_LABEL.to_string(),
                        "candidate directory traverses symlink or reparse point".to_string(),
                        1,
                    );
                }
            }
        }
    }

    let candidate_rel_path = canonical_relative.to_string_lossy().replace('\\', "/");

    let mut total_files: usize = 0;
    let mut total_logical_bytes: u64 = 0;
    let mut total_allocated_bytes: u64 = 0;
    let mut allocated_bytes_verified = cfg!(any(feature = "directory", unix));
    let mut protected_file_count: usize = 0;
    let mut unknown_file_count: usize = 0;
    let mut symlink_or_reparse_count: usize = 0;
    let mut traversal_complete = true;
    let mut skip_reasons: Vec<String> = Vec::new();
    let mut fingerprint_entries: Vec<(String, u64, u128)> = Vec::new();

    let mut visited: std::collections::HashSet<std::path::PathBuf> =
        std::collections::HashSet::new();
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(resolved_candidate.clone(), 0)];
    let root_key = std::fs::canonicalize(&resolved_candidate)
        .unwrap_or_else(|_| resolved_candidate.clone());
    visited.insert(root_key);

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);

    while let Some((current, depth)) = stack.pop() {
        let current_rel = workspace_relative_slash_path(
            workspace_root,
            &current,
            std::path::Path::new(OUTSIDE_WORKSPACE_LABEL),
        );
        let read_dir = match std::fs::read_dir(&current) {
            Ok(read_dir) => read_dir,
            Err(err) => {
                traversal_complete = false;
                skip_reasons.push(format!("{current_rel}: unable to read directory ({err})"));
                continue;
            }
        };

        let mut entries: Vec<std::fs::DirEntry> = Vec::new();
        for entry in read_dir {
            match entry {
                Ok(entry) => entries.push(entry),
                Err(err) => {
                    traversal_complete = false;
                    skip_reasons
                        .push(format!("{current_rel}: unable to read directory entry ({err})"));
                }
            }
        }
        entries.sort_by_key(|entry| entry.file_name());

        for entry in entries {
            let entry_path = entry.path();
            let rel_path = workspace_relative_slash_path(
                workspace_root,
                &entry_path,
                std::path::Path::new(OUTSIDE_WORKSPACE_LABEL),
            );
            let meta = match std::fs::symlink_metadata(&entry_path) {
                Ok(meta) => meta,
                Err(err) => {
                    traversal_complete = false;
                    skip_reasons.push(format!("{rel_path}: unable to inspect entry ({err})"));
                    continue;
                }
            };

            if is_link_or_reparse_point(&meta) {
                symlink_or_reparse_count += 1;
                traversal_complete = false;
                skip_reasons.push(format!("{rel_path}: symlink or reparse point skipped"));
                continue;
            }

            if meta.is_dir() {
                if depth >= MAX_SCAN_DEPTH {
                    traversal_complete = false;
                    skip_reasons.push(format!("scan depth limit exceeded: {rel_path}"));
                    continue;
                }
                let key = std::fs::canonicalize(&entry_path)
                    .unwrap_or_else(|_| entry_path.clone());
                if visited.insert(key) {
                    stack.push((entry_path, depth + 1));
                } else {
                    traversal_complete = false;
                    skip_reasons.push(format!("{rel_path}: directory cycle skipped"));
                }
                continue;
            }

            if meta.is_file() {
                let logical_len = meta.len();
                total_files += 1;
                total_logical_bytes = total_logical_bytes.saturating_add(logical_len);
                match probe_file_allocated_bytes(&entry_path, &meta) {
                    Some(allocated) => {
                        total_allocated_bytes = total_allocated_bytes.saturating_add(allocated);
                    }
                    None => {
                        allocated_bytes_verified = false;
                    }
                }
                let mtime_nanos = meta
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|duration| duration.as_nanos())
                    .unwrap_or(0);
                fingerprint_entries.push((rel_path.clone(), logical_len, mtime_nanos));

                let (classification, attribution) = classify_path_automatically(&rel_path);
                let artifact = build_auto_artifact(
                    &rel_path,
                    logical_len,
                    probe_file_inode_key(&entry_path),
                );
                let keep_protected = keep_rules.is_protected(&rel_path, now_unix, Some(&artifact));
                let attributed = attribution == AttributionStatus::Attributed;

                if keep_protected {
                    protected_file_count += 1;
                    skip_reasons.push(format!("{rel_path}: protected by keep rule"));
                } else if matches!(
                    classification,
                    ArtifactClassification::BuildCache | ArtifactClassification::TempWorkspace
                ) && attributed
                {
                    // Safe rebuildable cache or temporary workspace file.
                } else if classification == ArtifactClassification::UntrackedProjectFile {
                    unknown_file_count += 1;
                    skip_reasons.push(format!(
                        "{rel_path}: unknown source file ({})",
                        classification.name()
                    ));
                } else {
                    protected_file_count += 1;
                    skip_reasons.push(format!(
                        "{rel_path}: protected work product ({})",
                        classification.name()
                    ));
                }
                continue;
            }

            traversal_complete = false;
            skip_reasons.push(format!("{rel_path}: special file type skipped"));
        }
    }

    if !allocated_bytes_verified {
        total_allocated_bytes = 0;
    }

    skip_reasons.sort();
    fingerprint_entries.sort_by(|left, right| left.0.cmp(&right.0));
    let snapshot_fingerprint =
        content_revision_of_directory_snapshot(total_files, &fingerprint_entries);
    let has_blockers = !skip_reasons.is_empty() || !traversal_complete;

    DirectoryCleanupAudit {
        candidate_rel_path,
        total_files,
        total_logical_bytes,
        total_allocated_bytes,
        allocated_bytes_verified,
        protected_file_count,
        unknown_file_count,
        symlink_or_reparse_count,
        traversal_complete,
        safe_to_auto_delete: !has_blockers,
        locked_mixed_directory: has_blockers,
        preselected: !has_blockers,
        skip_reasons,
        snapshot_fingerprint,
    }
}

/// Re-verify a previously audited candidate directory immediately before cleanup.
///
/// The directory is re-audited and compared against `prior_audit`. Cleanup is only
/// allowed when both audits are safe, the fresh traversal completed, and nothing drifted.
pub fn reverify_directory_before_cleanup(
    workspace_root: &std::path::Path,
    candidate_dir: &std::path::Path,
    keep_rules: &KeepRuleSet,
    prior_audit: &DirectoryCleanupAudit,
) -> DirectoryCleanupReverify {
    let current_audit = audit_candidate_directory_cleanup(workspace_root, candidate_dir, keep_rules);
    let drifted = current_audit.snapshot_fingerprint != prior_audit.snapshot_fingerprint
        || current_audit.total_files != prior_audit.total_files
        || current_audit.total_logical_bytes != prior_audit.total_logical_bytes;

    let mut blocking_reasons: Vec<String> = current_audit.skip_reasons.clone();
    if !prior_audit.safe_to_auto_delete && blocking_reasons.is_empty() {
        blocking_reasons
            .push("prior preview audit was locked and not safe to auto-delete".to_string());
    }
    if drifted {
        blocking_reasons.push(format!(
            "directory changed after preview (files {} -> {}, bytes {} -> {})",
            prior_audit.total_files,
            current_audit.total_files,
            prior_audit.total_logical_bytes,
            current_audit.total_logical_bytes
        ));
    }

    let allowed = prior_audit.safe_to_auto_delete
        && current_audit.safe_to_auto_delete
        && current_audit.traversal_complete
        && !drifted;

    DirectoryCleanupReverify {
        allowed,
        drifted,
        current_audit,
        blocking_reasons,
    }
}

/// Discover build-cache projects under `root` with `kondo-lib`, read-only.
///
/// This calls [`kondo_lib::scan`] with [`kondo_lib::ScanOptions`] only. It
/// never calls `kondo_lib::clean` and never touches the filesystem for writes.
/// `follow_links` controls whether symlinked directories are traversed.
///
/// In addition to `kondo-lib` projects, a bounded fallback walk (maximum
/// depth 12) records marker-less agent junk directories (for example
/// `.next/cache`, `.gradle/caches`, `.cargo/registry`, `node_modules/.cache`,
/// and similar junk segments) without descending into or modifying them.
pub fn discover_build_cache_projects(
    root: &std::path::Path,
    follow_links: bool,
) -> Vec<DiscoveredProjectCacheDir> {
    const MAX_FALLBACK_DEPTH: usize = 12;

    let options = kondo_lib::ScanOptions {
        follow_symlinks: follow_links,
        same_file_system: false,
    };

    let mut covered: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut discovered: Vec<DiscoveredProjectCacheDir> = kondo_lib::scan(&root, &options)
        .filter_map(Result::ok)
        .map(|project| {
            let artifact_dirs: Vec<String> = project
                .artifact_dirs()
                .iter()
                .map(|dir| (*dir).to_string())
                .collect();
            for dir in &artifact_dirs {
                covered.insert(normalize_discovery_path(
                    &project.path.join(dir.as_str()),
                ));
            }
            DiscoveredProjectCacheDir {
                project_name: project.name().into_owned(),
                project_type: project.type_name().to_string(),
                root_path: project.path.to_string_lossy().into_owned(),
                artifact_dirs,
                estimated_bytes: project.size(&options),
            }
        })
        .collect();

    // Bounded read-only DFS fallback for marker-less agent junk directories.
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((parent_path, depth)) = stack.pop() {
        let parent_name = parent_path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "workspace".to_string());
        let grandparent_path = parent_path
            .parent()
            .map(|path| path.to_path_buf())
            .unwrap_or_else(|| parent_path.clone());

        let entries = match std::fs::read_dir(&parent_path) {
            Ok(entries) => entries,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            let child_path = entry.path();
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            if dir_name == ".git" {
                continue;
            }

            let meta = if follow_links {
                std::fs::metadata(&child_path)
            } else {
                std::fs::symlink_metadata(&child_path)
            };
            let meta = match meta {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if !follow_links && is_link_or_reparse_point(&meta) {
                continue;
            }
            if !meta.is_dir() {
                continue;
            }

            let norm_path = normalize_discovery_path(&child_path);
            if covered.contains(&norm_path) {
                continue;
            }

            if is_agent_junk_dir_pair(&parent_name, &dir_name) {
                let project_name = grandparent_path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "workspace".to_string());
                discovered.push(DiscoveredProjectCacheDir {
                    project_name,
                    project_type: "agent_junk_fallback".to_string(),
                    root_path: grandparent_path.to_string_lossy().into_owned(),
                    artifact_dirs: vec![format!("{parent_name}/{dir_name}")],
                    estimated_bytes: dir_byte_size_readonly(&child_path, follow_links),
                });
                covered.insert(norm_path);
                continue;
            }

            if is_agent_junk_dir_segment(&dir_name) {
                discovered.push(DiscoveredProjectCacheDir {
                    project_name: parent_name.clone(),
                    project_type: "agent_junk_fallback".to_string(),
                    root_path: parent_path.to_string_lossy().into_owned(),
                    artifact_dirs: vec![dir_name],
                    estimated_bytes: dir_byte_size_readonly(&child_path, follow_links),
                });
                covered.insert(norm_path);
                continue;
            }

            if depth < MAX_FALLBACK_DEPTH {
                stack.push((child_path, depth + 1));
            }
        }
    }

    discovered.sort_by(|a, b| {
        a.root_path
            .cmp(&b.root_path)
            .then_with(|| a.artifact_dirs.cmp(&b.artifact_dirs))
            .then_with(|| a.project_name.cmp(&b.project_name))
            .then_with(|| a.project_type.cmp(&b.project_type))
            .then_with(|| a.estimated_bytes.cmp(&b.estimated_bytes))
    });

    discovered
}

/// Walk a workspace while honouring the root `.gitignore`, returning
/// automatically classified work-product artifacts.
///
/// Files ignored by `.gitignore` are skipped **unless** they are
/// auto-protected work products (for example model checkpoints or experiment
/// outputs). Such leaf work products are still returned with conservative
/// protection so an ignored directory can never hide them from the ledger.
/// Hidden files are included (`hidden(false)`), symlinks are not followed, and
/// the task is purely read-only.
///
/// # Errors
///
/// Returns a descriptive error when the walk, directory metadata, or
/// `.gitignore` matcher construction fails.
pub fn scan_workspace_with_gitignore(
    root: &std::path::Path,
) -> Result<Vec<WorkProductArtifact>, String> {
    let gitignore_path = root.join(".gitignore");
    let mut gitignore_builder = ignore::gitignore::GitignoreBuilder::new(root);
    if gitignore_path.is_file() {
        if let Some(error) = gitignore_builder.add(&gitignore_path) {
            return Err(format!("invalid .gitignore: {error}"));
        }
    }
    let gitignore = gitignore_builder
        .build()
        .map_err(|error| format!("failed to build .gitignore matcher: {error}"))?;

    let mut walker = ignore::WalkBuilder::new(root);
    walker
        .hidden(false)
        .follow_links(false)
        .standard_filters(false)
        .parents(false)
        .ignore(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .threads(1)
        .sort_by_file_name(|left, right| left.cmp(right))
        .filter_entry(|entry| {
            entry.depth() == 0 || entry.path().file_name() != Some(std::ffi::OsStr::new(".git"))
        });

    let mut artifacts = Vec::new();
    for entry in walker.build() {
        let entry = entry.map_err(|error| format!("workspace walk failed: {error}"))?;
        let Some(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let relative_path = entry
            .path()
            .strip_prefix(root)
            .map_err(|error| format!("entry escaped workspace root: {error}"))?;
        let rel_string = relative_path.to_string_lossy().replace('\\', "/");
        let is_ignored = gitignore
            .matched_path_or_any_parents(relative_path, false)
            .is_ignore();
        let protected = is_auto_protected_work_product(&rel_string);
        if is_ignored && !protected {
            continue;
        }
        let byte_size = entry.metadata().map_or(0, |metadata| metadata.len());
        let mut artifact = build_auto_artifact(&rel_string, byte_size, None);
        artifact.parent_directory = relative_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(|parent| parent.to_string_lossy().replace('\\', "/"));
        artifacts.push(artifact);
    }
    Ok(artifacts)
}

// ---------------------------------------------------------------------------
// Attribution rules and evidence
// ---------------------------------------------------------------------------

/// An attribution rule that links artifacts to a source, owner or build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionRule {
    /// A unique identifier for this rule.
    pub rule_id: String,
    /// The path prefix or glob pattern this rule matches.
    pub pattern: String,
    /// Whether the pattern is a glob (true) or prefix (false).
    pub is_glob: bool,
    /// The source, owner or build identifier this rule attributes to.
    pub attributed_to: String,
    /// Optional evidence or provenance information.
    pub evidence: Option<String>,
}

impl AttributionRule {
    /// Create a new prefix-based attribution rule.
    pub fn new_prefix(rule_id: impl Into<String>, prefix: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            pattern: prefix.into(),
            is_glob: false,
            attributed_to: String::new(),
            evidence: None,
        }
    }

    /// Create a new glob-based attribution rule.
    pub fn new_glob(rule_id: impl Into<String>, glob: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            pattern: glob.into(),
            is_glob: true,
            attributed_to: String::new(),
            evidence: None,
        }
    }

    /// Set the attributed-to identifier.
    pub fn with_attributed_to(mut self, attributed_to: impl Into<String>) -> Self {
        self.attributed_to = attributed_to.into();
        self
    }

    /// Set the evidence or provenance information.
    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }

    /// Check whether this rule matches the given path.
    pub fn matches(&self, path: &str) -> bool {
        if self.is_glob {
            // Simple glob: support `*` as a wildcard for path segments.
            glob_match(&self.pattern, path)
        } else {
            path.starts_with(&self.pattern)
        }
    }
}

/// Normalize a path or pattern to forward slashes for cross-platform glob
/// matching.
fn normalize_glob_path(value: &str) -> String {
    value.replace('\\', "/")
}

/// Match `text` against a glob `pattern` using `globset`.
///
/// Both pattern and candidate path have `\` normalized to `/` so Windows-style
/// paths match exactly like POSIX ones. `literal_separator(false)` lets `*`
/// span path separators, keeping `*.tmp` meaningful for nested paths. Invalid
/// patterns fail closed and return `false`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let normalized_pattern = normalize_glob_path(pattern);
    let normalized_text = normalize_glob_path(text);
    let Ok(glob) = globset::GlobBuilder::new(&normalized_pattern)
        .literal_separator(false)
        .build()
    else {
        return false;
    };
    glob.compile_matcher().is_match(normalized_text)
}

/// Evidence for an attribution decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionEvidence {
    /// The rule that produced this evidence.
    pub rule_id: String,
    /// The path that matched.
    pub path: String,
    /// The attributed-to identifier.
    pub attributed_to: String,
    /// Optional evidence text.
    pub evidence: Option<String>,
}

// ---------------------------------------------------------------------------
// Keep/Protect rules
// ---------------------------------------------------------------------------

/// A rule that protects a path or set of paths from cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepRule {
    /// A unique identifier for this rule.
    pub rule_id: String,
    /// The path pattern this rule protects (object, subtree, glob or prefix).
    pub pattern: String,
    /// The type of pattern.
    pub pattern_type: KeepPatternType,
    /// Whether this rule is permanent (never expires).
    pub permanent: bool,
    /// Expiration timestamp (Unix seconds). Only used when `permanent` is
    /// false.
    pub expires_at_unix: Option<u64>,
    /// Whether this rule was set by a user lock.
    pub user_locked: bool,
}

/// The type of pattern used in a keep rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum KeepPatternType {
    /// An exact object path.
    Object,
    /// A subtree (directory and all descendants).
    Subtree,
    /// A glob pattern.
    Glob,
    /// A path prefix.
    Prefix,
}

impl KeepRule {
    /// Create a new permanent keep rule for an exact object path.
    pub fn permanent_object(rule_id: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            pattern: path.into(),
            pattern_type: KeepPatternType::Object,
            permanent: true,
            expires_at_unix: None,
            user_locked: false,
        }
    }

    /// Create a new permanent keep rule for a subtree.
    pub fn permanent_subtree(rule_id: impl Into<String>, subtree: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            pattern: subtree.into(),
            pattern_type: KeepPatternType::Subtree,
            permanent: true,
            expires_at_unix: None,
            user_locked: false,
        }
    }

    /// Create a new permanent keep rule for a glob pattern.
    pub fn permanent_glob(rule_id: impl Into<String>, glob: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            pattern: glob.into(),
            pattern_type: KeepPatternType::Glob,
            permanent: true,
            expires_at_unix: None,
            user_locked: false,
        }
    }

    /// Create a new permanent keep rule for a path prefix.
    pub fn permanent_prefix(rule_id: impl Into<String>, prefix: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            pattern: prefix.into(),
            pattern_type: KeepPatternType::Prefix,
            permanent: true,
            expires_at_unix: None,
            user_locked: false,
        }
    }

    /// Create a new expiring keep rule.
    pub fn expiring(
        rule_id: impl Into<String>,
        pattern: impl Into<String>,
        pattern_type: KeepPatternType,
        expires_at_unix: u64,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            pattern: pattern.into(),
            pattern_type,
            permanent: false,
            expires_at_unix: Some(expires_at_unix),
            user_locked: false,
        }
    }

    /// Mark this rule as user-locked.
    pub fn with_user_lock(mut self) -> Self {
        self.user_locked = true;
        self
    }

    /// Check whether this rule matches the given path.
    pub fn matches(&self, path: &str) -> bool {
        match self.pattern_type {
            KeepPatternType::Object => path == self.pattern,
            KeepPatternType::Subtree => {
                path.starts_with(&self.pattern) && {
                    // Ensure it's a descendant, not just the same path.
                    path.len() > self.pattern.len()
                        && self
                            .pattern
                            .chars()
                            .last()
                            .is_none_or(|c| c == '/' || path.as_bytes()[self.pattern.len()] == b'/')
                }
            }
            KeepPatternType::Glob => glob_match(&self.pattern, path),
            KeepPatternType::Prefix => path.starts_with(&self.pattern),
        }
    }

    /// Check whether this rule is still active at the given time.
    pub fn is_active_at(&self, now_unix: u64) -> bool {
        self.permanent || self.expires_at_unix.is_none_or(|exp| now_unix < exp)
    }
}

/// A rerun dependency that tracks the last copy needed to rerun a build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerunDependency {
    /// A unique identifier for this dependency.
    pub dependency_id: String,
    /// The path to the artifact that must be kept for rerun.
    pub path: String,
    /// Optional description of what this dependency enables.
    pub description: Option<String>,
}

impl RerunDependency {
    /// Create a new rerun dependency.
    pub fn new(dependency_id: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            dependency_id: dependency_id.into(),
            path: path.into(),
            description: None,
        }
    }

    /// Set the description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

// ---------------------------------------------------------------------------
// Keep rule set
// ---------------------------------------------------------------------------

/// The set of keep/protect rules.
///
/// This set enforces all keep/protect rules:
///
/// * Object/subtree/glob/prefix exclude rules.
/// * Permanent keep.
/// * Expiring protection (`expires_at_unix`).
/// * Rerun dependency tracking.
/// * Hardlink alias resolution (shared `inode_key` protects all aliases).
/// * User lock/unlock.
/// * Conflict-defaults-to-protect across scans/renames/restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepRuleSet {
    /// The keep rules.
    pub rules: Vec<KeepRule>,
    /// The rerun dependencies.
    pub rerun_dependencies: Vec<RerunDependency>,
    /// User locks (paths that are manually locked).
    pub user_locks: BTreeSet<String>,
    /// User unlocks (paths that are manually unlocked, overriding other rules).
    pub user_unlocks: BTreeSet<String>,
    /// Inode keys whose hardlink aliases are protected.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub protected_inodes: BTreeSet<String>,
}

impl KeepRuleSet {
    /// Create a new empty keep rule set.
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            rerun_dependencies: Vec::new(),
            user_locks: BTreeSet::new(),
            user_unlocks: BTreeSet::new(),
            protected_inodes: BTreeSet::new(),
        }
    }

    /// Add a keep rule.
    pub fn add_rule(&mut self, rule: KeepRule) {
        self.rules.push(rule);
    }

    /// Add a rerun dependency.
    pub fn add_rerun_dependency(&mut self, dependency: RerunDependency) {
        self.rerun_dependencies.push(dependency);
    }

    /// Lock a path (user lock).
    pub fn lock(&mut self, path: impl Into<String>) {
        self.user_locks.insert(path.into());
    }

    /// Unlock a path (user unlock, overrides other rules).
    pub fn unlock(&mut self, path: impl Into<String>) {
        self.user_unlocks.insert(path.into());
    }

    /// Mark an inode key as protected so all of its hardlink aliases are
    /// treated as protected.
    pub fn protect_inode(&mut self, inode_key: impl Into<String>) {
        self.protected_inodes.insert(inode_key.into());
    }

    /// Check whether a path is protected by any active rule at the given time.
    ///
    /// This checks:
    /// * User locks.
    /// * Active keep rules (object/subtree/glob/prefix).
    /// * Rerun dependencies.
    /// * Hardlink alias resolution (if any alias is protected, all are).
    ///
    /// Conflict-defaults-to-protect: if any rule protects the path, it is
    /// protected.
    pub fn is_protected(
        &self,
        path: &str,
        now_unix: u64,
        artifact: Option<&WorkProductArtifact>,
    ) -> bool {
        // User unlock overrides everything.
        if self.user_unlocks.contains(path) {
            return false;
        }

        // User lock.
        if self.user_locks.contains(path) {
            return true;
        }

        // Keep rules.
        for rule in &self.rules {
            if rule.is_active_at(now_unix) && rule.matches(path) {
                return true;
            }
        }

        // Rerun dependencies.
        for dep in &self.rerun_dependencies {
            if dep.path == path {
                return true;
            }
        }

        // Hardlink alias resolution: if the artifact's inode key has been
        // registered as protected, protect this path too.
        if let Some(artifact) = artifact {
            if let Some(inode_key) = &artifact.inode_key {
                if self.protected_inodes.contains(inode_key) {
                    return true;
                }
            }
        }

        false
    }

    /// Check whether a path is protected, resolving hardlink aliases against
    /// all known artifacts.
    pub fn is_protected_with_aliases(
        &self,
        path: &str,
        now_unix: u64,
        artifact: Option<&WorkProductArtifact>,
        all_artifacts: &[WorkProductArtifact],
    ) -> bool {
        if self.user_unlocks.contains(path) {
            return false;
        }

        if self.is_protected(path, now_unix, artifact) {
            return true;
        }

        let inode_key = artifact
            .and_then(|a| a.inode_key.as_deref())
            .or_else(|| {
                all_artifacts
                    .iter()
                    .find(|a| a.path == path)
                    .and_then(|a| a.inode_key.as_deref())
            });

        if let Some(key) = inode_key {
            return all_artifacts.iter().any(|other| {
                other.inode_key.as_deref() == Some(key)
                    && (self.is_protected(&other.path, now_unix, Some(other))
                        || other.is_unique_experiment_output()
                        || other.is_unattributed_model()
                        || classification_is_auto_protected(other.classification)
                        || other.attribution_status == AttributionStatus::Unattributed
                        || self.is_last_rerun_dependency(&other.path)
                        || other.classification.is_always_listed_separately())
            });
        }

        false
    }

    /// Check whether a path is a last rerun dependency.
    pub fn is_last_rerun_dependency(&self, path: &str) -> bool {
        self.rerun_dependencies.iter().any(|dep| dep.path == path)
    }
}

impl Default for KeepRuleSet {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Cleanup suggestion
// ---------------------------------------------------------------------------

/// A cleanup suggestion for an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupSuggestion {
    /// The path to the artifact.
    pub path: String,
    /// The classification of the artifact.
    pub classification: ArtifactClassification,
    /// The reason this artifact is suggested for cleanup.
    pub reason: String,
}

/// The result of building a cleanup preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupPreview {
    /// The artifacts suggested for cleanup (excludes protected items and last
    /// rerun dependencies).
    pub suggestions: Vec<CleanupSuggestion>,
    /// The artifacts that are protected and excluded from cleanup.
    pub protected: Vec<String>,
    /// The artifacts that are listed separately (untracked project files).
    pub separately_listed: Vec<String>,
}

// ---------------------------------------------------------------------------
// Build cleanup preview
// ---------------------------------------------------------------------------

/// Build a cleanup preview from a set of artifacts and a keep rule set.
///
/// The preview **excludes** protected items and last rerun dependencies from
/// the cleanup suggestion set.
///
/// # Safety defaults
///
/// * Unique [`ExperimentOutput`] artifacts are **never** cleanup-suggested.
/// * [`ModelCheckpoint`](ArtifactClassification::ModelCheckpoint) and
///   [`GeneratedMedia`](ArtifactClassification::GeneratedMedia) artifacts are
///   **never** cleanup-suggested.
/// * Any [`AttributionStatus::Unattributed`] artifact (including unattributed
///   models) records byte footprint only and is **never** auto-cleaned.
/// * [`UntrackedProjectFile`] artifacts are always listed separately.
///
/// # Arguments
///
/// * `artifacts` — The set of artifacts to evaluate.
/// * `keep_rules` — The keep rule set.
/// * `now_unix` — The current time in Unix seconds (for expiring rules).
///
/// # Examples
///
/// ```
/// use diff_sdk::work_product_guard::{
///     ArtifactClassification, KeepRule, KeepRuleSet, WorkProductArtifact, build_cleanup_preview,
/// };
///
/// let artifacts = vec![
///     WorkProductArtifact::new("build/cache.o", ArtifactClassification::BuildCache),
/// ];
/// let mut keep_rules = KeepRuleSet::new();
/// keep_rules.add_rule(KeepRule::permanent_object("keep-1", "build/cache.o"));
///
/// let preview = build_cleanup_preview(&artifacts, &keep_rules, 1000);
/// assert_eq!(preview.suggestions.len(), 0);
/// assert_eq!(preview.protected.len(), 1);
/// ```
pub fn build_cleanup_preview(
    artifacts: &[WorkProductArtifact],
    keep_rules: &KeepRuleSet,
    now_unix: u64,
) -> CleanupPreview {
    let is_directly_protected = |artifact: &WorkProductArtifact| -> bool {
        keep_rules.is_protected(&artifact.path, now_unix, Some(artifact))
            || artifact.is_unique_experiment_output()
            || artifact.is_unattributed_model()
            || classification_is_auto_protected(artifact.classification)
            || artifact.attribution_status == AttributionStatus::Unattributed
            || keep_rules.is_last_rerun_dependency(&artifact.path)
    };

    // Pass 1: collect inode keys of every artifact that is protected directly
    // or listed separately. Hardlink aliases share an inode key and must be
    // protected together.
    let mut protected_inodes: BTreeSet<&str> = BTreeSet::new();
    for artifact in artifacts {
        if artifact.classification.is_always_listed_separately()
            || is_directly_protected(artifact)
        {
            if let Some(key) = artifact.inode_key.as_deref() {
                protected_inodes.insert(key);
            }
        }
    }

    let mut suggestions = Vec::new();
    let mut protected = Vec::new();
    let mut separately_listed = Vec::new();

    // Pass 2: classify each artifact, honoring hardlink alias protection unless
    // the user explicitly unlocked this path.
    for artifact in artifacts {
        // Untracked project files are always listed separately.
        if artifact.classification.is_always_listed_separately() {
            separately_listed.push(artifact.path.clone());
            continue;
        }

        let protected_via_hardlink = !keep_rules.user_unlocks.contains(&artifact.path)
            && artifact
                .inode_key
                .as_deref()
                .is_some_and(|key| protected_inodes.contains(key));

        // Direct protection, keep rules, or a protected hardlink alias.
        if is_directly_protected(artifact) || protected_via_hardlink {
            protected.push(artifact.path.clone());
            continue;
        }

        // This artifact is suggested for cleanup.
        suggestions.push(CleanupSuggestion {
            path: artifact.path.clone(),
            classification: artifact.classification,
            reason: format!(
                "{} is not protected and eligible for cleanup",
                artifact.classification.name()
            ),
        });
    }

    CleanupPreview {
        suggestions,
        protected,
        separately_listed,
    }
}

// ---------------------------------------------------------------------------
// Ledger (artifact registry)
// ---------------------------------------------------------------------------

/// A ledger of work product artifacts.
///
/// This ledger tracks all artifacts and provides methods to query, add and
/// remove artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkProductLedger {
    /// The artifacts in this ledger.
    pub artifacts: BTreeMap<String, WorkProductArtifact>,
}

impl WorkProductLedger {
    /// Create a new empty ledger.
    pub fn new() -> Self {
        Self {
            artifacts: BTreeMap::new(),
        }
    }

    /// Add an artifact to the ledger.
    ///
    /// If an artifact with the same path already exists, it is replaced.
    pub fn add(&mut self, artifact: WorkProductArtifact) {
        self.artifacts.insert(artifact.path.clone(), artifact);
    }

    /// Remove an artifact from the ledger.
    pub fn remove(&mut self, path: &str) -> Option<WorkProductArtifact> {
        self.artifacts.remove(path)
    }

    /// Get an artifact by path.
    pub fn get(&self, path: &str) -> Option<&WorkProductArtifact> {
        self.artifacts.get(path)
    }

    /// Get all artifacts.
    pub fn all(&self) -> impl Iterator<Item = &WorkProductArtifact> {
        self.artifacts.values()
    }

    /// Get all artifacts with a specific classification.
    pub fn by_classification(
        &self,
        classification: ArtifactClassification,
    ) -> impl Iterator<Item = &WorkProductArtifact> {
        self.artifacts
            .values()
            .filter(move |a| a.classification == classification)
    }

    /// Get all artifacts with a specific experiment ID.
    pub fn by_experiment_id<'a>(
        &'a self,
        experiment_id: &'a str,
    ) -> impl Iterator<Item = &'a WorkProductArtifact> + 'a {
        self.artifacts
            .values()
            .filter(move |a| a.experiment_id.as_deref() == Some(experiment_id))
    }

    /// Get all artifacts that are hardlinks of each other (share an
    /// `inode_key`).
    pub fn hardlink_aliases<'a>(
        &'a self,
        inode_key: &'a str,
    ) -> impl Iterator<Item = &'a WorkProductArtifact> + 'a {
        self.artifacts
            .values()
            .filter(move |a| a.inode_key.as_deref() == Some(inode_key))
    }
}

/// Result of verifying a work product artifact's bytes against a baseline
/// using the read-only [`crate::compare`] kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactContentCheck {
    /// Relative path of the checked artifact.
    pub path: String,
    /// Verified content revision of the baseline bytes.
    pub baseline_revision: diff_core::ContentRevision,
    /// Verified content revision of the candidate bytes.
    pub candidate_revision: diff_core::ContentRevision,
    /// True only when [`crate::compare`] established `BytesVerdict::Same`.
    pub bytes_match: bool,
    /// True when `candidate_bytes.len()` matches `artifact.byte_size`.
    pub size_matches_declared: bool,
}

/// Verify `candidate_bytes` for `artifact` against `baseline_bytes` via
/// [`crate::compare`] and [`diff_core::ContentRevision`].
pub fn verify_work_product_content(
    artifact: &WorkProductArtifact,
    baseline_bytes: &[u8],
    candidate_bytes: &[u8],
) -> ArtifactContentCheck {
    let request = crate::SdkRequest {
        format: None,
        request: crate::CompareRequest::new(
            format!("work-product-{}", artifact.path),
            artifact.path.clone(),
            crate::CompareMode::Exact,
            crate::SourceInput::new(format!("baseline/{}", artifact.path))
                .with_metadata(baseline_bytes.len() as u64, None),
            crate::SourceInput::new(format!("candidate/{}", artifact.path))
                .with_metadata(candidate_bytes.len() as u64, None),
        ),
        input: crate::CompareInput::Inline {
            left: crate::ByteInput::bytes(baseline_bytes),
            right: crate::ByteInput::bytes(candidate_bytes),
        },
    };
    let response = crate::compare(&request);
    let bytes_match = matches!(
        &response.outcome,
        crate::CompareOutcome::Pair { result }
            if response.status.is_success() && result.bytes.verdict == crate::BytesVerdict::Same
    );
    ArtifactContentCheck {
        path: artifact.path.clone(),
        baseline_revision: diff_core::ContentRevision::of_bytes(baseline_bytes),
        candidate_revision: diff_core::ContentRevision::of_bytes(candidate_bytes),
        bytes_match,
        size_matches_declared: candidate_bytes.len() as u64 == artifact.byte_size,
    }
}

impl Default for WorkProductLedger {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_classification_names() {
        assert_eq!(
            ArtifactClassification::ExperimentOutput.name(),
            "experiment_output"
        );
        assert_eq!(
            ArtifactClassification::UntrackedProjectFile.name(),
            "untracked_project_file"
        );
    }

    #[test]
    fn experiment_output_never_cleanup_suggestible() {
        assert!(ArtifactClassification::ExperimentOutput.is_never_cleanup_suggestible());
        assert!(!ArtifactClassification::BuildCache.is_never_cleanup_suggestible());
    }

    #[test]
    fn untracked_project_file_listed_separately() {
        assert!(ArtifactClassification::UntrackedProjectFile.is_always_listed_separately());
        assert!(!ArtifactClassification::BuildCache.is_always_listed_separately());
    }

    #[test]
    fn unattributed_model_never_auto_cleaned() {
        let artifact = WorkProductArtifact::with_attribution(
            "model.bin",
            ArtifactClassification::ModelCheckpoint,
            AttributionStatus::Unattributed,
        );
        assert!(artifact.is_unattributed_model());
    }

    #[test]
    fn unique_experiment_output_detected() {
        let artifact =
            WorkProductArtifact::new("exp/output.txt", ArtifactClassification::ExperimentOutput)
                .with_experiment_id("exp-001");
        assert!(artifact.is_unique_experiment_output());
    }

    #[test]
    fn keep_rule_object_match() {
        let rule = KeepRule::permanent_object("keep-1", "build/cache.o");
        assert!(rule.matches("build/cache.o"));
        assert!(!rule.matches("build/other.o"));
    }

    #[test]
    fn keep_rule_subtree_match() {
        let rule = KeepRule::permanent_subtree("keep-1", "build/");
        assert!(rule.matches("build/cache.o"));
        assert!(rule.matches("build/sub/other.o"));
        assert!(!rule.matches("src/main.rs"));
    }

    #[test]
    fn keep_rule_glob_match() {
        let rule = KeepRule::permanent_glob("keep-1", "*.tmp");
        assert!(rule.matches("file.tmp"));
        assert!(!rule.matches("file.txt"));
    }

    #[test]
    fn keep_rule_prefix_match() {
        let rule = KeepRule::permanent_prefix("keep-1", "build/");
        assert!(rule.matches("build/cache.o"));
        assert!(!rule.matches("src/main.rs"));
    }

    #[test]
    fn keep_rule_expiring() {
        let rule = KeepRule::expiring("keep-1", "temp/", KeepPatternType::Prefix, 2000);
        assert!(rule.is_active_at(1000));
        assert!(!rule.is_active_at(3000));
    }

    #[test]
    fn keep_rule_set_user_lock() {
        let mut rules = KeepRuleSet::new();
        rules.lock("protected.txt");
        assert!(rules.is_protected("protected.txt", 1000, None));
    }

    #[test]
    fn keep_rule_set_user_unlock() {
        let mut rules = KeepRuleSet::new();
        rules.add_rule(KeepRule::permanent_object("keep-1", "protected.txt"));
        rules.unlock("protected.txt");
        assert!(!rules.is_protected("protected.txt", 1000, None));
    }

    #[test]
    fn keep_rule_set_rerun_dependency() {
        let mut rules = KeepRuleSet::new();
        rules.add_rerun_dependency(RerunDependency::new("dep-1", "build/last_good.o"));
        assert!(rules.is_last_rerun_dependency("build/last_good.o"));
        assert!(rules.is_protected("build/last_good.o", 1000, None));
    }

    #[test]
    fn build_cleanup_preview_excludes_protected() {
        let artifacts = vec![
            WorkProductArtifact::new("build/cache.o", ArtifactClassification::BuildCache),
            WorkProductArtifact::new("src/main.rs", ArtifactClassification::ExtractedSourceCopy),
        ];
        let mut rules = KeepRuleSet::new();
        rules.add_rule(KeepRule::permanent_object("keep-1", "build/cache.o"));

        let preview = build_cleanup_preview(&artifacts, &rules, 1000);
        assert_eq!(preview.suggestions.len(), 1);
        assert_eq!(preview.suggestions[0].path, "src/main.rs");
        assert_eq!(preview.protected.len(), 1);
        assert_eq!(preview.protected[0], "build/cache.o");
    }

    #[test]
    fn build_cleanup_preview_excludes_experiment_output() {
        let artifacts = vec![WorkProductArtifact::new(
            "exp/output.txt",
            ArtifactClassification::ExperimentOutput,
        )
        .with_experiment_id("exp-001")];

        let preview = build_cleanup_preview(&artifacts, &KeepRuleSet::new(), 1000);
        assert_eq!(preview.suggestions.len(), 0);
        assert_eq!(preview.protected.len(), 1);
    }

    #[test]
    fn build_cleanup_preview_lists_untracked_separately() {
        let artifacts = vec![WorkProductArtifact::new(
            "notes.txt",
            ArtifactClassification::UntrackedProjectFile,
        )];

        let preview = build_cleanup_preview(&artifacts, &KeepRuleSet::new(), 1000);
        assert_eq!(preview.suggestions.len(), 0);
        assert_eq!(preview.separately_listed.len(), 1);
        assert_eq!(preview.separately_listed[0], "notes.txt");
    }

    #[test]
    fn ledger_add_and_get() {
        let mut ledger = WorkProductLedger::new();
        let artifact =
            WorkProductArtifact::new("build/cache.o", ArtifactClassification::BuildCache);
        ledger.add(artifact.clone());
        assert_eq!(ledger.get("build/cache.o"), Some(&artifact));
    }

    #[test]
    fn ledger_by_classification() {
        let mut ledger = WorkProductLedger::new();
        ledger.add(WorkProductArtifact::new(
            "build/cache.o",
            ArtifactClassification::BuildCache,
        ));
        ledger.add(WorkProductArtifact::new(
            "src/main.rs",
            ArtifactClassification::ExtractedSourceCopy,
        ));

        let caches: Vec<_> = ledger
            .by_classification(ArtifactClassification::BuildCache)
            .collect();
        assert_eq!(caches.len(), 1);
        assert_eq!(caches[0].path, "build/cache.o");
    }

    #[test]
    fn ledger_hardlink_aliases() {
        let mut ledger = WorkProductLedger::new();
        ledger.add(
            WorkProductArtifact::new("build/cache1.o", ArtifactClassification::BuildCache)
                .with_inode_key("inode-123"),
        );
        ledger.add(
            WorkProductArtifact::new("build/cache2.o", ArtifactClassification::BuildCache)
                .with_inode_key("inode-123"),
        );

        let aliases: Vec<_> = ledger.hardlink_aliases("inode-123").collect();
        assert_eq!(aliases.len(), 2);
    }

    #[test]
    fn glob_match_supports_nested_globs_and_fails_closed_on_invalid_patterns() {
        let ckpt = KeepRule::permanent_glob("ckpt", "**/*.ckpt");
        assert!(ckpt.matches("checkpoints/run/model.ckpt"));
        assert!(ckpt.matches("weights\\epoch\\model.ckpt"));
        assert!(!ckpt.matches("checkpoints/run/model.bin"));
        assert!(!ckpt.matches("model.safetensors"));

        let exp_json = KeepRule::permanent_glob("exp-json", "exp/{a,b}/*.json");
        assert!(exp_json.matches("exp/a/result.json"));
        assert!(exp_json.matches("exp\\b\\data.json"));
        assert!(!exp_json.matches("exp/c/result.json"));
        assert!(!exp_json.matches("exp/a/result.txt"));

        let nested_tmp = KeepRule::permanent_glob("tmp", "*.tmp");
        assert!(nested_tmp.matches("scratch.tmp"));
        assert!(nested_tmp.matches("deep/nested/scratch.tmp"));
        assert!(!nested_tmp.matches("deep/nested/scratch.txt"));

        let char_class = KeepRule::permanent_glob("class", "file[abc]?.txt");
        assert!(char_class.matches("filea1.txt"));
        assert!(!char_class.matches("filed1.txt"));

        assert!(!glob_match("[unterminated", "anything"));
        let invalid_rule = KeepRule::permanent_glob("invalid", "[unterminated");
        assert!(!invalid_rule.matches("anything"));

        let attribution = AttributionRule::new_glob("attr", "target/**/*.d");
        assert!(attribution.matches("target/debug/deps/foo.d"));
        assert!(!attribution.matches("src/main.rs"));
    }

    struct TempDirGuard(std::path::PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let unique = format!(
                "diff-sdk-work-product-guard-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |duration| duration.as_nanos())
            );
            let path = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&path).expect("temp dir must be creatable");
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_test_file(root: &std::path::Path, relative: &str, bytes: &[u8]) {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parent dir must be creatable");
        }
        std::fs::write(path, bytes).expect("test file must be writable");
    }

    #[test]
    fn discover_build_cache_projects_finds_cargo_target_artifacts() {
        let temp = TempDirGuard::new("kondo");
        let root = temp.path();
        write_test_file(
            root,
            "Cargo.toml",
            b"[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_test_file(root, "Cargo.lock", b"version = 3\n");
        write_test_file(root, "src/main.rs", b"fn main() {}\n");
        write_test_file(
            root,
            "target/debug/deps/foo.d",
            b"src/main.rs: /tmp/target/debug/deps/foo.d\n",
        );

        let projects = discover_build_cache_projects(root, false);
        let project = projects
            .iter()
            .find(|project| {
                project.artifact_dirs.iter().any(|dir| {
                    dir.replace('\\', "/")
                        .split('/')
                        .any(|segment| segment == "target")
                })
            })
            .unwrap_or_else(|| panic!("expected Cargo target project discovery, got {projects:?}"));
        assert!(
            !project.project_type.is_empty(),
            "discovered project type must be populated"
        );
        assert!(
            project.estimated_bytes >= 1,
            "discovered cache size should include target files"
        );
        assert!(!project.root_path.is_empty());
        assert!(!project.project_name.is_empty());
    }

    #[test]
    fn scan_workspace_with_gitignore_respects_ignores_but_protects_leaf_work_products() {
        let temp = TempDirGuard::new("gitignore");
        let root = temp.path();
        write_test_file(
            root,
            ".gitignore",
            b"experiments/\nmodels/\ntarget/\n*.tmp\n",
        );
        write_test_file(root, "src/main.rs", b"fn main() {}\n");
        write_test_file(root, "notes.tmp", b"scratch\n");
        write_test_file(root, "target/debug/deps/foo.d", b"foo: bar\n");
        write_test_file(root, "experiments/run-1/metrics.json", b"{\"loss\": 0.1}\n");
        write_test_file(root, "models/weights.ckpt", b"model-bytes");

        let artifacts = scan_workspace_with_gitignore(root).expect("workspace scan succeeds");
        let find = |relative: &str| {
            artifacts
                .iter()
                .find(|artifact| artifact.path == relative)
                .unwrap_or_else(|| panic!("missing artifact {relative}: {artifacts:?}"))
        };
        let has = |relative: &str| artifacts.iter().any(|artifact| artifact.path == relative);

        assert!(has("src/main.rs"));
        assert_eq!(
            find("src/main.rs").classification,
            ArtifactClassification::ExtractedSourceCopy
        );

        // Ordinary ignored files are skipped.
        assert!(!has("notes.tmp"), "ignored temp file must be skipped");
        assert!(
            !has("target/debug/deps/foo.d"),
            "ignored rebuildable cache must be skipped"
        );

        // Ignored directories never hide auto-protected leaf work products.
        let experiment = find("experiments/run-1/metrics.json");
        assert_eq!(
            experiment.classification,
            ArtifactClassification::ExperimentOutput
        );
        assert_eq!(experiment.attribution_status, AttributionStatus::Attributed);
        assert!(experiment.experiment_id.is_some());

        let model = find("models/weights.ckpt");
        assert_eq!(
            model.classification,
            ArtifactClassification::ModelCheckpoint
        );
        assert_eq!(model.attribution_status, AttributionStatus::Unattributed);
        assert!(model.is_unattributed_model());

        let preview = build_cleanup_preview(&artifacts, &KeepRuleSet::new(), 1000);
        for protected_path in ["experiments/run-1/metrics.json", "models/weights.ckpt"] {
            assert!(
                preview.protected.contains(&protected_path.to_string()),
                "{protected_path} must remain protected"
            );
            assert!(!preview
                .suggestions
                .iter()
                .any(|suggestion| suggestion.path == protected_path));
        }
    }

    fn unique_test_workspace(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let workspace = std::env::temp_dir().join(format!(
            "diffspan-work-product-guard-{label}-{nanos}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&workspace).expect("create temp workspace");
        workspace
    }

    fn write_sized_test_file(workspace: &std::path::Path, rel: &str, bytes: usize) {
        let path = workspace.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent directory");
        }
        std::fs::write(&path, vec![b'x'; bytes]).expect("write test file");
    }

    fn count_test_files(root: &std::path::Path) -> usize {
        let mut total = 0usize;
        let mut stack = vec![root.to_path_buf()];
        while let Some(current) = stack.pop() {
            let entries = match std::fs::read_dir(&current) {
                Ok(entries) => entries,
                Err(_) => continue,
            };
            for entry in entries.flatten() {
                let path = entry.path();
                match entry.file_type() {
                    Ok(file_type) if file_type.is_dir() => stack.push(path),
                    Ok(file_type) if file_type.is_file() => total += 1,
                    _ => {}
                }
            }
        }
        total
    }

    fn remove_test_workspace(workspace: &std::path::Path) {
        let _ = std::fs::remove_dir_all(workspace);
    }

    #[test]
    fn audit_820_files_exact_bytes_and_protected_at_first_mid_805_and_deep_subdir() {
        let workspace = unique_test_workspace("audit-820");
        for index in 0..820 {
            write_sized_test_file(&workspace, &format!("target/debug/{index:04}.o"), 2048);
        }

        let clean_audit = audit_candidate_directory_cleanup(
            &workspace,
            std::path::Path::new("target/debug"),
            &KeepRuleSet::new(),
        );
        assert_eq!(clean_audit.candidate_rel_path, "target/debug");
        assert_eq!(clean_audit.total_files, 820);
        assert_eq!(clean_audit.total_logical_bytes, 1_679_360);
        assert_eq!(clean_audit.protected_file_count, 0);
        assert_eq!(clean_audit.unknown_file_count, 0);
        assert!(clean_audit.traversal_complete);
        assert!(clean_audit.safe_to_auto_delete);
        assert!(!clean_audit.locked_mixed_directory);
        assert!(clean_audit.preselected);
        assert!(
            clean_audit.skip_reasons.is_empty(),
            "{:?}",
            clean_audit.skip_reasons
        );

        let protected_paths = [
            "target/debug/0000_first.pdf",
            "target/debug/0410_mid.rs",
            "target/debug/0805_late.json",
            "target/debug/d1/d2/d3/d4/d5/d6/plan.dwg",
        ];

        for protected_path in protected_paths {
            write_sized_test_file(&workspace, protected_path, 64);
            let audit = audit_candidate_directory_cleanup(
                &workspace,
                std::path::Path::new("target/debug"),
                &KeepRuleSet::new(),
            );
            assert!(!audit.safe_to_auto_delete, "single {protected_path}");
            assert!(audit.locked_mixed_directory, "single {protected_path}");
            assert!(!audit.preselected, "single {protected_path}");
            assert_eq!(audit.protected_file_count, 1, "single {protected_path}");
            assert!(
                audit
                    .skip_reasons
                    .iter()
                    .any(|reason| reason.contains(protected_path)),
                "single {protected_path}: {:?}",
                audit.skip_reasons
            );
            std::fs::remove_file(workspace.join(protected_path))
                .expect("remove single protected file");
        }

        for protected_path in protected_paths {
            write_sized_test_file(&workspace, protected_path, 64);
        }
        let mixed_audit = audit_candidate_directory_cleanup(
            &workspace,
            std::path::Path::new("target/debug"),
            &KeepRuleSet::new(),
        );
        assert!(!mixed_audit.safe_to_auto_delete);
        assert!(mixed_audit.locked_mixed_directory);
        assert!(!mixed_audit.preselected);
        assert_eq!(mixed_audit.protected_file_count, 4);
        for protected_path in protected_paths {
            assert!(
                mixed_audit
                    .skip_reasons
                    .iter()
                    .any(|reason| reason.contains(protected_path)),
                "missing {protected_path}: {:?}",
                mixed_audit.skip_reasons
            );
        }

        remove_test_workspace(&workspace);
    }

    #[test]
    fn reverify_blocks_when_work_product_or_unknown_added_after_preview() {
        let workspace = unique_test_workspace("reverify");
        for index in 0..8 {
            write_sized_test_file(&workspace, &format!("target/debug/{index:04}.o"), 512);
        }

        let candidate = std::path::Path::new("target/debug");
        let preview = audit_candidate_directory_cleanup(&workspace, candidate, &KeepRuleSet::new());
        assert!(preview.safe_to_auto_delete);

        let clean_reverify = reverify_directory_before_cleanup(
            &workspace,
            candidate,
            &KeepRuleSet::new(),
            &preview,
        );
        assert!(clean_reverify.allowed);
        assert!(!clean_reverify.drifted);

        write_sized_test_file(&workspace, "target/debug/new_work.rs", 32);
        write_sized_test_file(&workspace, "target/debug/report.pdf", 32);
        let blocked = reverify_directory_before_cleanup(
            &workspace,
            candidate,
            &KeepRuleSet::new(),
            &preview,
        );
        assert!(!blocked.allowed);
        assert!(blocked.drifted);
        assert!(
            blocked
                .blocking_reasons
                .iter()
                .any(|reason| reason.contains("target/debug/new_work.rs")),
            "{:?}",
            blocked.blocking_reasons
        );
        assert!(
            blocked
                .blocking_reasons
                .iter()
                .any(|reason| reason.contains("target/debug/report.pdf")),
            "{:?}",
            blocked.blocking_reasons
        );

        let cache_candidate = std::path::Path::new("cache");
        std::fs::create_dir_all(workspace.join("cache")).expect("create cache directory");
        let cache_preview =
            audit_candidate_directory_cleanup(&workspace, cache_candidate, &KeepRuleSet::new());
        assert!(cache_preview.safe_to_auto_delete);

        write_sized_test_file(&workspace, "cache/mystery.bin", 16);
        let cache_blocked = reverify_directory_before_cleanup(
            &workspace,
            cache_candidate,
            &KeepRuleSet::new(),
            &cache_preview,
        );
        assert!(!cache_blocked.allowed);
        assert!(cache_blocked.drifted);
        assert!(
            cache_blocked
                .blocking_reasons
                .iter()
                .any(|reason| reason.contains("cache/mystery.bin")),
            "{:?}",
            cache_blocked.blocking_reasons
        );

        remove_test_workspace(&workspace);
    }

    #[test]
    fn desktop_space_flow_locks_mixed_directory_and_blocks_post_preview_work_product() {
        use crate::desktop_organizer_flows::{
            DesktopSpaceConfig, DesktopSpaceError, DesktopSpaceFlow, SpaceBlockReason,
        };

        // (a) Mixed target directory: 805th .pdf plus deep .dwg lock the directory.
        let workspace = unique_test_workspace("desktop-mixed");
        let root = workspace.join("root");
        let quarantine = workspace.join("quarantine");
        std::fs::create_dir_all(&root).expect("create root");
        for index in 0..820 {
            write_sized_test_file(&root, &format!("target/debug/{index:04}.o"), 2048);
        }
        write_sized_test_file(&root, "target/debug/0805_late.pdf", 64);
        write_sized_test_file(&root, "target/d1/d2/d3/d4/d5/d6/plan.dwg", 64);

        let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), 1_700_000_000);
        let mut flow = DesktopSpaceFlow::open(config).expect("open desktop space flow");
        flow.analyze(None).expect("analyze mixed workspace");

        let mixed_audit = audit_candidate_directory_cleanup(
            &root,
            std::path::Path::new("target"),
            &KeepRuleSet::new(),
        );
        assert!(mixed_audit.locked_mixed_directory);
        assert!(!mixed_audit.preselected);
        assert!(!mixed_audit.safe_to_auto_delete);
        for protected_path in [
            "target/debug/0805_late.pdf",
            "target/d1/d2/d3/d4/d5/d6/plan.dwg",
        ] {
            assert!(
                mixed_audit
                    .skip_reasons
                    .iter()
                    .any(|reason| reason.contains(protected_path)),
                "missing {protected_path}: {:?}",
                mixed_audit.skip_reasons
            );
        }

        let audits = flow.directory_audits().expect("directory audits");
        let target_audit = audits
            .iter()
            .find(|audit| audit.candidate_rel_path == "target")
            .expect("target directory audit present");
        assert!(target_audit.locked_mixed_directory);
        assert!(!target_audit.preselected);
        assert!(!target_audit.safe_to_auto_delete);
        for protected_path in [
            "target/debug/0805_late.pdf",
            "target/d1/d2/d3/d4/d5/d6/plan.dwg",
        ] {
            assert!(
                target_audit
                    .skip_reasons
                    .iter()
                    .any(|reason| reason.contains(protected_path)),
                "missing {protected_path}: {:?}",
                target_audit.skip_reasons
            );
        }

        let selection = flow.select_audited_directory("target");
        assert!(matches!(
            selection,
            Err(DesktopSpaceError::Blocked {
                reason: SpaceBlockReason::Protected,
                ..
            })
        ));
        remove_test_workspace(&workspace);

        // (b) Clean target/debug preview; a post-preview work product blocks confirmation.
        let workspace = unique_test_workspace("desktop-clean");
        let root = workspace.join("root");
        let quarantine = workspace.join("quarantine");
        std::fs::create_dir_all(&root).expect("create root");
        for index in 0..16 {
            write_sized_test_file(&root, &format!("target/debug/{index:04}.o"), 1024);
        }

        let config = DesktopSpaceConfig::new(root.clone(), quarantine.clone(), 1_700_000_000);
        let mut flow = DesktopSpaceFlow::open(config).expect("open desktop space flow");
        flow.analyze(None).expect("analyze clean workspace");
        flow.select_audited_directory("target/debug")
            .expect("select clean audited directory");
        let prepared = flow.prepare_quarantine().expect("prepare quarantine");

        write_sized_test_file(&root, "target/debug/added_after_preview.rs", 32);
        let outcome = flow.confirm_quarantine(prepared.manifest_digest.as_str());
        assert!(matches!(
            outcome,
            Err(DesktopSpaceError::Blocked {
                reason: SpaceBlockReason::Protected,
                ..
            })
        ));
        assert!(root.join("target/debug/added_after_preview.rs").exists());
        for index in 0..16 {
            assert!(
                root.join(format!("target/debug/{index:04}.o")).exists(),
                "file {index:04}.o must not be moved on blocked confirmation"
            );
        }
        assert_eq!(
            count_test_files(&root.join("target/debug")),
            17,
            "zero files must be moved to quarantine on blocked confirmation"
        );
        assert!(
            !quarantine.exists(),
            "quarantine must not be created on blocked confirmation"
        );

        remove_test_workspace(&workspace);
    }

    fn wg_unique_temp_base() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("dewg{}-{}", std::process::id(), sequence));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create unique temp dir");
        dir
    }

    #[test]
    fn organizer_protects_mov_identically_to_mp4_and_png() {
        for rel_path in [
            "media/large.mov",
            "scene.mov",
            "exports/anim.mov",
            "movie.mp4",
            "renders/hero.png",
        ] {
            assert!(
                is_organizer_protected_work_product(rel_path),
                "{rel_path} must be protected"
            );
        }
    }

    #[test]
    fn audit_rejects_outside_workspace_and_parent_traversal_without_leaking_host_path() {
        let base = wg_unique_temp_base();
        let workspace = base.join("ws");
        let outside_name = "de_outside_marker_dir";
        let outside = base.join(outside_name);
        std::fs::create_dir_all(&workspace).expect("create workspace");
        std::fs::create_dir_all(&outside).expect("create outside dir");
        std::fs::write(outside.join("data.bin"), b"outside marker content")
            .expect("write outside file");

        let keep_rules = KeepRuleSet::default();

        let absolute_audit = audit_candidate_directory_cleanup(&workspace, &outside, &keep_rules);
        assert!(!absolute_audit.safe_to_auto_delete);
        assert!(absolute_audit.locked_mixed_directory);
        assert!(!absolute_audit.traversal_complete);
        assert!(!absolute_audit.preselected);
        assert!(!absolute_audit.candidate_rel_path.contains(outside_name));
        assert!(absolute_audit
            .skip_reasons
            .iter()
            .all(|reason| !reason.contains(outside_name)));
        assert!(absolute_audit
            .skip_reasons
            .iter()
            .all(|reason| !reason.contains(&base.to_string_lossy().replace('\\', "/"))));

        let relative_candidate = std::path::Path::new("../de_outside_marker_dir");
        let relative_audit =
            audit_candidate_directory_cleanup(&workspace, relative_candidate, &keep_rules);
        assert!(!relative_audit.safe_to_auto_delete);
        assert!(relative_audit.locked_mixed_directory);
        assert!(!relative_audit.traversal_complete);
        assert!(!relative_audit.preselected);
        assert!(!relative_audit.candidate_rel_path.contains(outside_name));
        assert!(relative_audit
            .skip_reasons
            .iter()
            .all(|reason| !reason.contains(outside_name)));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_records_depth_limit_exceeded_as_incomplete_and_locked() {
        let base = wg_unique_temp_base();
        let workspace = base.join("ws");
        let mut deep = workspace.join("target");
        std::fs::create_dir_all(&deep).expect("create target");
        for _ in 0..66 {
            deep.push("a");
        }
        std::fs::create_dir_all(&deep).expect("create deep tree");
        std::fs::write(deep.join("leaf.bin"), b"leaf").expect("write leaf");

        let audit = audit_candidate_directory_cleanup(
            &workspace,
            std::path::Path::new("target"),
            &KeepRuleSet::default(),
        );
        assert!(!audit.traversal_complete);
        assert!(!audit.safe_to_auto_delete);
        assert!(audit.locked_mixed_directory);
        assert!(!audit.preselected);
        assert!(audit
            .skip_reasons
            .iter()
            .any(|reason| reason.starts_with("scan depth limit exceeded:")));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_allocated_bytes_verified_matches_build_capability() {
        let base = wg_unique_temp_base();
        let workspace = base.join("ws");
        let cache_dir = workspace.join("target").join("debug");
        std::fs::create_dir_all(&cache_dir).expect("create cache dir");
        std::fs::write(cache_dir.join("artifact.o"), vec![0u8; 64 * 1024])
            .expect("write artifact");

        let audit = audit_candidate_directory_cleanup(
            &workspace,
            std::path::Path::new("target/debug"),
            &KeepRuleSet::default(),
        );

        #[cfg(any(feature = "directory", unix))]
        {
            assert!(audit.allocated_bytes_verified);
            assert!(audit.total_allocated_bytes > 0);
        }
        #[cfg(all(not(feature = "directory"), not(unix)))]
        {
            assert!(!audit.allocated_bytes_verified);
            assert_eq!(audit.total_allocated_bytes, 0);
            assert!(audit.total_logical_bytes > 0);
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
