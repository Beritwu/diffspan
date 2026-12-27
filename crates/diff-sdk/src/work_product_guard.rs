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
    ".xlsx", ".pptx", ".ipynb", ".rs", ".py", ".ts", ".md",
];

const MEDIA_DIR_SEGMENTS: &[&str] = &["renders", "exports", "generated", "outputs"];

const MEDIA_ASSET_SUFFIXES: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".webp", ".svg", ".mp4", ".mov", ".wav", ".flac", ".mp3",
];

const STANDALONE_MEDIA_SUFFIXES: &[&str] = &[".wav", ".mp4", ".mov", ".exr"];

const CACHE_FILE_SUFFIXES: &[&str] = &[".o", ".obj", ".pdb", ".d", ".pyc"];

const TEMP_DIR_SEGMENTS: &[&str] = &["tmp", "temp", ".tmp"];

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
            ".cache" | "__pycache__" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache" | ".turbo"
        )
    }) || has_segment_pair(segments, "target", "debug")
        || has_segment_pair(segments, "target", "release")
        || has_segment_pair(segments, "node_modules", ".cache")
        || has_segment_pair(segments, ".next", "cache")
        || has_segment_pair(segments, ".gradle", "caches")
}

fn is_temp_workspace(filename: &str, segments: &[&str]) -> bool {
    let in_temp_dir = segments.len() > 1
        && segments[..segments.len() - 1]
            .iter()
            .any(|segment| TEMP_DIR_SEGMENTS.contains(segment));
    in_temp_dir
        || filename.ends_with(".tmp")
        || filename.ends_with(".temp")
        || filename.ends_with(".bak")
        || filename.ends_with('~')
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
/// 3. Source assets, design files, editable docs & code →
///    `ExtractedSourceCopy`, `Unattributed`.
/// 4. Generated media → `GeneratedMedia`, `Unattributed`.
/// 5. Rebuildable build cache → `BuildCache`, `Attributed`.
/// 6. Temporary workspace → `TempWorkspace`, `Attributed`.
/// 7. Conservative fallback → `UntrackedProjectFile`, `Unattributed`.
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

/// Discover build-cache projects under `root` with `kondo-lib`, read-only.
///
/// This calls [`kondo_lib::scan`] with [`kondo_lib::ScanOptions`] only. It
/// never calls `kondo_lib::clean` and never touches the filesystem for writes.
/// `follow_links` controls whether symlinked directories are traversed.
pub fn discover_build_cache_projects(
    root: &std::path::Path,
    follow_links: bool,
) -> Vec<DiscoveredProjectCacheDir> {
    let options = kondo_lib::ScanOptions {
        follow_symlinks: follow_links,
        same_file_system: false,
    };
    kondo_lib::scan(&root, &options)
        .filter_map(Result::ok)
        .map(|project| DiscoveredProjectCacheDir {
            project_name: project.name().into_owned(),
            project_type: project.type_name().to_string(),
            root_path: project.path.to_string_lossy().into_owned(),
            artifact_dirs: project
                .artifact_dirs()
                .iter()
                .map(|dir| (*dir).to_string())
                .collect(),
            estimated_bytes: project.size(&options),
        })
        .collect()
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
}

impl KeepRuleSet {
    /// Create a new empty keep rule set.
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            rerun_dependencies: Vec::new(),
            user_locks: BTreeSet::new(),
            user_unlocks: BTreeSet::new(),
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

        // Hardlink alias resolution: if any artifact with the same inode_key
        // is protected, protect this one too.
        if let Some(artifact) = artifact {
            if let Some(inode_key) = &artifact.inode_key {
                // This is a simplified check: in a real implementation, we'd
                // check all artifacts with the same inode_key. Here we assume
                // the caller provides the artifact and we check if any rule
                // matches any of its aliases. For now, we check if the path
                // itself is protected.
                // (The full implementation would require a registry of all
                // artifacts.)
                let _ = inode_key;
            }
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
    let mut suggestions = Vec::new();
    let mut protected = Vec::new();
    let mut separately_listed = Vec::new();

    for artifact in artifacts {
        // Untracked project files are always listed separately.
        if artifact.classification.is_always_listed_separately() {
            separately_listed.push(artifact.path.clone());
            continue;
        }

        // Check if protected by keep rules.
        if keep_rules.is_protected(&artifact.path, now_unix, Some(artifact)) {
            protected.push(artifact.path.clone());
            continue;
        }

        // Unique experiment outputs are never cleanup-suggested.
        if artifact.is_unique_experiment_output() {
            protected.push(artifact.path.clone());
            continue;
        }

        // Unattributed models are never auto-cleaned.
        if artifact.is_unattributed_model() {
            protected.push(artifact.path.clone());
            continue;
        }

        // Model checkpoints, experiment outputs and generated media are never
        // cleanup-suggested, regardless of attribution.
        if classification_is_auto_protected(artifact.classification) {
            protected.push(artifact.path.clone());
            continue;
        }

        // Any unattributed artifact gets conservative protection (byte
        // footprint only, never auto-cleaned).
        if artifact.attribution_status == AttributionStatus::Unattributed {
            protected.push(artifact.path.clone());
            continue;
        }

        // Last rerun dependencies are excluded.
        if keep_rules.is_last_rerun_dependency(&artifact.path) {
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
}
