//! Multi-project workspace lifecycle, four-color domain classification,
//! growth-spike attribution and progressive read-only directory scanning.
//!
//! This module implements Stage 2 items 06, 07 and 08:
//!
//! * [`WorkspaceRegistry`] persists registered projects, exclusion rules,
//!   pause/archive state, mount state and historical space snapshots to JSON
//!   atomically (sibling `.tmp` file + rename).
//! * [`ProjectDomain`] and [`FourColorBreakdown`] automatically classify a
//!   project into Code / Creative / AiData and attribute deduplicated
//!   allocated bytes into four domain-specific buckets.
//! * [`attribute_growth_spikes`] compares the latest two snapshots and reports
//!   either truthful "insufficient history" or a real net delta with the top
//!   growing directory.
//! * [`scan_workspace_progressive`] scans a project root read-only, emits
//!   cumulative partial batches, honors `NoScan` / `NoClean` rules, protects
//!   leaf work products through [`crate::work_product_guard`], detects
//!   byte-verified duplicates and stops cleanly when cancelled.
//!
//! # `NoScan` versus `NoClean`
//!
//! * [`ExclusionKind::NoScan`] rules remove matching paths *before* space
//!   accounting, classification and duplicate discovery: they are never
//!   traversed in accounting totals, never listed as classified items and
//!   never read for duplicate verification.
//! * [`ExclusionKind::NoClean`] rules keep matching paths in the scan: they
//!   are counted in every space total, appear in `no_clean_items` and
//!   `classified_items`, but are always marked protected and never eligible
//!   for cleanup suggestions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use diff_core::ContentRevision;
use diff_local::space_dups::{
    probe_allocated_and_sparse, probe_physical_object_id, DuplicateDisposition, DuplicateGroup,
    DuplicateScanReport, PhysicalObjectId, SpaceFileRecord,
};
use serde::{Deserialize, Serialize};

use crate::work_product_guard::{
    classify_path_automatically, is_agent_build_output_dir_segment, is_agent_cache_dir_segment,
    is_agent_dependency_dir_segment, is_agent_junk_dir_pair,
    is_agent_temp_or_sandbox_dir_segment, is_auto_protected_work_product,
    ArtifactClassification,
};

// ---------------------------------------------------------------------------
// Item 06: Multi-project and working directory lifecycle
// ---------------------------------------------------------------------------

/// Schema version written into and expected from persisted workspace registry
/// JSON files.
pub const WORKSPACE_REGISTRY_SCHEMA_VERSION: &str = "diff-sdk/workspace-lifecycle/1";

/// A domain used to assign the four classification labels and buckets of a
/// project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ProjectDomain {
    /// Software source project (`源码` / `依赖` / `缓存` / `构建`).
    Code,
    /// Design and creative asset project (`原件` / `导出` / `缓存` / `临时`).
    Creative,
    /// AI model and dataset project (`模型` / `样本` / `中间产物` / `成果`).
    AiData,
}

/// A four-bucket byte breakdown for one project domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FourColorBreakdown {
    /// Automatically detected domain this breakdown was computed for.
    pub domain: ProjectDomain,
    /// Four human-readable bucket labels in domain-specific order.
    pub labels: [String; 4],
    /// Allocated bytes attributed to each bucket, aligned with `labels`.
    pub bytes: [u64; 4],
}

impl FourColorBreakdown {
    /// Create a zeroed breakdown carrying the labels for `domain`.
    pub fn empty_for_domain(domain: ProjectDomain) -> Self {
        Self {
            domain,
            labels: labels_for_domain(domain),
            bytes: [0; 4],
        }
    }
}

/// A point-in-time space snapshot of one registered project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSpaceSnapshot {
    /// Capture time in milliseconds since the Unix epoch.
    pub captured_at_unix_ms: u64,
    /// Total logical bytes across readable, included (non-`NoScan`) entries.
    pub total_bytes: u64,
    /// Allocated bytes deduplicated by physical object identity.
    pub unique_physical_bytes: u64,
    /// Allocated bytes that are eligible for cleanup (reclaimable cache/temp).
    pub cleanable_bytes: u64,
    /// Domain four-color byte breakdown at capture time.
    pub breakdown: FourColorBreakdown,
    /// Logical bytes per top-level directory label (`"<root>"` for root files).
    pub top_dir_bytes: BTreeMap<String, u64>,
}

/// Whether a matching exclusion rule removes a path from scanning or merely
/// from cleanup eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ExclusionKind {
    /// Never traverse, index or account matching paths/patterns.
    NoScan,
    /// Scan and count matching paths in space totals, but never suggest them
    /// for cleanup or quarantine.
    NoClean,
}

/// One persisted exclusion rule attached to a registered project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionRule {
    /// Stable rule identifier unique within the owning project.
    pub id: String,
    /// Whether the rule removes paths from scanning or from cleanup only.
    pub kind: ExclusionKind,
    /// Normalized (`/`-separated) relative prefix, exact path, or glob/suffix
    /// pattern.
    pub pattern: String,
    /// Disabled rules are retained but ignored during matching.
    pub enabled: bool,
}

/// Mount state of a registered project's root path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MountState {
    /// Root path currently exists as a readable directory on disk.
    Online,
    /// Root path is currently unmounted or missing on disk; snapshots are
    /// preserved.
    Offline,
    /// Monitoring is paused permanently; historical snapshots are preserved and
    /// mount-state refreshes leave this state unchanged.
    Archived,
}

/// A single registered project inside a [`WorkspaceRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredProject {
    /// Stable project identifier that survives path rebinding.
    pub id: String,
    /// Human-readable project name.
    pub name: String,
    /// Canonical root directory path.
    pub root_path: PathBuf,
    /// Optional volume serial hint captured from the project root.
    pub volume_hint: Option<u64>,
    /// Persisted monitoring pause flag.
    pub paused: bool,
    /// Current mount state.
    pub mount_state: MountState,
    /// Exclusion rules attached to this project.
    pub rules: Vec<ExclusionRule>,
    /// Historical snapshots, oldest first.
    pub snapshots: Vec<ProjectSpaceSnapshot>,
}

/// Persisted multi-project registry loaded from and saved to JSON atomically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRegistry {
    /// Schema version of this persisted registry document.
    pub schema_version: String,
    /// Registered projects in registration order.
    pub projects: Vec<RegisteredProject>,
}

impl Default for WorkspaceRegistry {
    fn default() -> Self {
        Self {
            schema_version: WORKSPACE_REGISTRY_SCHEMA_VERSION.to_string(),
            projects: Vec::new(),
        }
    }
}

impl WorkspaceRegistry {
    /// Load a registry from `state_file`, or return an empty default registry
    /// when the file does not exist yet.
    ///
    /// Malformed JSON or unreadable files return an error instead of silently
    /// discarding persisted project history.
    pub fn load_or_default(state_file: &Path) -> Result<Self, String> {
        match fs::read_to_string(state_file) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|err| format!("decode registry {}: {err}", state_file.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(format!("read registry {}: {err}", state_file.display())),
        }
    }

    /// Persist the registry as JSON atomically via a sibling `.tmp` file and
    /// rename.
    pub fn save_atomic(&self, state_file: &Path) -> Result<(), String> {
        if let Some(parent) = state_file
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("create registry directory {}: {err}", parent.display()))?;
        }
        let raw =
            serde_json::to_string_pretty(self).map_err(|err| format!("encode registry: {err}"))?;
        let tmp_path = sibling_tmp_path(state_file);
        fs::write(&tmp_path, raw.as_bytes())
            .map_err(|err| format!("write registry temp {}: {err}", tmp_path.display()))?;
        if let Err(err) = fs::rename(&tmp_path, state_file) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "rename registry temp {} -> {}: {err}",
                tmp_path.display(),
                state_file.display()
            ));
        }
        Ok(())
    }

    /// Register a project rooted at an existing directory and return its new
    /// identifier.
    ///
    /// Rejects a non-directory/missing root and a root that duplicates another
    /// registered project after canonicalization.
    pub fn register_project(&mut self, name: &str, root: &Path) -> Result<String, String> {
        if !root.is_dir() {
            return Err(format!(
                "project root is not an existing directory: {}",
                root.display()
            ));
        }
        let canonical = fs::canonicalize(root)
            .map_err(|err| format!("canonicalize project root {}: {err}", root.display()))?;
        let candidate_key = path_key(&canonical);
        if self
            .projects
            .iter()
            .any(|project| path_key(&project.root_path) == candidate_key)
        {
            return Err(format!(
                "project root already registered: {}",
                canonical.display()
            ));
        }
        let id = self.next_project_id();
        let volume_hint = capture_volume_hint(&canonical);
        self.projects.push(RegisteredProject {
            id: id.clone(),
            name: name.to_string(),
            root_path: canonical,
            volume_hint,
            paused: false,
            mount_state: MountState::Online,
            rules: Vec::new(),
            snapshots: Vec::new(),
        });
        Ok(id)
    }

    /// Remove the project with `project_id`; returns `true` when a project was
    /// removed.
    pub fn remove_project(&mut self, project_id: &str) -> bool {
        let before = self.projects.len();
        self.projects.retain(|project| project.id != project_id);
        self.projects.len() != before
    }

    /// Rebind a project to a new existing root directory.
    ///
    /// Preserves the project `id`, rules and historical snapshots while
    /// updating the root path, volume hint and setting [`MountState::Online`].
    pub fn rebind_path(&mut self, project_id: &str, new_root: &Path) -> Result<(), String> {
        if !new_root.is_dir() {
            return Err(format!(
                "new project root is not an existing directory: {}",
                new_root.display()
            ));
        }
        let canonical = fs::canonicalize(new_root)
            .map_err(|err| format!("canonicalize new root {}: {err}", new_root.display()))?;
        let candidate_key = path_key(&canonical);
        if self.projects.iter().any(|project| {
            project.id != project_id && path_key(&project.root_path) == candidate_key
        }) {
            return Err(format!(
                "new project root already registered: {}",
                canonical.display()
            ));
        }
        let volume_hint = capture_volume_hint(&canonical);
        let project = self
            .projects
            .iter_mut()
            .find(|project| project.id == project_id)
            .ok_or_else(|| format!("unknown project id: {project_id}"))?;
        project.root_path = canonical;
        project.volume_hint = volume_hint;
        project.mount_state = MountState::Online;
        Ok(())
    }

    /// Refresh mount states for every non-archived project by checking whether
    /// its root path is currently a directory.
    ///
    /// Toggles `Online` and `Offline` without touching snapshots. Archived
    /// projects remain archived.
    pub fn refresh_mount_states(&mut self) {
        for project in &mut self.projects {
            if project.mount_state == MountState::Archived {
                continue;
            }
            project.mount_state = if project.root_path.is_dir() {
                MountState::Online
            } else {
                MountState::Offline
            };
        }
    }

    /// Persist the pause flag of a project.
    pub fn set_paused(&mut self, project_id: &str, paused: bool) -> Result<(), String> {
        let project = self
            .projects
            .iter_mut()
            .find(|project| project.id == project_id)
            .ok_or_else(|| format!("unknown project id: {project_id}"))?;
        project.paused = paused;
        Ok(())
    }

    /// Add a normalized exclusion rule to a project and return its new rule
    /// identifier.
    pub fn add_exclusion_rule(
        &mut self,
        project_id: &str,
        kind: ExclusionKind,
        pattern: &str,
    ) -> Result<String, String> {
        let normalized = normalize_rel_path(pattern.trim());
        if normalized.is_empty() {
            return Err("exclusion rule pattern must not be empty".to_string());
        }
        let project = self
            .projects
            .iter_mut()
            .find(|project| project.id == project_id)
            .ok_or_else(|| format!("unknown project id: {project_id}"))?;
        let rule_id = next_rule_id(project);
        project.rules.push(ExclusionRule {
            id: rule_id.clone(),
            kind,
            pattern: normalized,
            enabled: true,
        });
        Ok(rule_id)
    }

    /// Remove an exclusion rule from a project; returns `true` when a rule was
    /// removed.
    pub fn remove_exclusion_rule(&mut self, project_id: &str, rule_id: &str) -> bool {
        let Some(project) = self
            .projects
            .iter_mut()
            .find(|project| project.id == project_id)
        else {
            return false;
        };
        let before = project.rules.len();
        project.rules.retain(|rule| rule.id != rule_id);
        project.rules.len() != before
    }

    /// Archive a project: permanently pause monitoring while preserving every
    /// historical snapshot.
    pub fn archive_project(&mut self, project_id: &str) -> Result<(), String> {
        let project = self
            .projects
            .iter_mut()
            .find(|project| project.id == project_id)
            .ok_or_else(|| format!("unknown project id: {project_id}"))?;
        project.mount_state = MountState::Archived;
        project.paused = true;
        Ok(())
    }

    /// Append a space snapshot to a project's history.
    pub fn record_snapshot(
        &mut self,
        project_id: &str,
        snapshot: ProjectSpaceSnapshot,
    ) -> Result<(), String> {
        let project = self
            .projects
            .iter_mut()
            .find(|project| project.id == project_id)
            .ok_or_else(|| format!("unknown project id: {project_id}"))?;
        project.snapshots.push(snapshot);
        Ok(())
    }

    /// Borrow a registered project by identifier.
    pub fn project(&self, project_id: &str) -> Option<&RegisteredProject> {
        self.projects
            .iter()
            .find(|project| project.id == project_id)
    }

    fn next_project_id(&self) -> String {
        let mut max = 0u64;
        for project in &self.projects {
            if let Some(rest) = project.id.strip_prefix("project-") {
                if let Ok(number) = rest.parse::<u64>() {
                    max = max.max(number);
                }
            }
        }
        format!("project-{}", max.saturating_add(1))
    }
}

fn sibling_tmp_path(state_file: &Path) -> PathBuf {
    let mut tmp = state_file.as_os_str().to_os_string();
    tmp.push(".tmp");
    PathBuf::from(tmp)
}

fn path_key(path: &Path) -> String {
    let rendered = path.to_string_lossy().replace('\\', "/");
    let stripped = rendered
        .strip_prefix("//?/")
        .unwrap_or(rendered.as_str())
        .to_string();
    if cfg!(windows) {
        stripped.to_lowercase()
    } else {
        stripped
    }
}

fn capture_volume_hint(root: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        match root.components().next()? {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                    Some(u64::from(letter.to_ascii_uppercase()))
                }
                _ => None,
            },
            _ => None,
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(root).ok().map(|meta| meta.dev())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = root;
        None
    }
}

fn next_rule_id(project: &RegisteredProject) -> String {
    let mut candidate = 1u64;
    loop {
        let id = format!("rule-{candidate}");
        if !project.rules.iter().any(|rule| rule.id == id) {
            return id;
        }
        candidate = candidate.saturating_add(1);
    }
}

fn normalize_rel_path(rel_path: &str) -> String {
    let replaced = rel_path.replace('\\', "/");
    let mut trimmed = replaced.trim();
    loop {
        if let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix('/') {
            trimmed = rest;
        } else {
            break;
        }
    }
    trimmed.trim_end_matches('/').to_string()
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern_chars: Vec<char> = pattern.chars().collect();
    let text_chars: Vec<char> = text.chars().collect();
    let mut pattern_index = 0usize;
    let mut text_index = 0usize;
    let mut star_index: Option<usize> = None;
    let mut star_text_index = 0usize;

    while text_index < text_chars.len() {
        if pattern_index < pattern_chars.len()
            && (pattern_chars[pattern_index] == '?'
                || pattern_chars[pattern_index] == text_chars[text_index])
        {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern_chars.len() && pattern_chars[pattern_index] == '*' {
            star_index = Some(pattern_index);
            pattern_index += 1;
            star_text_index = text_index;
        } else if let Some(star) = star_index {
            pattern_index = star + 1;
            star_text_index += 1;
            text_index = star_text_index;
        } else {
            return false;
        }
    }
    while pattern_index < pattern_chars.len() && pattern_chars[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern_chars.len()
}

fn exclusion_rule_matches_ignoring_enabled(
    rule: &ExclusionRule,
    normalized_lower_path: &str,
) -> bool {
    let pattern = normalize_rel_path(&rule.pattern).to_lowercase();
    if pattern.is_empty() {
        return false;
    }
    if normalized_lower_path == pattern {
        return true;
    }
    if (pattern.contains('*') || pattern.contains('?'))
        && wildcard_match(&pattern, normalized_lower_path)
    {
        return true;
    }
    if normalized_lower_path.starts_with(&format!("{pattern}/")) {
        return true;
    }
    if pattern.starts_with('.') && normalized_lower_path.ends_with(&pattern) {
        return true;
    }
    false
}

fn matching_rule<'a>(
    rules: &'a [ExclusionRule],
    kind: ExclusionKind,
    normalized_lower_path: &str,
) -> Option<&'a ExclusionRule> {
    rules.iter().find(|rule| {
        rule.enabled
            && rule.kind == kind
            && exclusion_rule_matches_ignoring_enabled(rule, normalized_lower_path)
    })
}

// ---------------------------------------------------------------------------
// Item 07: Four-color auto-classification and growth attribution
// ---------------------------------------------------------------------------

const AI_WEIGHT_SUFFIXES: &[&str] = &[".safetensors", ".gguf", ".ckpt", ".pt", ".onnx"];
const AI_DATASET_SUFFIXES: &[&str] = &[".parquet", ".jsonl"];
const AI_DATASET_DIRS: &[&str] = &["samples", "eval"];

const CREATIVE_SOURCE_SUFFIXES: &[&str] = &[".psd", ".fig", ".blend"];
const CREATIVE_MEDIA_SUFFIXES: &[&str] = &[".png", ".jpg", ".jpeg", ".mp4", ".mov", ".wav"];
const CREATIVE_OUTPUT_DIRS: &[&str] = &["renders", "exports", "proxy"];

const CODE_SUFFIXES: &[&str] = &[".rs", ".ts", ".py"];
const CODE_SIGNAL_DIRS: &[&str] = &["target", "node_modules", ".cache"];

fn has_suffix(filename: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| filename.ends_with(suffix))
}

fn parent_has_segment(segments: &[&str], names: &[&str]) -> bool {
    if segments.len() < 2 {
        return false;
    }
    segments[..segments.len() - 1]
        .iter()
        .any(|segment| names.contains(segment))
}

fn labels_for_domain(domain: ProjectDomain) -> [String; 4] {
    let labels: [&str; 4] = match domain {
        ProjectDomain::Code => ["源码", "依赖", "缓存", "构建"],
        ProjectDomain::Creative => ["原件", "导出", "缓存", "临时"],
        ProjectDomain::AiData => ["模型", "样本", "中间产物", "成果"],
    };
    labels.map(|label| label.to_string())
}

fn score_record_domains(segments: &[&str], filename: &str, scores: &mut [u64; 3]) {
    if has_suffix(filename, AI_WEIGHT_SUFFIXES) {
        scores[0] = scores[0].saturating_add(3);
    }
    if has_suffix(filename, AI_DATASET_SUFFIXES) {
        scores[0] = scores[0].saturating_add(2);
    }
    if parent_has_segment(segments, AI_DATASET_DIRS) {
        scores[0] = scores[0].saturating_add(2);
    }

    if has_suffix(filename, CREATIVE_SOURCE_SUFFIXES) {
        scores[1] = scores[1].saturating_add(3);
    }
    if has_suffix(filename, CREATIVE_MEDIA_SUFFIXES) {
        scores[1] = scores[1].saturating_add(1);
    }
    if parent_has_segment(segments, CREATIVE_OUTPUT_DIRS) {
        scores[1] = scores[1].saturating_add(1);
    }

    if has_suffix(filename, CODE_SUFFIXES)
        || filename == "cargo.toml"
        || parent_has_segment(segments, CODE_SIGNAL_DIRS)
        || segments[..segments.len().saturating_sub(1)]
            .iter()
            .any(|s| is_agent_dependency_dir_segment(s) || is_agent_build_output_dir_segment(s))
    {
        scores[2] = scores[2].saturating_add(1);
    }
}

fn select_domain(scores: [u64; 3]) -> ProjectDomain {
    let [ai_score, creative_score, code_score] = scores;
    if ai_score > 0 && ai_score >= creative_score && ai_score >= code_score {
        ProjectDomain::AiData
    } else if creative_score > 0 && creative_score > code_score {
        ProjectDomain::Creative
    } else {
        ProjectDomain::Code
    }
}

fn detect_domain(records: &[SpaceFileRecord]) -> ProjectDomain {
    let mut scores = [0u64; 3];

    for record in records {
        if record.unreadable || record.symlink_loop {
            continue;
        }
        let normalized = normalize_rel_path(&record.rel_path).to_lowercase();
        let segments: Vec<&str> = normalized
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        let filename = segments.last().copied().unwrap_or("");
        score_record_domains(&segments, filename, &mut scores);
    }

    select_domain(scores)
}

fn classify_bucket_index(domain: ProjectDomain, rel_path: &str) -> usize {
    let normalized = normalize_rel_path(rel_path).to_lowercase();
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let filename = segments.last().copied().unwrap_or("");
    classify_bucket_index_parts(domain, &segments, filename)
}

/// Returns `true` when the parent directories contain a recognized agent junk
/// directory pair, such as `node_modules/.cache`.
fn parents_have_agent_junk_pair(segments: &[&str]) -> bool {
    segments.len() >= 3
        && segments[..segments.len() - 1]
            .windows(2)
            .any(|w| is_agent_junk_dir_pair(w[0], w[1]))
}

fn classify_bucket_index_parts(domain: ProjectDomain, segments: &[&str], filename: &str) -> usize {
    let parents = &segments[..segments.len().saturating_sub(1)];
    match domain {
        ProjectDomain::Code => {
            if has_suffix(
                filename,
                &[".pyc", ".o", ".obj", ".pdb", ".d", ".tmp", ".temp", ".bak"],
            ) || parents_have_agent_junk_pair(segments)
                || parents.iter().copied().any(|segment| {
                    is_agent_cache_dir_segment(segment)
                        || is_agent_temp_or_sandbox_dir_segment(segment)
                        || matches!(segment, ".gradle" | ".m2" | ".npm" | ".yarn")
                })
            {
                2
            } else if parents.iter().copied().any(|segment| {
                is_agent_dependency_dir_segment(segment)
                    || matches!(
                        segment,
                        "vendor"
                            | "third_party"
                            | "third-party"
                            | "site-packages"
                            | "bower_components"
                    )
            }) {
                1
            } else if parents.iter().copied().any(|segment| {
                is_agent_build_output_dir_segment(segment)
                    || matches!(segment, "out" | ".next" | "bin" | "obj")
            }) {
                3
            } else {
                0
            }
        }
        ProjectDomain::Creative => {
            if has_suffix(filename, &[".tmp", ".temp", ".bak"])
                || filename.ends_with('~')
                || parents.iter().copied().any(|segment| {
                    is_agent_temp_or_sandbox_dir_segment(segment) || segment == "tmpdir"
                })
            {
                3
            } else if parents.iter().copied().any(|segment| {
                is_agent_cache_dir_segment(segment) || matches!(segment, "proxy" | "proxies")
            }) || has_suffix(filename, &[".pyc"])
            {
                2
            } else if parent_has_segment(
                segments,
                &[
                    "exports", "export", "renders", "render", "outputs", "output",
                ],
            ) || has_suffix(
                filename,
                &[
                    ".png", ".jpg", ".jpeg", ".webp", ".mp4", ".mov", ".wav", ".mp3", ".gif",
                ],
            ) {
                1
            } else {
                0
            }
        }
        ProjectDomain::AiData => {
            if has_suffix(filename, AI_WEIGHT_SUFFIXES)
                || has_suffix(filename, &[".pth", ".tflite", ".mlmodel", ".mar"])
                || parent_has_segment(segments, &["models", "weights", "checkpoints"])
            {
                0
            } else if has_suffix(filename, &[".tmp", ".part", ".bak", ".o", ".pyc"])
                || parents_have_agent_junk_pair(segments)
                || parents.iter().copied().any(|segment| {
                    is_agent_cache_dir_segment(segment)
                        || is_agent_temp_or_sandbox_dir_segment(segment)
                        || matches!(
                            segment,
                            "intermediate"
                                | "intermediates"
                                | "runs"
                                | "wandb"
                                | "logs"
                                | "log"
                        )
                })
            {
                2
            } else if has_suffix(
                filename,
                &[".parquet", ".jsonl", ".csv", ".arrow", ".tfrecord", ".tsv"],
            ) || parent_has_segment(
                segments,
                &[
                    "samples", "sample", "datasets", "dataset", "data", "eval", "evals",
                ],
            ) {
                1
            } else if parent_has_segment(
                segments,
                &[
                    "outputs",
                    "output",
                    "results",
                    "result",
                    "eval_results",
                    "reports",
                    "report",
                    "final",
                    "exports",
                    "export",
                    "artifacts",
                ],
            ) || matches!(
                filename,
                "metrics.json" | "eval_results.json" | "benchmark.json"
            ) {
                3
            } else {
                1
            }
        }
    }
}

/// Automatically classify a project's files into a [`ProjectDomain`] and
/// attribute deduplicated allocated bytes across its four buckets.
///
/// Domain detection uses observed file extensions and path components (model
/// weights/dataset shards → `AiData`, design/creative assets → `Creative`,
/// otherwise `Code`). Readable records contribute their `allocated_bytes`
/// exactly once per physical object identity; unreadable and symlink-loop
/// entries contribute nothing.
pub fn classify_project_four_color(records: &[SpaceFileRecord]) -> FourColorBreakdown {
    let domain = detect_domain(records);
    let mut breakdown = FourColorBreakdown::empty_for_domain(domain);
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    for record in records {
        if record.unreadable || record.symlink_loop {
            continue;
        }
        if record
            .physical_id
            .is_some_and(|id| !seen.insert((id.volume_id, id.object_id)))
        {
            continue;
        }
        let index = classify_bucket_index(domain, &record.rel_path);
        breakdown.bytes[index] = breakdown.bytes[index].saturating_add(record.allocated_bytes);
    }
    breakdown
}

/// Growth attribution result comparing the latest two project snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrowthAttribution {
    /// True when fewer than two snapshots exist, so no delta can be computed.
    pub history_insufficient: bool,
    /// Number of snapshots supplied for attribution.
    pub snapshot_count: usize,
    /// Net logical byte delta between the latest two snapshots, when history
    /// is sufficient.
    pub net_delta_bytes: Option<i64>,
    /// True when `net_delta_bytes` reaches the configured spike threshold.
    pub spike_detected: bool,
    /// Top-level directory with the largest positive growth, when any.
    pub top_contributor_dir: Option<String>,
    /// Signed byte delta of the top contributing directory, when any.
    pub top_contributor_delta: Option<i64>,
    /// Truthful Chinese explanation referencing the actual directory and byte
    /// delta; `None` when history is insufficient.
    pub reason: Option<String>,
}

/// Attribute growth between the latest two snapshots.
///
/// With fewer than two snapshots this never fabricates a delta: it returns
/// `history_insufficient = true`, `net_delta_bytes = None`,
/// `spike_detected = false` and `reason = None`. With two or more snapshots it
/// compares the latest snapshot against the immediately preceding one, finds
/// the top-level directory with the largest positive growth in
/// `top_dir_bytes`, and marks a spike when the net delta meets or exceeds
/// `spike_threshold_bytes`.
pub fn attribute_growth_spikes(
    snapshots: &[ProjectSpaceSnapshot],
    spike_threshold_bytes: u64,
) -> GrowthAttribution {
    if snapshots.len() < 2 {
        return GrowthAttribution {
            history_insufficient: true,
            snapshot_count: snapshots.len(),
            net_delta_bytes: None,
            spike_detected: false,
            top_contributor_dir: None,
            top_contributor_delta: None,
            reason: None,
        };
    }

    let latest = match snapshots.last() {
        Some(snapshot) => snapshot,
        None => {
            return GrowthAttribution {
                history_insufficient: true,
                snapshot_count: snapshots.len(),
                net_delta_bytes: None,
                spike_detected: false,
                top_contributor_dir: None,
                top_contributor_delta: None,
                reason: None,
            };
        }
    };
    let previous = &snapshots[snapshots.len() - 2];
    let net_delta = latest.total_bytes as i64 - previous.total_bytes as i64;
    let spike_detected = net_delta >= spike_threshold_bytes as i64;

    let mut top_dir: Option<(String, i64)> = None;
    let mut directories: Vec<&String> = latest.top_dir_bytes.keys().collect();
    for key in previous.top_dir_bytes.keys() {
        if !latest.top_dir_bytes.contains_key(key) {
            directories.push(key);
        }
    }
    for dir in directories {
        let latest_bytes = latest.top_dir_bytes.get(dir).copied().unwrap_or(0);
        let previous_bytes = previous.top_dir_bytes.get(dir).copied().unwrap_or(0);
        let delta = latest_bytes as i64 - previous_bytes as i64;
        if delta <= 0 {
            continue;
        }
        let should_replace = match &top_dir {
            Some((_, best_delta)) => delta > *best_delta,
            None => true,
        };
        if should_replace {
            top_dir = Some((dir.clone(), delta));
        }
    }

    let (top_contributor_dir, top_contributor_delta) = match top_dir {
        Some((dir, delta)) => (Some(dir), Some(delta)),
        None => (None, None),
    };

    let reason = match (&top_contributor_dir, top_contributor_delta) {
        (Some(dir), Some(delta)) => {
            if spike_detected {
                format!(
                    "体积激增：最近两次快照净增 {net_delta} 字节（阈值 {spike_threshold_bytes} 字节），最大增长目录 {dir} 增加 {delta} 字节"
                )
            } else {
                format!(
                    "体积变化未达阈值：最近两次快照净变化 {net_delta} 字节（阈值 {spike_threshold_bytes} 字节），最大增长目录 {dir} 增加 {delta} 字节"
                )
            }
        }
        _ => {
            if spike_detected {
                format!(
                    "体积净变化 {net_delta} 字节（阈值 {spike_threshold_bytes} 字节），未发现增长目录"
                )
            } else {
                format!(
                    "体积变化未达阈值：最近两次快照净变化 {net_delta} 字节（阈值 {spike_threshold_bytes} 字节），未发现增长目录"
                )
            }
        }
    };

    GrowthAttribution {
        history_insufficient: false,
        snapshot_count: snapshots.len(),
        net_delta_bytes: Some(net_delta),
        spike_detected,
        top_contributor_dir,
        top_contributor_delta,
        reason: Some(reason),
    }
}

// ---------------------------------------------------------------------------
// Item 08: Progressive directory scan
// ---------------------------------------------------------------------------

/// One path excluded from cleanup because it matched a `NoClean` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanExclusionMatch {
    /// Relative path that matched the exclusion rule.
    pub rel_path: String,
    /// Human-readable explanation naming the rule and pattern.
    pub reason: String,
}

/// One scanned file with its protection and reclaim-eligibility decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedSpaceItem {
    /// Relative file path using `/` separators.
    pub rel_path: String,
    /// Allocated bytes reported for this file.
    pub allocated_bytes: u64,
    /// Logical length reported for this file.
    pub logical_bytes: u64,
    /// Four-color bucket label for this file within the project domain.
    pub bucket_label: String,
    /// True when the item is protected from cleanup suggestions.
    pub is_protected: bool,
    /// True only when the item is unprotected rebuildable cache/temp and thus
    /// eligible for cache cleanup.
    pub is_cache_reclaimable: bool,
    /// Reason the item is protected, when protected.
    pub protect_reason: Option<String>,
}

/// One cumulative progress batch emitted during a progressive scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressiveScanBatch {
    /// Identifier of the project being scanned.
    pub project_id: String,
    /// Zero-based batch index.
    pub batch_index: usize,
    /// Cumulative number of files scanned so far (including `NoClean` files,
    /// excluding `NoScan` files).
    pub scanned_files: usize,
    /// Cumulative logical bytes over scanned files.
    pub total_logical_bytes: u64,
    /// Cumulative physical-identity-deduplicated allocated bytes.
    pub unique_physical_bytes: u64,
    /// Cumulative count of unreadable or symlink-loop entries.
    pub unverified_count: usize,
    /// Cumulative four-color breakdown at this batch boundary.
    pub breakdown: FourColorBreakdown,
    /// True while more batches remain; false only on the final completed batch.
    pub partial: bool,
}

/// Final result of a progressive workspace scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalWorkspaceScan {
    /// Identifier of the scanned project.
    pub project_id: String,
    /// Total logical bytes across included entries.
    pub total_logical_bytes: u64,
    /// Physical-identity-deduplicated allocated bytes across included entries.
    pub unique_physical_bytes: u64,
    /// Allocated bytes of unprotected cache/temp items eligible for cleanup.
    pub cache_reclaimable_bytes: u64,
    /// Allocated bytes of protected items.
    pub protected_bytes: u64,
    /// Allocated bytes of large (at/above threshold) reclaimable stale items.
    pub large_stale_bytes: u64,
    /// Entries that could not be inspected during the scan.
    pub unverified_entries: Vec<String>,
    /// Scanned items matched by an enabled `NoClean` rule.
    pub no_clean_items: Vec<ScanExclusionMatch>,
    /// Per-file classification and protection decisions for included entries.
    pub classified_items: Vec<ClassifiedSpaceItem>,
    /// Byte-verified duplicate discovery report over included entries.
    pub duplicate_report: DuplicateScanReport,
    /// Four-color breakdown over included entries.
    pub breakdown: FourColorBreakdown,
    /// True when the result is incomplete (cancelled or partially verified).
    pub partial: bool,
    /// True when scanning stopped because `is_cancelled` returned `true`.
    pub cancelled: bool,
    /// Snapshot built from this scan's accounted entries.
    pub snapshot: ProjectSpaceSnapshot,
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

const MAX_WALK_DEPTH: usize = diff_local::watch_monitor::MAX_WATCH_DEPTH;

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & 0x0400) != 0 {
            return true;
        }
    }
    false
}

fn scan_workspace_records_progressive<C>(
    project: &RegisteredProject,
    is_cancelled: &mut C,
) -> Result<(Vec<SpaceFileRecord>, bool), String>
where
    C: FnMut() -> bool,
{
    let mut records = Vec::new();
    let mut complete = true;
    let mut surrogate_counter: u64 = 1;
    let mut stack: Vec<(PathBuf, String, usize)> =
        vec![(project.root_path.clone(), String::new(), 0)];

    loop {
        if is_cancelled() {
            return Err("已取消目录扫描".into());
        }
        let Some((dir_path, dir_rel, depth)) = stack.pop() else {
            break;
        };
        if is_cancelled() {
            return Err("已取消目录扫描".into());
        }
        let entries = match fs::read_dir(&dir_path) {
            Ok(entries) => entries,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        for entry in entries {
            if is_cancelled() {
                return Err("已取消目录扫描".into());
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    complete = false;
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if dir_rel.is_empty() {
                name.clone()
            } else {
                format!("{dir_rel}/{name}")
            };
            let rel = normalize_rel_path(&rel);
            let rel_lower = normalize_rel_path(&rel).to_lowercase();
            if matching_rule(&project.rules, ExclusionKind::NoScan, &rel_lower).is_some() {
                continue;
            }
            if diff_local::watch_monitor::is_hard_excluded_segment(&name) {
                continue;
            }
            let entry_path = entry.path();
            let meta = match fs::symlink_metadata(&entry_path) {
                Ok(meta) => meta,
                Err(_) => {
                    complete = false;
                    records.push(SpaceFileRecord {
                        rel_path: rel,
                        physical_id: None,
                        logical_bytes: 0,
                        allocated_bytes: 0,
                        is_sparse: false,
                        unreadable: true,
                        symlink_loop: false,
                        bytes: None,
                        hint_digest: None,
                    });
                    continue;
                }
            };
            let is_dir = meta.is_dir();
            if diff_local::is_cloud_placeholder(&meta) {
                continue;
            }
            if is_symlink_or_reparse(&meta) {
                records.push(SpaceFileRecord {
                    rel_path: rel,
                    physical_id: None,
                    logical_bytes: 0,
                    allocated_bytes: 0,
                    is_sparse: false,
                    unreadable: false,
                    symlink_loop: true,
                    bytes: None,
                    hint_digest: None,
                });
                continue;
            }
            if is_dir {
                if depth < MAX_WALK_DEPTH {
                    stack.push((entry_path, rel, depth + 1));
                } else {
                    complete = false;
                }
                continue;
            }
            let physical_id = match probe_physical_object_id(&entry_path) {
                Some(pid) => pid,
                None => {
                    let pid = PhysicalObjectId {
                        volume_id: 0,
                        object_id: surrogate_counter,
                    };
                    surrogate_counter = surrogate_counter.saturating_add(1);
                    pid
                }
            };
            let (allocated_bytes, is_sparse) = probe_allocated_and_sparse(&entry_path, &meta);
            records.push(SpaceFileRecord {
                rel_path: rel,
                physical_id: Some(physical_id),
                logical_bytes: meta.len(),
                allocated_bytes,
                is_sparse,
                unreadable: false,
                symlink_loop: false,
                bytes: None,
                hint_digest: None,
            });
        }
    }

    Ok((records, complete))
}

/// Scan a registered project progressively and read-only.
///
/// Files matching enabled `NoScan` rules are removed before accounting,
/// classification and duplicate discovery, so they never contribute to totals
/// or trigger file reads for duplicate verification. Files matching enabled
/// `NoClean` rules remain fully counted but are protected with `NoClean`.
///
/// Batches of at most `batch_size.max(1)` files are emitted through
/// `on_batch` with cumulative statistics; every non-final batch carries
/// `partial = true` and the last completed batch carries `partial = false`.
/// `is_cancelled` is checked before each batch; when it returns `true` the
/// scan stops cleanly without duplicate discovery and returns a partial result
/// with `cancelled = true`.
///
/// Leaf work products classified by
/// [`classify_path_automatically`] / [`is_auto_protected_work_product`] (model
/// weights, experiment outputs, design sources, generated media, unknown
/// files) are protected and never marked cache-reclaimable.
pub fn scan_workspace_progressive<F, C>(
    project: &RegisteredProject,
    batch_size: usize,
    large_file_threshold_bytes: u64,
    mut on_batch: F,
    mut is_cancelled: C,
) -> Result<FinalWorkspaceScan, String>
where
    F: FnMut(&ProgressiveScanBatch),
    C: FnMut() -> bool,
{
    if !project.root_path.is_dir() {
        return Err(format!(
            "project root is not an available directory: {}",
            project.root_path.display()
        ));
    }

    let mut traversal_cancelled = false;
    let (all_records, scan_complete) =
        match scan_workspace_records_progressive(project, &mut is_cancelled) {
            Ok(result) => result,
            Err(_) => {
                traversal_cancelled = true;
                (Vec::new(), false)
            }
        };

    let mut processed = all_records;
    processed.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));

    const BATCH_EMIT_INTERVAL: Duration = Duration::from_millis(150);
    let chunk_size = batch_size.max(1);
    let total = processed.len();
    let throttle_batches = total > 64 && total.div_ceil(chunk_size) > 4;
    let mut acc = ProgressiveSpaceAccumulator::new();
    let mut batch_index = 0usize;
    let mut cancelled = traversal_cancelled;
    let mut offset = 0usize;
    let mut last_emit: Option<Instant> = None;

    while offset < total {
        if is_cancelled() {
            cancelled = true;
            break;
        }
        let end = (offset + chunk_size).min(total);
        for record in &processed[offset..end] {
            acc.add(record);
        }
        offset = end;
        let is_last_batch = offset == total;

        let should_emit = if throttle_batches {
            batch_index == 0
                || is_last_batch
                || match last_emit {
                    None => true,
                    Some(t) => t.elapsed() >= BATCH_EMIT_INTERVAL,
                }
        } else {
            true
        };
        if should_emit {
            let batch = ProgressiveScanBatch {
                project_id: project.id.clone(),
                batch_index,
                scanned_files: acc.scanned_files,
                total_logical_bytes: acc.total_logical_bytes,
                unique_physical_bytes: acc.unique_physical_bytes,
                unverified_count: acc.unverified_entries.len(),
                breakdown: acc.breakdown(),
                partial: !is_last_batch,
            };
            on_batch(&batch);
            last_emit = Some(Instant::now());
            batch_index += 1;
        }
    }
    processed.truncate(offset);

    let duplicate_report = if cancelled {
        DuplicateScanReport {
            groups: Vec::new(),
            unverified_or_drifted: Vec::new(),
            complete: false,
        }
    } else {
        let (report, dup_cancelled) =
            discover_exact_duplicates_streaming(&project.root_path, &processed, &mut is_cancelled);
        if dup_cancelled {
            cancelled = true;
        }
        report
    };

    let breakdown = acc.breakdown();
    let total_logical_bytes = acc.total_logical_bytes;
    let unique_physical_bytes = acc.unique_physical_bytes;
    let unverified_entries = acc.unverified_entries;
    let top_dir_bytes = acc.top_dir_bytes;

    let mut classified_items = Vec::with_capacity(processed.len());
    let mut no_clean_items = Vec::new();
    let mut seen_physical: HashSet<(u64, u64)> = HashSet::new();
    let mut cache_reclaimable_bytes = 0u64;
    let mut protected_bytes = 0u64;
    let mut large_stale_bytes = 0u64;

    for record in &processed {
        let path_lower = normalize_rel_path(&record.rel_path).to_lowercase();
        let no_clean_rule = matching_rule(&project.rules, ExclusionKind::NoClean, &path_lower);
        let (classification, _) = classify_path_automatically(&record.rel_path);
        let auto_protected = is_auto_protected_work_product(&record.rel_path);
        let is_protected = auto_protected || no_clean_rule.is_some();
        let is_cache_reclaimable = !is_protected
            && matches!(
                classification,
                ArtifactClassification::BuildCache | ArtifactClassification::TempWorkspace
            );
        let protect_reason = if let Some(rule) = no_clean_rule {
            let reason = format!(
                "NoClean rule '{}' matched pattern '{}'",
                rule.id, rule.pattern
            );
            no_clean_items.push(ScanExclusionMatch {
                rel_path: record.rel_path.clone(),
                reason: reason.clone(),
            });
            Some(reason)
        } else if auto_protected {
            Some(format!(
                "auto-protected work product: {}",
                classification.name()
            ))
        } else {
            None
        };

        let bucket_index = classify_bucket_index(breakdown.domain, &record.rel_path);
        let label = breakdown
            .labels
            .get(bucket_index)
            .cloned()
            .unwrap_or_default();

        let unique = match record.physical_id {
            Some(PhysicalObjectId {
                volume_id,
                object_id,
            }) => seen_physical.insert((volume_id, object_id)),
            None => true,
        };
        if unique {
            if is_protected {
                protected_bytes = protected_bytes.saturating_add(record.allocated_bytes);
            }
            if is_cache_reclaimable {
                cache_reclaimable_bytes =
                    cache_reclaimable_bytes.saturating_add(record.allocated_bytes);
                if large_file_threshold_bytes > 0
                    && record.allocated_bytes >= large_file_threshold_bytes
                {
                    large_stale_bytes = large_stale_bytes.saturating_add(record.allocated_bytes);
                }
            }
        }

        classified_items.push(ClassifiedSpaceItem {
            rel_path: record.rel_path.clone(),
            allocated_bytes: record.allocated_bytes,
            logical_bytes: record.logical_bytes,
            bucket_label: label,
            is_protected,
            is_cache_reclaimable,
            protect_reason,
        });
    }

    let partial = cancelled || !scan_complete || !duplicate_report.complete;
    let snapshot = ProjectSpaceSnapshot {
        captured_at_unix_ms: unix_now_ms(),
        total_bytes: total_logical_bytes,
        unique_physical_bytes,
        cleanable_bytes: cache_reclaimable_bytes,
        breakdown: breakdown.clone(),
        top_dir_bytes,
    };

    Ok(FinalWorkspaceScan {
        project_id: project.id.clone(),
        total_logical_bytes,
        unique_physical_bytes,
        cache_reclaimable_bytes,
        protected_bytes,
        large_stale_bytes,
        unverified_entries,
        no_clean_items,
        classified_items,
        duplicate_report,
        breakdown,
        partial,
        cancelled,
        snapshot,
    })
}

// ---------------------------------------------------------------------------
// Single-pass progressive accumulator & 3-stage streaming duplicate finder
// ---------------------------------------------------------------------------

struct ProgressiveSpaceAccumulator {
    scanned_files: usize,
    total_logical_bytes: u64,
    unique_physical_bytes: u64,
    unverified_entries: Vec<String>,
    top_dir_bytes: BTreeMap<String, u64>,
    seen_physical: HashSet<(u64, u64)>,
    domain_scores: [u64; 3],
    domain_bytes: [[u64; 4]; 3],
}

impl ProgressiveSpaceAccumulator {
    fn new() -> Self {
        Self {
            scanned_files: 0,
            total_logical_bytes: 0,
            unique_physical_bytes: 0,
            unverified_entries: Vec::new(),
            top_dir_bytes: BTreeMap::new(),
            seen_physical: HashSet::new(),
            domain_scores: [0; 3],
            domain_bytes: [[0; 4]; 3],
        }
    }

    fn top_dir(rel_path: &str) -> String {
        match rel_path.find('/') {
            Some(idx) => rel_path[..idx].to_string(),
            None => "<root>".to_string(),
        }
    }

    fn add(&mut self, record: &SpaceFileRecord) {
        self.scanned_files += 1;
        let dir_key = Self::top_dir(&record.rel_path);
        if record.unreadable || record.symlink_loop {
            self.unverified_entries.push(record.rel_path.clone());
            self.top_dir_bytes.entry(dir_key).or_insert(0);
            return;
        }

        self.total_logical_bytes = self
            .total_logical_bytes
            .saturating_add(record.logical_bytes);
        let dir_entry = self.top_dir_bytes.entry(dir_key).or_insert(0);
        *dir_entry = dir_entry.saturating_add(record.logical_bytes);

        let normalized = normalize_rel_path(&record.rel_path).to_lowercase();
        let segments: Vec<&str> = normalized
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        let filename = segments.last().copied().unwrap_or("");
        score_record_domains(&segments, filename, &mut self.domain_scores);

        let is_unique = match record.physical_id {
            Some(pid) => self.seen_physical.insert((pid.volume_id, pid.object_id)),
            None => true,
        };
        if is_unique {
            self.unique_physical_bytes = self
                .unique_physical_bytes
                .saturating_add(record.allocated_bytes);
            for (domain_idx, domain) in [
                ProjectDomain::Code,
                ProjectDomain::Creative,
                ProjectDomain::AiData,
            ]
            .into_iter()
            .enumerate()
            {
                let bucket = classify_bucket_index_parts(domain, &segments, filename);
                self.domain_bytes[domain_idx][bucket] =
                    self.domain_bytes[domain_idx][bucket].saturating_add(record.allocated_bytes);
            }
        }
    }

    fn breakdown(&self) -> FourColorBreakdown {
        let domain = select_domain(self.domain_scores);
        let domain_idx = match domain {
            ProjectDomain::Code => 0,
            ProjectDomain::Creative => 1,
            ProjectDomain::AiData => 2,
        };
        FourColorBreakdown {
            domain,
            labels: labels_for_domain(domain),
            bytes: self.domain_bytes[domain_idx],
        }
    }
}

const DUP_SAMPLE_BYTES: usize = 32 * 1024;

struct LengthCheckedReader {
    file: File,
    expected_len: u64,
    total_read: u64,
}

impl Read for LengthCheckedReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.file.read(buf)?;
        if read > 0 {
            self.total_read = self.total_read.saturating_add(read as u64);
            if self.total_read > self.expected_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "length {} after scan, expected {}",
                        self.total_read, self.expected_len
                    ),
                ));
            }
        }
        Ok(read)
    }
}

/// Stage B short fingerprint using BLAKE3. Files `<= 64 KB` are read in full
/// with no length prefix so the result is already the exact full-file revision.
fn short_fingerprint_head_tail(
    path: &Path,
    expected_len: u64,
) -> Result<ContentRevision, String> {
    let mut file = File::open(path).map_err(|err| err.to_string())?;
    let actual_len = file.metadata().map_err(|err| err.to_string())?.len();
    if actual_len != expected_len {
        return Err(format!(
            "length {actual_len} after scan, expected {expected_len}"
        ));
    }

    if expected_len <= (DUP_SAMPLE_BYTES * 2) as u64 {
        let len = expected_len as usize;
        let mut buf = vec![0u8; len];
        if len > 0 {
            file.read_exact(&mut buf)
                .map_err(|err| err.to_string())?;
        }
        return Ok(ContentRevision::of_bytes(&buf));
    }

    let mut head_tail = Vec::with_capacity(8 + DUP_SAMPLE_BYTES * 2);
    head_tail.extend_from_slice(&expected_len.to_le_bytes());

    let mut buf = [0u8; DUP_SAMPLE_BYTES];
    file.read_exact(&mut buf)
        .map_err(|err| err.to_string())?;
    head_tail.extend_from_slice(&buf);

    let tail_start = expected_len - DUP_SAMPLE_BYTES as u64;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|err| err.to_string())?;
    file.read_exact(&mut buf)
        .map_err(|err| err.to_string())?;
    head_tail.extend_from_slice(&buf);

    Ok(ContentRevision::of_bytes(&head_tail))
}

/// Stage C streaming full BLAKE3 revision with exact byte-length drift checks.
fn streaming_full_revision(path: &Path, expected_len: u64) -> Result<ContentRevision, String> {
    let file = File::open(path).map_err(|err| err.to_string())?;
    let actual_len = file.metadata().map_err(|err| err.to_string())?.len();
    if actual_len != expected_len {
        return Err(format!(
            "length {actual_len} after scan, expected {expected_len}"
        ));
    }

    let mut reader = LengthCheckedReader {
        file,
        expected_len,
        total_read: 0,
    };
    let revision = ContentRevision::of_reader(&mut reader).map_err(|err| err.to_string())?;
    if reader.total_read != expected_len {
        return Err(format!(
            "length {} after scan, expected {expected_len}",
            reader.total_read
        ));
    }
    Ok(revision)
}

/// 3-stage streaming duplicate discovery (size bucket -> head/tail 32 KB short
/// fingerprint -> bounded streaming BLAKE3 via
/// `ContentRevision::of_reader_controlled` / `ContentRevision::of_reader`)
/// with zero whole-file
/// `fs::read` allocations. Hardlink aliases sharing a [`PhysicalObjectId`] are
/// hashed once and marked [`DuplicateDisposition::HardlinkAliasNoReclaim`].
fn discover_exact_duplicates_streaming<C>(
    root: &Path,
    records: &[SpaceFileRecord],
    is_cancelled: &mut C,
) -> (DuplicateScanReport, bool)
where
    C: FnMut() -> bool,
{
    let mut unverified: Vec<String> = Vec::new();
    let mut complete = true;
    let mut cancelled = false;

    // Stage A: size bucket (0 disk reads when a size appears once).
    let mut size_buckets: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (idx, rec) in records.iter().enumerate() {
        if rec.unreadable || rec.symlink_loop {
            unverified.push(rec.rel_path.clone());
            complete = false;
            continue;
        }
        if rec.rel_path == "__diffspan_cache_bundle__.tmp"
            || rec.rel_path.ends_with("/__diffspan_cache_bundle__.tmp")
        {
            continue;
        }
        size_buckets.entry(rec.logical_bytes).or_default().push(idx);
    }

    let mut groups: Vec<DuplicateGroup> = Vec::new();
    for (size, members) in size_buckets {
        if members.len() < 2 {
            continue;
        }
        if is_cancelled() {
            cancelled = true;
            complete = false;
            break;
        }

        // Stage B: head 32 KB + tail 32 KB short fingerprint (1 read per unique physical id).
        let mut short_buckets: BTreeMap<ContentRevision, Vec<usize>> = BTreeMap::new();
        let mut short_phys_cache: HashMap<(u64, u64), ContentRevision> = HashMap::new();
        for &idx in &members {
            if is_cancelled() {
                cancelled = true;
                complete = false;
                break;
            }
            let rec = &records[idx];
            if let Some(pid) = rec.physical_id {
                if let Some(cached) = short_phys_cache.get(&(pid.volume_id, pid.object_id)) {
                    short_buckets.entry(cached.clone()).or_default().push(idx);
                    continue;
                }
            }
            match short_fingerprint_head_tail(&root.join(&rec.rel_path), size) {
                Ok(fp) => {
                    if let Some(pid) = rec.physical_id {
                        short_phys_cache.insert((pid.volume_id, pid.object_id), fp.clone());
                    }
                    short_buckets.entry(fp).or_default().push(idx);
                }
                Err(msg) => {
                    unverified.push(format!("{}: {msg}", rec.rel_path));
                    complete = false;
                }
            }
        }
        if cancelled {
            break;
        }

        // Stage C: bounded streaming BLAKE3 via
        // `ContentRevision::of_reader_controlled` / `ContentRevision::of_reader`
        // (skipped for files <= 64 KB where Stage B already covered 100% of bytes).
        let fully_hashed_in_stage_b = size <= (DUP_SAMPLE_BYTES * 2) as u64;
        for (short_fp, short_members) in short_buckets {
            if short_members.len() < 2 {
                continue;
            }
            if is_cancelled() {
                cancelled = true;
                complete = false;
                break;
            }

            let full_buckets: BTreeMap<ContentRevision, Vec<usize>> = if fully_hashed_in_stage_b {
                let mut map = BTreeMap::new();
                map.insert(short_fp, short_members);
                map
            } else {
                let mut map: BTreeMap<ContentRevision, Vec<usize>> = BTreeMap::new();
                let mut full_phys_cache: HashMap<(u64, u64), ContentRevision> = HashMap::new();
                for &idx in &short_members {
                    if is_cancelled() {
                        cancelled = true;
                        complete = false;
                        break;
                    }
                    let rec = &records[idx];
                    if let Some(pid) = rec.physical_id {
                        if let Some(cached) = full_phys_cache.get(&(pid.volume_id, pid.object_id))
                        {
                            map.entry(cached.clone()).or_default().push(idx);
                            continue;
                        }
                    }
                    match streaming_full_revision(&root.join(&rec.rel_path), size) {
                        Ok(revision) => {
                            if let Some(pid) = rec.physical_id {
                                full_phys_cache
                                    .insert((pid.volume_id, pid.object_id), revision.clone());
                            }
                            map.entry(revision).or_default().push(idx);
                        }
                        Err(msg) => {
                            unverified.push(format!("{}: {msg}", rec.rel_path));
                            complete = false;
                        }
                    }
                }
                if cancelled {
                    break;
                }
                map
            };

            for (content_revision, cluster) in full_buckets {
                if cluster.len() < 2 {
                    continue;
                }
                let retained = cluster[0];
                let mut seen_ids: HashSet<(u64, u64)> = HashSet::new();
                let mut reclaimable_allocated = 0u64;
                let mut member_list = vec![(
                    records[retained].rel_path.clone(),
                    DuplicateDisposition::LastRetainedOriginal,
                )];
                if let Some(pid) = records[retained].physical_id {
                    seen_ids.insert((pid.volume_id, pid.object_id));
                }
                for &m in &cluster[1..] {
                    let rec = &records[m];
                    match rec.physical_id {
                        Some(pid) => {
                            let key = (pid.volume_id, pid.object_id);
                            if seen_ids.contains(&key) {
                                member_list.push((
                                    rec.rel_path.clone(),
                                    DuplicateDisposition::HardlinkAliasNoReclaim,
                                ));
                            } else {
                                seen_ids.insert(key);
                                reclaimable_allocated = reclaimable_allocated
                                    .saturating_add(rec.allocated_bytes.min(rec.logical_bytes));
                                member_list.push((
                                    rec.rel_path.clone(),
                                    DuplicateDisposition::ByteVerifiedDuplicateReclaimable,
                                ));
                            }
                        }
                        None => {
                            reclaimable_allocated = reclaimable_allocated
                                .saturating_add(rec.allocated_bytes.min(rec.logical_bytes));
                            member_list.push((
                                rec.rel_path.clone(),
                                DuplicateDisposition::ByteVerifiedDuplicateReclaimable,
                            ));
                        }
                    }
                }
                groups.push(DuplicateGroup {
                    size_bytes: size,
                    content_revision,
                    retained_original: records[retained].rel_path.clone(),
                    members: member_list,
                    reclaimable_min_bytes: reclaimable_allocated,
                    reclaimable_max_bytes: reclaimable_allocated,
                });
            }
        }
        if cancelled {
            break;
        }
    }

    if cancelled {
        groups.clear();
        complete = false;
    }

    (
        DuplicateScanReport {
            groups,
            unverified_or_drifted: unverified,
            complete,
        },
        cancelled,
    )
}
