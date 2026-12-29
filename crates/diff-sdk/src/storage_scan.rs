//! Read-only storage scan and cleanup preview facade.
//!
//! This module composes the SDK's existing read-only scanners
//! ([`crate::space_dups`], [`crate::work_product_guard`],
//! [`crate::desktop_organizer_flows`], and [`crate::app_residual`]) into one
//! compact, structured, embeddable report for agents and CLI users.
//!
//! Runtime behavior is strictly read-only: no user file, directory, Git
//! index, or Git ref is created, modified, quarantined, or deleted. Secret,
//! credential, configuration, and chat/session files are classified from
//! their paths alone and are never opened for content inspection or
//! duplicate hashing. Git worktree inspection uses read-only commands with
//! `--no-optional-locks`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::app_residual::{
    scan_app_residuals_readonly, PlatformLayout, ResidualRiskTier, ResidualScanConfig,
    TargetPlatform,
};
use crate::space_dups::{
    compute_space_tree, discover_exact_duplicates_streaming, scan_real_directory_for_workspace,
    SpaceFileRecord, DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
};
use crate::work_product_guard::{
    is_agent_junk_dir_pair, is_agent_junk_dir_segment, is_organizer_protected_work_product,
    matching_agent_junk_pattern_or_pair,
};

/// Schema identifier emitted in [`StorageScanReport::schema_version`].
pub const STORAGE_SCAN_SCHEMA_VERSION: &str = "diffspan.storage_scan.v1";

/// Maximum number of top-level directory entries kept in the compact report.
pub const MAX_DIRECTORY_BREAKDOWN_ITEMS: usize = 20;

/// Maximum number of duplicate groups kept in the compact report.
pub const MAX_DUPLICATE_GROUPS: usize = 20;

/// Maximum number of residual preview candidates kept in the compact report.
pub const MAX_RESIDUAL_CANDIDATES: usize = 50;

/// Conservative storage classification bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageBucket {
    /// Known regenerable cache, build output, dependency, or agent cache.
    Clearable,
    /// Protected auth, credential, configuration, or Git metadata.
    Keep,
    /// Chat, session, conversation, or transcript history.
    History,
    /// Project source, documents, or protected work products.
    Work,
    /// Unrecognized content that needs human review.
    Unknown,
}

impl StorageBucket {
    /// Stable snake-case bucket label.
    pub const fn as_str(self) -> &'static str {
        match self {
            StorageBucket::Clearable => "clearable",
            StorageBucket::Keep => "keep",
            StorageBucket::History => "history",
            StorageBucket::Work => "work",
            StorageBucket::Unknown => "unknown",
        }
    }
}

/// File count and byte total for one bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BucketTotals {
    /// Number of files classified into the bucket.
    pub count: usize,
    /// Logical byte total for those files.
    pub bytes: u64,
}

/// Grouped totals across the five conservative storage buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BucketSummary {
    /// Known regenerable cache/build/dependency bytes.
    pub clearable: BucketTotals,
    /// Protected auth/config/credential/Git metadata bytes.
    pub keep: BucketTotals,
    /// Protected chat/session history bytes.
    pub history: BucketTotals,
    /// Project/source/protected work-product bytes.
    pub work: BucketTotals,
    /// Unrecognized bytes that need review.
    pub unknown: BucketTotals,
}

impl BucketSummary {
    fn add(&mut self, bucket: StorageBucket, bytes: u64) {
        let slot = match bucket {
            StorageBucket::Clearable => &mut self.clearable,
            StorageBucket::Keep => &mut self.keep,
            StorageBucket::History => &mut self.history,
            StorageBucket::Work => &mut self.work,
            StorageBucket::Unknown => &mut self.unknown,
        };
        slot.count = slot.count.saturating_add(1);
        slot.bytes = slot.bytes.saturating_add(bytes);
    }
}

/// Configuration for one read-only storage scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageScanConfig {
    /// Directory to scan (defaults to `.` via [`Default`]).
    pub root: PathBuf,
    /// Include the optional read-only application residual preview.
    pub include_residuals: bool,
    /// Include recognized agent directory and cache findings.
    pub include_agent_dirs: bool,
    /// Include linked Git worktree safety findings.
    pub include_worktrees: bool,
    /// Redact host paths from report fields while keeping relative paths.
    pub redact_paths: bool,
    /// Optional explicit residual platform layout. When omitted, a layout
    /// scoped to the scanned root is derived so no host home directory is
    /// read implicitly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_layout: Option<PlatformLayout>,
}

impl Default for StorageScanConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            include_residuals: false,
            include_agent_dirs: true,
            include_worktrees: true,
            redact_paths: false,
            residual_layout: None,
        }
    }
}

impl StorageScanConfig {
    /// Build a default read-only storage scan configuration for `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            ..Self::default()
        }
    }

    /// Enable or disable the optional read-only app residual preview.
    pub fn with_residuals(mut self, include: bool) -> Self {
        self.include_residuals = include;
        self
    }

    /// Enable or disable host-path redaction in the report.
    pub fn with_redact_paths(mut self, redact: bool) -> Self {
        self.redact_paths = redact;
        self
    }

    /// Supply an explicit platform layout for the residual preview.
    pub fn with_residual_layout(mut self, layout: PlatformLayout) -> Self {
        self.residual_layout = Some(layout);
        self
    }
}

/// One top-level directory entry in the compact space breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryBreakdownItem {
    /// Top-level relative directory label (`<root>` for files at the root).
    pub path: String,
    /// Logical bytes in this top-level directory.
    pub bytes: u64,
    /// Number of regular files in this top-level directory.
    pub file_count: usize,
}

/// One bucketed agent/cache/protected finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDirFinding {
    /// Relative path of the finding (or grouped directory).
    pub path: String,
    /// Conservative bucket.
    pub bucket: StorageBucket,
    /// Logical bytes attributed to the finding.
    pub bytes: u64,
    /// Number of files attributed to the finding.
    pub file_count: usize,
    /// Human-readable classification reason.
    pub reason: String,
}

/// Safety state of one detected Git worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeFinding {
    /// Worktree path, relative to the scanned root or redacted when requested.
    pub path: String,
    /// Logical size in bytes of the worktree working tree (excluding `.git`).
    pub size_bytes: u64,
    /// Checked-out branch name, or `detached`/`unknown`.
    pub branch: String,
    /// Whether this is the main worktree rather than a linked worktree.
    pub is_main: bool,
    /// Whether the worktree working tree is clean.
    pub clean: bool,
    /// Whether the working-tree status could be determined.
    pub status_known: bool,
    /// Whether the worktree has uncommitted changes.
    pub dirty: bool,
    /// Number of porcelain status entries (staged, unstaged, untracked).
    pub uncommitted_count: usize,
    /// Number of commits not reachable from the upstream, main ref, or remotes.
    pub unpushed_commits: u64,
    /// Whether the unpushed commit count could be verified.
    #[serde(default)]
    pub unpushed_known: bool,
    /// Whether the worktree HEAD is merged into the main worktree HEAD.
    pub merged: bool,
    /// Whether removing this linked worktree is considered safe.
    pub safe_to_remove: bool,
    /// Clear explanation of the safety decision.
    pub reason: String,
}

/// One compact duplicate group preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroupPreview {
    /// Retained original path.
    pub retained_path: String,
    /// Size of each member in bytes.
    pub size_bytes: u64,
    /// All duplicate member paths, retained first.
    pub member_paths: Vec<String>,
    /// Conservatively reclaimable bytes for this group.
    pub reclaimable_bytes: u64,
}

/// Compact duplicate summary that excludes Git internal metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DuplicateSummary {
    /// Total verified duplicate groups found.
    pub group_count: usize,
    /// Total candidate member paths across all groups.
    pub candidate_file_count: usize,
    /// Conservatively reclaimable duplicate bytes.
    pub reclaimable_bytes: u64,
    /// Whether duplicate verification completed cleanly.
    pub complete: bool,
    /// Bounded, size-ordered duplicate group previews.
    pub groups: Vec<DuplicateGroupPreview>,
}

/// One compact residual preview candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualPreviewCandidate {
    /// Redacted logical display path.
    pub display_path: String,
    /// Path relative to the residual layout container.
    pub container_rel_path: String,
    /// Best-effort owning application hint.
    pub app_hint: String,
    /// Residual risk tier.
    pub risk_tier: ResidualRiskTier,
    /// Whether the residual engine says this candidate may be preselected.
    pub preselected: bool,
    /// Logical bytes in the candidate directory.
    pub bytes: u64,
    /// Number of sensitive credential/database files found.
    pub sensitive_data_count: usize,
    /// Protection/classification reasons.
    pub reasons: Vec<String>,
}

/// Optional compact app residual preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualPreviewSummary {
    /// Residual report schema version.
    pub schema_version: String,
    /// Simulated or detected platform convention.
    pub platform: TargetPlatform,
    /// Number of residual candidates discovered.
    pub candidate_count: usize,
    /// Total safe app cache bytes.
    pub safe_cache_bytes: u64,
    /// Total orphan residual bytes.
    pub orphan_residual_bytes: u64,
    /// Count of protected or active candidates.
    pub protected_or_active_count: usize,
    /// Whether all host paths were redacted by the residual engine.
    pub host_paths_redacted: bool,
    /// Bounded candidate previews.
    pub candidates: Vec<ResidualPreviewCandidate>,
}

/// Complete one-call read-only storage scan and cleanup preview report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageScanReport {
    /// Report schema version.
    pub schema_version: String,
    /// Scanned root path, or `<ROOT>` when path redaction is enabled.
    pub root: String,
    /// Always `true`: the scan never modifies user files.
    pub read_only: bool,
    /// Whether host paths were redacted in this report.
    pub redact_paths: bool,
    /// Total logical bytes scanned.
    pub total_scanned_bytes: u64,
    /// Conservative estimate of safely reclaimable bytes.
    pub estimated_reclaimable_bytes: u64,
    /// Grouped counts and bytes across the five buckets.
    pub buckets: BucketSummary,
    /// One-line actionable recommendation.
    pub concise_next_step: String,
    /// Compact top-level directory breakdown, sorted by size.
    pub directory_breakdown: Vec<DirectoryBreakdownItem>,
    /// Bucketed agent/junk/protected findings.
    pub agent_findings: Vec<AgentDirFinding>,
    /// Linked Git worktree findings with safety state.
    pub worktrees: Vec<WorktreeFinding>,
    /// Duplicate summary excluding `.git/` internals.
    pub duplicate_summary: DuplicateSummary,
    /// Optional app residual preview when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_preview: Option<ResidualPreviewSummary>,
    /// Number of candidate targets skipped because they resolved outside the scanned root.
    #[serde(default)]
    pub skipped_out_of_scope: u64,
    /// Whether worktree discovery and inspection completed within budget.
    #[serde(default)]
    pub worktrees_complete: bool,
}

impl StorageScanReport {
    /// Render a compact human-readable text conclusion.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Storage scan (read-only): {}", self.root);
        let _ = writeln!(out, "Total scanned bytes: {}", self.total_scanned_bytes);
        let _ = writeln!(
            out,
            "Estimated reclaimable bytes: {}",
            self.estimated_reclaimable_bytes
        );
        let _ = writeln!(
            out,
            "Buckets: clearable={} ({} files), keep={} ({} files), history={} ({} files), work={} ({} files), unknown={} ({} files)",
            self.buckets.clearable.bytes,
            self.buckets.clearable.count,
            self.buckets.keep.bytes,
            self.buckets.keep.count,
            self.buckets.history.bytes,
            self.buckets.history.count,
            self.buckets.work.bytes,
            self.buckets.work.count,
            self.buckets.unknown.bytes,
            self.buckets.unknown.count
        );
        let _ = writeln!(out, "Next step: {}", self.concise_next_step);
        if !self.directory_breakdown.is_empty() {
            let _ = writeln!(out, "Top directories:");
            for item in &self.directory_breakdown {
                let _ = writeln!(
                    out,
                    "  - {}: {} bytes ({} files)",
                    item.path, item.bytes, item.file_count
                );
            }
        }
        if !self.agent_findings.is_empty() {
            let _ = writeln!(out, "Agent directory findings:");
            for item in &self.agent_findings {
                let _ = writeln!(
                    out,
                    "  - {} [{}]: {} bytes ({} files) - {}",
                    item.path,
                    item.bucket.as_str(),
                    item.bytes,
                    item.file_count,
                    item.reason
                );
            }
        }
        if !self.worktrees.is_empty() {
            let _ = writeln!(out, "Git worktrees:");
            for item in &self.worktrees {
                let _ = writeln!(
                    out,
                    "  - {} [{}] branch={} size={} clean={} dirty={} uncommitted={} unpushed={} merged={} safe_to_remove={} - {}",
                    item.path,
                    if item.is_main { "main" } else { "linked" },
                    item.branch,
                    item.size_bytes,
                    item.clean,
                    item.dirty,
                    item.uncommitted_count,
                    item.unpushed_commits,
                    item.merged,
                    item.safe_to_remove,
                    item.reason
                );
            }
        }
        let _ = writeln!(
            out,
            "Duplicates: groups={} candidates={} reclaimable_bytes={} complete={}",
            self.duplicate_summary.group_count,
            self.duplicate_summary.candidate_file_count,
            self.duplicate_summary.reclaimable_bytes,
            self.duplicate_summary.complete
        );
        if let Some(residual) = &self.residual_preview {
            let _ = writeln!(
                out,
                "Residual preview: platform={:?} candidates={} safe_cache_bytes={} orphan_bytes={} protected_or_active={} host_paths_redacted={}",
                residual.platform,
                residual.candidate_count,
                residual.safe_cache_bytes,
                residual.orphan_residual_bytes,
                residual.protected_or_active_count,
                residual.host_paths_redacted
            );
            for item in &residual.candidates {
                let _ = writeln!(
                    out,
                    "  - {} [{:?}] bytes={} preselected={}",
                    item.display_path, item.risk_tier, item.bytes, item.preselected
                );
            }
        }
        out
    }

    /// Render a compact Markdown conclusion that shares the text layout.
    pub fn render_markdown(&self) -> String {
        let mut out = String::from("# Storage scan (read-only)\n\n");
        out.push_str("```text\n");
        out.push_str(&self.render_text());
        out.push_str("```\n");
        out
    }
}

/// Scan `config.root` strictly read-only and return a compact structured
/// conclusion with conservative bucket totals, agent directory findings,
/// linked Git worktree safety state, duplicate summary (excluding `.git/`),
/// and an optional app residual preview.
///
/// # Errors
///
/// Returns an error when `config.root` is missing, not a directory, or when
/// residual preview scanning itself fails.
pub fn scan_storage_readonly(config: &StorageScanConfig) -> Result<StorageScanReport, String> {
    let root = &config.root;
    if !root.exists() {
        return Err(format!(
            "storage scan root does not exist: {}",
            root.display()
        ));
    }
    if !root.is_dir() {
        return Err(format!(
            "storage scan root is not a directory: {}",
            root.display()
        ));
    }

    let (records, scan_complete) = scan_real_directory_for_workspace(root);
    let tree = compute_space_tree(&records);

    // First pass: classify every record conservatively and identify every
    // candidate clearable directory group.
    let initial_classifications: Vec<(StorageBucket, String)> = records
        .iter()
        .map(|record| {
            let (bucket, reason) = classify_rel_path(&record.rel_path);
            (bucket, reason.to_string())
        })
        .collect();
    let mut clearable_groups: BTreeSet<String> = BTreeSet::new();
    for (record, (bucket, _)) in records.iter().zip(&initial_classifications) {
        if *bucket == StorageBucket::Clearable {
            if let Some(group_path) = finding_group_for(&record.rel_path, *bucket) {
                clearable_groups.insert(group_path);
            }
        }
    }

    // Any clearable group that also contains protected or protected-by-policy
    // content is locked as a mixed directory so the whole directory stays out
    // of the clearable bucket and cleanup suggestions.
    let mut locked_mixed_dirs: BTreeMap<String, StorageBucket> = BTreeMap::new();
    for group_path in &clearable_groups {
        let mut must_lock = false;
        let mut has_keep_member = false;
        for (record, (bucket, _)) in records.iter().zip(&initial_classifications) {
            if !rel_path_in_dir(&record.rel_path, group_path) {
                continue;
            }
            if *bucket == StorageBucket::Keep {
                has_keep_member = true;
            }
            if *bucket != StorageBucket::Clearable
                || is_organizer_protected_work_product(&record.rel_path)
                || is_hard_protected_rel_path(&record.rel_path)
                || is_chat_or_session_rel_path(&record.rel_path)
                || record.unreadable
                || record.symlink_loop
            {
                must_lock = true;
            }
        }
        let audit = crate::work_product_guard::audit_candidate_directory_cleanup(
            root,
            &root.join(group_path),
            &crate::work_product_guard::KeepRuleSet::default(),
        );
        if audit.protected_file_count > 0
            || audit.symlink_or_reparse_count > 0
            || !audit.traversal_complete
        {
            must_lock = true;
        }
        if must_lock {
            let locked_bucket = if has_keep_member {
                StorageBucket::Keep
            } else {
                StorageBucket::Work
            };
            locked_mixed_dirs.insert(group_path.clone(), locked_bucket);
        }
    }

    let mut buckets = BucketSummary::default();
    let mut finding_groups: BTreeMap<(String, StorageBucket), FindingAgg> = BTreeMap::new();

    // Second pass: every record inside a locked mixed directory is kept out
    // of the clearable bucket and reported as one protected directory finding.
    for (record, (initial_bucket, initial_reason)) in records.iter().zip(&initial_classifications) {
        let initial_bucket = *initial_bucket;
        if let Some((locked_dir, locked_bucket)) =
            locked_dir_for_path(&locked_mixed_dirs, &record.rel_path)
        {
            let effective_bucket = if initial_bucket == StorageBucket::Clearable {
                locked_bucket
            } else {
                initial_bucket
            };
            buckets.add(effective_bucket, record.logical_bytes);
            if config.include_agent_dirs {
                let key = (locked_dir, locked_bucket);
                let agg = finding_groups.entry(key).or_insert_with(|| FindingAgg {
                    bytes: 0,
                    file_count: 0,
                    reason: "mixed directory locked due to protected content".to_string(),
                });
                agg.bytes = agg.bytes.saturating_add(record.logical_bytes);
                agg.file_count = agg.file_count.saturating_add(1);
            }
            continue;
        }
        let effective_bucket = if initial_bucket == StorageBucket::Clearable
            && finding_group_for(&record.rel_path, StorageBucket::Clearable).is_none()
        {
            StorageBucket::Unknown
        } else {
            initial_bucket
        };
        buckets.add(effective_bucket, record.logical_bytes);
        if config.include_agent_dirs {
            if let Some(group_path) = finding_group_for(&record.rel_path, effective_bucket) {
                let key = (group_path, initial_bucket);
                let agg = finding_groups.entry(key).or_insert_with(|| FindingAgg {
                    bytes: 0,
                    file_count: 0,
                    reason: initial_reason.clone(),
                });
                agg.bytes = agg.bytes.saturating_add(record.logical_bytes);
                agg.file_count = agg.file_count.saturating_add(1);
            }
        }
    }

    let mut agent_findings: Vec<AgentDirFinding> = finding_groups
        .into_iter()
        .map(|((path, bucket), agg)| AgentDirFinding {
            path,
            bucket,
            bytes: agg.bytes,
            file_count: agg.file_count,
            reason: agg.reason,
        })
        .collect();
    agent_findings.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.bucket.cmp(&b.bucket)));

    // Top-level breakdown sorted by logical bytes descending and bounded.
    let mut file_counts: BTreeMap<String, usize> = BTreeMap::new();
    for record in &records {
        let dir = top_dir_label(&record.rel_path);
        *file_counts.entry(dir).or_insert(0) += 1;
    }
    let mut directory_breakdown: Vec<DirectoryBreakdownItem> = tree
        .dirs
        .iter()
        .map(|dir| DirectoryBreakdownItem {
            path: dir.dir_path.clone(),
            bytes: dir.logical_bytes,
            file_count: file_counts.get(&dir.dir_path).copied().unwrap_or(0),
        })
        .collect();
    directory_breakdown.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    directory_breakdown.truncate(MAX_DIRECTORY_BREAKDOWN_ITEMS);

    // Duplicate scan: never include `.git` internals, secrets/configs, or
    // chat/session history in the records whose bytes get read. Use bounded
    // streaming comparison and skip cloud placeholders, symlinks/reparse
    // points, missing files, and unreadable records without opening them.
    let mut dup_skipped_unverified = false;
    let mut duplicate_records: Vec<SpaceFileRecord> = Vec::new();
    for rec in &records {
        if !duplicate_eligible(&rec.rel_path) {
            continue;
        }
        if rec.unreadable || rec.symlink_loop {
            dup_skipped_unverified = true;
            continue;
        }
        let meta = match fs::symlink_metadata(root.join(&rec.rel_path)) {
            Ok(meta) => meta,
            Err(_) => {
                dup_skipped_unverified = true;
                continue;
            }
        };
        if diff_local::is_cloud_placeholder(&meta)
            || is_symlink_or_reparse(&meta)
            || !meta.is_file()
        {
            dup_skipped_unverified = true;
            continue;
        }
        if locked_dir_for_path(&locked_mixed_dirs, &rec.rel_path).is_some() {
            continue;
        }
        duplicate_records.push(rec.clone());
    }
    let duplicate_report = discover_exact_duplicates_streaming(
        root,
        &duplicate_records,
        DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
    );
    let mut duplicate_groups: Vec<DuplicateGroupPreview> = duplicate_report
        .groups
        .iter()
        .map(|group| DuplicateGroupPreview {
            retained_path: group.retained_original.clone(),
            size_bytes: group.size_bytes,
            member_paths: group.members.iter().map(|(path, _)| path.clone()).collect(),
            reclaimable_bytes: group.reclaimable_min_bytes,
        })
        .collect();
    duplicate_groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| a.retained_path.cmp(&b.retained_path))
    });
    let duplicate_candidate_count: usize = duplicate_report
        .groups
        .iter()
        .map(|group| group.members.len())
        .sum();
    let duplicate_reclaimable_total: u64 = duplicate_report
        .groups
        .iter()
        .map(|group| group.reclaimable_min_bytes)
        .sum();
    duplicate_groups.truncate(MAX_DUPLICATE_GROUPS);
    let duplicate_summary = DuplicateSummary {
        group_count: duplicate_report.groups.len(),
        candidate_file_count: duplicate_candidate_count,
        reclaimable_bytes: duplicate_reclaimable_total,
        complete: scan_complete && !dup_skipped_unverified && duplicate_report.complete,
        groups: duplicate_groups,
    };

    let (worktrees, skipped_out_of_scope, worktrees_complete) = if config.include_worktrees {
        detect_worktrees(root, config.redact_paths)
    } else {
        (Vec::new(), 0, true)
    };

    let residual_preview = if config.include_residuals {
        Some(build_residual_preview(config)?)
    } else {
        None
    };

    let mut estimated_reclaimable_bytes = buckets.clearable.bytes;
    // Add reclaimable duplicate bytes that are not already in the clearable
    // bucket so the estimate never double-counts cache files.
    for group in &duplicate_report.groups {
        let mut total_reclaimable: u64 = 0;
        let mut non_clearable_reclaimable: u64 = 0;
        for (path, disposition) in &group.members {
            if *disposition
                == crate::space_dups::DuplicateDisposition::ByteVerifiedDuplicateReclaimable
            {
                total_reclaimable += 1;
                let (bucket, _) = classify_rel_path(path);
                let locked = locked_dir_for_path(&locked_mixed_dirs, path).is_some();
                if bucket != StorageBucket::Clearable || locked {
                    non_clearable_reclaimable += 1;
                }
            }
        }
        if total_reclaimable > 0 && non_clearable_reclaimable > 0 {
            let group_add = if non_clearable_reclaimable == total_reclaimable {
                group.reclaimable_min_bytes
            } else {
                (group
                    .reclaimable_min_bytes
                    .saturating_mul(non_clearable_reclaimable))
                    / total_reclaimable
            };
            estimated_reclaimable_bytes = estimated_reclaimable_bytes.saturating_add(group_add);
        }
    }

    let root_display = if config.redact_paths {
        "<ROOT>".to_string()
    } else {
        root.display().to_string()
    };
    let concise_next_step = if estimated_reclaimable_bytes > 0 {
        "Preview cleanup of the clearable caches and duplicate copies first; auth, config, and session history stay protected.".to_string()
    } else if worktrees.iter().any(|wt| wt.safe_to_remove) {
        "No clearable cache bytes found; review the clean, merged linked worktree for safe removal."
            .to_string()
    } else {
        "No safe reclaimable space found; review unknown findings and dirty or unmerged worktrees before any cleanup.".to_string()
    };

    Ok(StorageScanReport {
        schema_version: STORAGE_SCAN_SCHEMA_VERSION.to_string(),
        root: root_display,
        read_only: true,
        redact_paths: config.redact_paths,
        total_scanned_bytes: tree.total_logical_bytes,
        estimated_reclaimable_bytes,
        buckets,
        concise_next_step,
        directory_breakdown,
        agent_findings,
        worktrees,
        duplicate_summary,
        residual_preview,
        skipped_out_of_scope,
        worktrees_complete,
    })
}

/// Alias for [`scan_storage_readonly`] kept for embedders and MCP adapters
/// that call the read-only storage scan facade by its short name.
///
/// # Errors
///
/// Returns an error when `config.root` is missing, not a directory, or when
/// residual preview scanning itself fails.
pub fn scan_storage(config: &StorageScanConfig) -> Result<StorageScanReport, String> {
    scan_storage_readonly(config)
}

/// Build a platform layout scoped to `root`, only including conventional
/// cache/app-data subdirectories that already exist below `root`.
///
/// This keeps residual previews safe for synthetic fixtures and never reads
/// the real host home directory unless the caller supplies an explicit
/// [`PlatformLayout`] through [`StorageScanConfig::residual_layout`].
pub fn root_scoped_residual_layout(root: &Path) -> PlatformLayout {
    let platform = if cfg!(target_os = "windows") {
        TargetPlatform::Windows
    } else if cfg!(target_os = "macos") {
        TargetPlatform::MacOs
    } else {
        TargetPlatform::Linux
    };
    let base = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let home = base.clone();
    let mut app_data_roots = Vec::new();
    let mut cache_roots = Vec::new();
    let mut temp_roots = Vec::new();
    let push_existing = |target: &mut Vec<PathBuf>, path: PathBuf| {
        if path.is_dir() {
            target.push(path);
        }
    };
    for path in [
        base.join("AppData").join("Roaming"),
        base.join("AppData").join("Local"),
        base.join("Library").join("Application Support"),
        base.join(".local").join("share"),
        base.join(".config"),
    ] {
        push_existing(&mut app_data_roots, path);
    }
    for path in [
        base.join("AppData").join("Local").join("Temp"),
        base.join("Library").join("Caches"),
        base.join(".cache"),
    ] {
        push_existing(&mut cache_roots, path);
    }
    for path in [base.join("tmp"), base.join("Temp")] {
        push_existing(&mut temp_roots, path);
    }
    PlatformLayout {
        platform,
        container_root: base,
        home_dir: home,
        app_data_roots,
        cache_roots,
        temp_roots,
        installed_app_roots: Vec::new(),
        explicit_installed_apps: Vec::new(),
        active_running_apps: Vec::new(),
    }
}

fn build_residual_preview(config: &StorageScanConfig) -> Result<ResidualPreviewSummary, String> {
    let layout = match &config.residual_layout {
        Some(layout) => layout.clone(),
        None => root_scoped_residual_layout(&config.root),
    };
    let residual_config = ResidualScanConfig {
        layout,
        keep_rules: Default::default(),
        include_active_and_protected: true,
        extra_candidate_dirs: Vec::new(),
    };
    let report = scan_app_residuals_readonly(&residual_config)?;
    let mut candidates: Vec<ResidualPreviewCandidate> = report
        .candidates
        .iter()
        .map(|candidate| ResidualPreviewCandidate {
            display_path: candidate.display_path.clone(),
            container_rel_path: candidate.container_rel_path.clone(),
            app_hint: candidate.app_hint.clone(),
            risk_tier: candidate.risk_tier,
            preselected: candidate.preselected,
            bytes: candidate.audit.total_logical_bytes,
            sensitive_data_count: candidate.sensitive_data_count,
            reasons: candidate.reasons.clone(),
        })
        .collect();
    candidates.truncate(MAX_RESIDUAL_CANDIDATES);
    Ok(ResidualPreviewSummary {
        schema_version: report.schema_version,
        platform: report.platform,
        candidate_count: report.candidates.len(),
        safe_cache_bytes: report.safe_cache_bytes,
        orphan_residual_bytes: report.orphan_residual_bytes,
        protected_or_active_count: report.protected_or_active_count,
        host_paths_redacted: report.host_paths_redacted,
        candidates,
    })
}

struct FindingAgg {
    bytes: u64,
    file_count: usize,
    reason: String,
}

fn top_dir_label(rel_path: &str) -> String {
    match rel_path.find('/') {
        Some(idx) => rel_path[..idx].to_string(),
        None => "<root>".to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentRoot {
    Codex,
    Claude,
    Npm,
}

fn lowercase_segments(rel_path: &str) -> Vec<String> {
    rel_path
        .replace('\\', "/")
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .map(|segment| segment.to_ascii_lowercase())
        .collect()
}

fn agent_root_for(segments: &[String]) -> Option<(AgentRoot, usize)> {
    for (idx, segment) in segments.iter().enumerate() {
        if segment == ".codex" {
            return Some((AgentRoot::Codex, idx));
        }
        if segment == ".claude" {
            return Some((AgentRoot::Claude, idx));
        }
        if segment == ".npm"
            && segments
                .get(idx + 1)
                .is_some_and(|next| matches!(next.as_str(), "_cacache" | "_npx" | "_logs"))
        {
            return Some((AgentRoot::Npm, idx));
        }
    }
    None
}

fn is_git_internal_rel_path(rel_path: &str) -> bool {
    lowercase_segments(rel_path)
        .iter()
        .any(|segment| segment == ".git")
}

fn is_hard_protected_rel_path(rel_path: &str) -> bool {
    let segments = lowercase_segments(rel_path);
    let Some(filename) = segments.last().map(String::as_str) else {
        return false;
    };
    if filename == ".env" || filename.ends_with(".env") || filename.starts_with(".env.") {
        return true;
    }
    if matches!(
        filename,
        "auth.json"
            | "credentials"
            | "credentials.json"
            | "credentials.toml"
            | "credentials.yaml"
            | "credentials.yml"
            | "secrets.json"
            | "secrets.toml"
            | "secrets.yaml"
            | "secrets.yml"
            | "settings.json"
            | "settings.local.json"
            | "config.toml"
            | "config.json"
            | "config.yaml"
            | "config.yml"
            | "preferences.json"
            | ".netrc"
            | ".npmrc"
            | ".pypirc"
            | ".gitconfig"
            | "id_rsa"
            | "id_ed25519"
            | "known_hosts"
            | "authorized_keys"
    ) {
        return true;
    }
    if filename.starts_with("auth.")
        || filename.starts_with("config.")
        || filename.starts_with("settings.")
    {
        return true;
    }
    if filename.contains("credential")
        || filename.contains("secret")
        || filename.contains("token")
        || filename.contains("apikey")
        || filename.contains("api_key")
    {
        return true;
    }
    if filename.ends_with(".key")
        || filename.ends_with(".pem")
        || filename.ends_with(".p12")
        || filename.ends_with(".pfx")
        || filename.ends_with(".kdbx")
    {
        return true;
    }
    for segment in &segments[..segments.len().saturating_sub(1)] {
        if matches!(
            segment.as_str(),
            ".ssh"
                | ".aws"
                | ".gnupg"
                | ".kube"
                | ".docker"
                | ".password-store"
                | ".keychain"
                | "secrets"
                | "credentials"
        ) {
            return true;
        }
    }
    false
}

fn is_chat_or_session_rel_path(rel_path: &str) -> bool {
    let segments = lowercase_segments(rel_path);
    let Some(filename) = segments.last().map(String::as_str) else {
        return false;
    };
    if matches!(
        filename,
        "history.jsonl" | "sessions.json" | "session.json" | "conversations.json"
    ) || filename.starts_with("history.")
        || filename.starts_with("session-")
        || filename.starts_with("session_")
        || filename.starts_with("conversation")
        || filename.starts_with("transcript")
        || (filename.starts_with("rollout-") && filename.ends_with(".jsonl"))
    {
        return true;
    }
    if let Some((root, idx)) = agent_root_for(&segments) {
        if idx + 1 < segments.len().saturating_sub(1) {
            let dir = segments[idx + 1].as_str();
            match root {
                AgentRoot::Codex => {
                    if matches!(
                        dir,
                        "sessions" | "history" | "archived_sessions" | "logs" | "log"
                    ) {
                        return true;
                    }
                }
                AgentRoot::Claude => {
                    if matches!(
                        dir,
                        "projects" | "history" | "conversations" | "debug" | "logs" | "todos"
                    ) {
                        return true;
                    }
                }
                AgentRoot::Npm => {
                    if dir == "_logs" {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_clearable_cache_rel_path(rel_path: &str) -> bool {
    if is_organizer_protected_work_product(rel_path) {
        return false;
    }
    let segments = lowercase_segments(rel_path);
    if segments.is_empty() {
        return false;
    }
    if let Some((root, idx)) = agent_root_for(&segments) {
        let dir = segments.get(idx + 1).map(String::as_str).unwrap_or("");
        let clearable = match root {
            AgentRoot::Codex => matches!(dir, "cache" | "caches" | "tmp" | "temp"),
            AgentRoot::Claude => matches!(
                dir,
                "cache" | "caches" | "tmp" | "temp" | "statsig" | "shell-snapshots"
            ),
            AgentRoot::Npm => matches!(dir, "_cacache" | "_npx"),
        };
        if clearable {
            return true;
        }
    }
    if matching_agent_junk_pattern_or_pair(rel_path).is_some() {
        return true;
    }
    let parents = &segments[..segments.len().saturating_sub(1)];
    if parents
        .iter()
        .any(|segment| is_agent_junk_dir_segment(segment))
    {
        return true;
    }
    parents
        .windows(2)
        .any(|pair| is_agent_junk_dir_pair(&pair[0], &pair[1]))
}

fn classify_rel_path(rel_path: &str) -> (StorageBucket, &'static str) {
    if is_git_internal_rel_path(rel_path) {
        return (
            StorageBucket::Keep,
            "Git internal metadata (excluded from duplicate candidates)",
        );
    }
    if is_hard_protected_rel_path(rel_path) {
        return (
            StorageBucket::Keep,
            "protected auth, credential, or configuration file (never read or preselected)",
        );
    }
    if is_chat_or_session_rel_path(rel_path) {
        return (
            StorageBucket::History,
            "chat or session history (protected, never read or preselected)",
        );
    }
    if is_clearable_cache_rel_path(rel_path) {
        return (
            StorageBucket::Clearable,
            "regenerable agent cache, build output, dependency, or temp directory",
        );
    }
    let segments = lowercase_segments(rel_path);
    if agent_root_for(&segments).is_some() {
        if is_organizer_protected_work_product(rel_path) {
            return (
                StorageBucket::Work,
                "protected work product inside agent directory",
            );
        }
        return (
            StorageBucket::Unknown,
            "unrecognized file inside agent directory (needs review)",
        );
    }
    if is_organizer_protected_work_product(rel_path) {
        return (StorageBucket::Work, "protected work product");
    }
    (StorageBucket::Work, "project or workspace file")
}

fn duplicate_eligible(rel_path: &str) -> bool {
    !(is_git_internal_rel_path(rel_path)
        || is_hard_protected_rel_path(rel_path)
        || is_chat_or_session_rel_path(rel_path))
}

fn finding_group_for(rel_path: &str, bucket: StorageBucket) -> Option<String> {
    let replaced = rel_path.replace('\\', "/");
    let normalized: Vec<&str> = replaced
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect();
    if normalized.is_empty() {
        return None;
    }
    let lower: Vec<String> = normalized
        .iter()
        .map(|segment| segment.to_ascii_lowercase())
        .collect();
    let agent = agent_root_for(&lower);

    match bucket {
        StorageBucket::Keep | StorageBucket::History => {
            if let Some((_, idx)) = agent {
                if bucket == StorageBucket::History && normalized.len() > idx + 2 {
                    return Some(normalized[..=idx + 1].join("/"));
                }
                if bucket == StorageBucket::History && normalized.len() == idx + 1 {
                    return Some(normalized.join("/"));
                }
            }
            Some(normalized.join("/"))
        }
        StorageBucket::Clearable => {
            if let Some((root, idx)) = agent {
                let take = match root {
                    AgentRoot::Npm => (idx + 1).min(normalized.len() - 1),
                    AgentRoot::Codex | AgentRoot::Claude => {
                        if normalized.len() > idx + 1 {
                            idx + 1
                        } else {
                            idx
                        }
                    }
                };
                return Some(normalized[..=take].join("/"));
            }
            if let Some(pattern) = matching_agent_junk_pattern_or_pair(rel_path) {
                if !pattern.contains('/') {
                    if let Some(pos) = lower.iter().position(|segment| *segment == pattern) {
                        return Some(normalized[..=pos].join("/"));
                    }
                }
                if let Some(rel_start) = rel_path.replace('\\', "/").find(&pattern) {
                    let prefix = &rel_path.replace('\\', "/")[..rel_start];
                    let parts: Vec<&str> = prefix
                        .split('/')
                        .filter(|segment| !segment.is_empty())
                        .collect();
                    let pattern_parts: Vec<&str> = pattern.split('/').collect();
                    let mut group: Vec<&str> = parts;
                    group.extend(pattern_parts);
                    return Some(group.join("/"));
                }
            }
            for (idx, segment) in lower.iter().enumerate() {
                if idx + 1 < lower.len() && is_agent_junk_dir_pair(segment, &lower[idx + 1]) {
                    return Some(normalized[..=idx + 1].join("/"));
                }
                if is_agent_junk_dir_segment(segment) {
                    return Some(normalized[..=idx].join("/"));
                }
            }
            None
        }
        StorageBucket::Work | StorageBucket::Unknown => {
            if let Some((_, idx)) = agent {
                return Some(normalized[..=idx].join("/"));
            }
            let parents = &lower[..lower.len().saturating_sub(1)];
            for (idx, segment) in parents.iter().enumerate() {
                if is_agent_junk_dir_segment(segment) {
                    return Some(normalized[..=idx].join("/"));
                }
            }
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Read-only Git worktree recognition
// ---------------------------------------------------------------------------

fn git_command(dir: &Path) -> Command {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(dir)
        .arg("--no-optional-locks")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    command
}

fn run_git_readonly(dir: &Path, args: &[&str]) -> Option<String> {
    let output = git_command(dir).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn git_success(dir: &Path, args: &[&str]) -> bool {
    git_command(dir)
        .args(args)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Worktree scan entry cap to keep discovery bounded on hostile trees.
const MAX_WORKTREE_SCAN_ENTRIES: usize = 64;
/// Wall-clock budget for worktree discovery and inspection.
const MAX_WORKTREE_SCAN_BUDGET_MS: u128 = 10_000;
/// Cumulative scanned-byte budget for worktree inspection.
const MAX_WORKTREE_SCAN_BYTES: u64 = 512 * 1024 * 1024;

#[cfg(test)]
thread_local! {
    static OUT_OF_SCOPE_READ_PROBE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_out_of_scope_read_probe() {
    OUT_OF_SCOPE_READ_PROBE.with(|probe| probe.set(0));
}

#[cfg(test)]
fn out_of_scope_read_probe_count() -> u64 {
    OUT_OF_SCOPE_READ_PROBE.with(|probe| probe.get())
}

fn record_disk_read_probe(path: &Path, canonical_root: &Path) {
    #[cfg(test)]
    {
        if path_within_canonical_root(path, canonical_root).is_none() {
            OUT_OF_SCOPE_READ_PROBE.with(|probe| probe.set(probe.get().saturating_add(1)));
        }
    }
    #[cfg(not(test))]
    {
        let _ = (path, canonical_root);
    }
}

fn path_within_canonical_root(path: &Path, canonical_root: &Path) -> Option<PathBuf> {
    let canon = fs::canonicalize(path).ok()?;
    if canon == canonical_root || canon.starts_with(canonical_root) {
        Some(canon)
    } else {
        None
    }
}

fn find_git_repo_root(start: &Path, stop_at: &Path) -> Option<PathBuf> {
    let canonical_stop = fs::canonicalize(stop_at).unwrap_or_else(|_| stop_at.to_path_buf());
    let mut current = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    loop {
        if !(current == canonical_stop || current.starts_with(&canonical_stop)) {
            return None;
        }
        let git_path = current.join(".git");
        if git_path.is_dir() {
            if git_path.join("HEAD").is_file() {
                return Some(current);
            }
        } else if git_path.is_file() && parse_gitdir_pointer(&git_path, &canonical_stop).is_some() {
            return Some(current);
        }
        if current == canonical_stop {
            return None;
        }
        if !current.pop() {
            return None;
        }
    }
}

fn read_branch_from_git_dir(git_dir: &Path) -> String {
    let Ok(head) = fs::read_to_string(git_dir.join("HEAD")) else {
        return "unknown".to_string();
    };
    let trimmed = head.trim();
    if let Some(reference) = trimmed.strip_prefix("ref:") {
        let reference = reference.trim();
        if let Some(branch) = reference.strip_prefix("refs/heads/") {
            return branch.to_string();
        }
        return reference.to_string();
    }
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        "detached".to_string()
    }
}

fn parse_gitdir_pointer(pointer_file: &Path, canonical_root: &Path) -> Option<PathBuf> {
    let raw = fs::read_to_string(pointer_file).ok()?;
    let line = raw.lines().next()?.trim();
    let target = line.strip_prefix("gitdir:")?.trim();
    let path = PathBuf::from(target);
    let resolved = if path.is_absolute() {
        path
    } else {
        pointer_file.parent()?.join(&path)
    };
    path_within_canonical_root(&resolved, canonical_root)
}

#[derive(Debug, Clone)]
struct RawWorktree {
    path: PathBuf,
    branch: String,
    is_main: bool,
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0000_0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn normalize_rel_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    if cfg!(windows) {
        normalized.to_ascii_lowercase()
    } else {
        normalized
    }
}

fn rel_path_in_dir(rel_path: &str, dir_path: &str) -> bool {
    let rel = normalize_rel_path(rel_path);
    let dir = normalize_rel_path(dir_path);
    rel == dir || rel.starts_with(&format!("{dir}/"))
}

fn locked_dir_for_path(
    locked_mixed_dirs: &BTreeMap<String, StorageBucket>,
    rel_path: &str,
) -> Option<(String, StorageBucket)> {
    locked_mixed_dirs
        .iter()
        .filter(|(dir, _)| rel_path_in_dir(rel_path, dir))
        .min_by_key(|(dir, _)| dir.len())
        .map(|(dir, bucket)| (dir.clone(), *bucket))
}

fn collect_nested_git_roots(
    root: &Path,
    canonical_root: &Path,
    skipped_out_of_scope: &mut u64,
    worktrees_complete: &mut bool,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 6 {
            *worktrees_complete = false;
            continue;
        }
        if path_within_canonical_root(&dir, canonical_root).is_none() {
            *skipped_out_of_scope += 1;
            continue;
        }
        record_disk_read_probe(&dir, canonical_root);
        let Ok(entries) = fs::read_dir(&dir) else {
            *worktrees_complete = false;
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name == ".git" {
                if meta.is_dir() {
                    if path.join("HEAD").is_file() {
                        out.push(dir.clone());
                    }
                } else if meta.is_file() {
                    if parse_gitdir_pointer(&path, canonical_root).is_some() {
                        out.push(dir.clone());
                    } else {
                        *skipped_out_of_scope += 1;
                    }
                }
                continue;
            }
            if meta.is_dir() {
                if matches!(
                    name.as_str(),
                    "node_modules" | "target" | ".cache" | ".venv" | "venv"
                ) {
                    continue;
                }
                stack.push((path, depth + 1));
            }
        }
    }
    out
}

fn discover_raw_worktrees(
    root: &Path,
    canonical_root: &Path,
    skipped_out_of_scope: &mut u64,
    worktrees_complete: &mut bool,
) -> Vec<RawWorktree> {
    let mut found: BTreeMap<PathBuf, RawWorktree> = BTreeMap::new();
    let mut anchors = collect_nested_git_roots(
        root,
        canonical_root,
        skipped_out_of_scope,
        worktrees_complete,
    );
    if let Some(repo) = find_git_repo_root(root, canonical_root) {
        anchors.push(repo);
    }
    anchors.sort();
    anchors.dedup();

    for anchor in &anchors {
        if path_within_canonical_root(anchor, canonical_root).is_none() {
            *skipped_out_of_scope += 1;
            continue;
        }
        if let Some(porcelain) = run_git_readonly(anchor, &["worktree", "list", "--porcelain"]) {
            parse_worktree_porcelain(&porcelain, canonical_root, &mut found, skipped_out_of_scope);
        }
        let main_git_dir = anchor.join(".git");
        if main_git_dir.is_dir() {
            record_raw(&mut found, anchor, &main_git_dir, true);
            collect_git_worktree_metadata(
                anchor,
                &main_git_dir,
                canonical_root,
                &mut found,
                skipped_out_of_scope,
            );
        } else if main_git_dir.is_file() {
            if let Some(pointer) = parse_gitdir_pointer(&main_git_dir, canonical_root) {
                let is_main = !pointer
                    .to_string_lossy()
                    .replace('\\', "/")
                    .contains("/worktrees/");
                record_raw(&mut found, anchor, &pointer, is_main);
            } else {
                *skipped_out_of_scope += 1;
            }
        }
    }

    let mut out: Vec<RawWorktree> = found.into_values().collect();
    out.retain(|wt| worktree_relevant(&wt.path, canonical_root));
    out.sort_by(|a, b| (!a.is_main, &a.path).cmp(&(!b.is_main, &b.path)));
    out
}

fn parse_worktree_porcelain(
    porcelain: &str,
    canonical_root: &Path,
    found: &mut BTreeMap<PathBuf, RawWorktree>,
    skipped_out_of_scope: &mut u64,
) {
    let mut path: Option<PathBuf> = None;
    let mut branch = "unknown".to_string();
    let mut is_first = true;
    let flush = |found: &mut BTreeMap<PathBuf, RawWorktree>,
                 skipped_out_of_scope: &mut u64,
                 path: &mut Option<PathBuf>,
                 branch: &mut String,
                 is_first: &mut bool| {
        if let Some(path) = path.take() {
            if path_within_canonical_root(&path, canonical_root).is_none() {
                *skipped_out_of_scope += 1;
                *is_first = false;
                *branch = "unknown".to_string();
                return;
            }
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            found.entry(key).or_insert_with(|| RawWorktree {
                path: path.clone(),
                branch: std::mem::take(branch),
                is_main: *is_first,
            });
            *is_first = false;
            *branch = "unknown".to_string();
        }
    };
    for line in porcelain.lines() {
        if let Some(rest) = line.strip_prefix("worktree ") {
            flush(
                found,
                skipped_out_of_scope,
                &mut path,
                &mut branch,
                &mut is_first,
            );
            path = Some(PathBuf::from(rest.trim()));
        } else if let Some(rest) = line.strip_prefix("branch ") {
            let name = rest
                .trim()
                .strip_prefix("refs/heads/")
                .unwrap_or(rest.trim());
            branch = name.to_string();
        } else if line.trim().is_empty() {
            flush(
                found,
                skipped_out_of_scope,
                &mut path,
                &mut branch,
                &mut is_first,
            );
        } else if line.trim() == "detached" {
            branch = "detached".to_string();
        }
    }
    flush(
        found,
        skipped_out_of_scope,
        &mut path,
        &mut branch,
        &mut is_first,
    );
}

fn record_raw(
    found: &mut BTreeMap<PathBuf, RawWorktree>,
    worktree_path: &Path,
    git_dir: &Path,
    is_main: bool,
) {
    let key = fs::canonicalize(worktree_path).unwrap_or_else(|_| worktree_path.to_path_buf());
    let branch = read_branch_from_git_dir(git_dir);
    found.entry(key).or_insert_with(|| RawWorktree {
        path: worktree_path.to_path_buf(),
        branch,
        is_main,
    });
}

fn collect_git_worktree_metadata(
    main_path: &Path,
    main_git_dir: &Path,
    canonical_root: &Path,
    found: &mut BTreeMap<PathBuf, RawWorktree>,
    skipped_out_of_scope: &mut u64,
) {
    if path_within_canonical_root(main_git_dir, canonical_root).is_none() {
        *skipped_out_of_scope += 1;
        return;
    }
    let worktrees_dir = main_git_dir.join("worktrees");
    record_disk_read_probe(&worktrees_dir, canonical_root);
    let Ok(entries) = fs::read_dir(&worktrees_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let metadata_dir = entry.path();
        if !metadata_dir.is_dir() {
            continue;
        }
        if path_within_canonical_root(&metadata_dir, canonical_root).is_none() {
            *skipped_out_of_scope += 1;
            continue;
        }
        let gitdir_file = metadata_dir.join("gitdir");
        let Ok(raw) = fs::read_to_string(&gitdir_file) else {
            continue;
        };
        let target = raw.trim();
        if target.is_empty() {
            continue;
        }
        let pointer_path = if Path::new(target).is_absolute() {
            PathBuf::from(target)
        } else {
            metadata_dir.join(target)
        };
        let worktree_root = if pointer_path.file_name().is_some_and(|name| name == ".git") {
            pointer_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| pointer_path.clone())
        } else {
            pointer_path.clone()
        };
        if path_within_canonical_root(&worktree_root, canonical_root).is_none() {
            *skipped_out_of_scope += 1;
            continue;
        }
        let git_dir = if metadata_dir.join("HEAD").is_file() {
            metadata_dir
        } else {
            main_git_dir.to_path_buf()
        };
        let raw = RawWorktree {
            path: worktree_root,
            branch: read_branch_from_git_dir(&git_dir),
            is_main: false,
        };
        // A linked worktree cannot be the main worktree; avoid overwriting
        // an entry already discovered by Git porcelain.
        let key = fs::canonicalize(&raw.path).unwrap_or_else(|_| raw.path.clone());
        if let std::collections::btree_map::Entry::Vacant(entry) = found.entry(key) {
            entry.insert(raw);
        }
    }
    if path_within_canonical_root(main_path, canonical_root).is_none() {
        *skipped_out_of_scope += 1;
        return;
    }
    let main_key = fs::canonicalize(main_path).unwrap_or_else(|_| main_path.to_path_buf());
    found.entry(main_key).or_insert_with(|| RawWorktree {
        path: main_path.to_path_buf(),
        branch: read_branch_from_git_dir(main_git_dir),
        is_main: true,
    });
}

fn worktree_relevant(worktree_path: &Path, root: &Path) -> bool {
    path_within_canonical_root(worktree_path, root).is_some()
}

fn detect_worktrees(root: &Path, redact_paths: bool) -> (Vec<WorktreeFinding>, u64, bool) {
    let started = std::time::Instant::now();
    let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut skipped_out_of_scope = 0u64;
    let mut worktrees_complete = true;
    let raw = discover_raw_worktrees(
        root,
        &canonical_root,
        &mut skipped_out_of_scope,
        &mut worktrees_complete,
    );
    if raw.is_empty() {
        return (Vec::new(), skipped_out_of_scope, worktrees_complete);
    }
    let main_path = raw.iter().find(|wt| wt.is_main).map(|wt| wt.path.clone());
    let main_head_oid = main_path
        .as_ref()
        .filter(|path| path_within_canonical_root(path.as_path(), &canonical_root).is_some())
        .and_then(|path| run_git_readonly(path, &["rev-parse", "HEAD"]))
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty());

    let mut scanned_worktree_bytes: u64 = 0;
    let mut out = Vec::new();
    for wt in raw {
        if out.len() >= MAX_WORKTREE_SCAN_ENTRIES
            || started.elapsed().as_millis() > MAX_WORKTREE_SCAN_BUDGET_MS
            || scanned_worktree_bytes >= MAX_WORKTREE_SCAN_BYTES
        {
            worktrees_complete = false;
            break;
        }
        if path_within_canonical_root(&wt.path, &canonical_root).is_none() {
            skipped_out_of_scope += 1;
            continue;
        }
        record_disk_read_probe(&wt.path, &canonical_root);
        let (records, _) = scan_real_directory_for_workspace(&wt.path);
        let size_bytes: u64 = records.iter().map(|record| record.logical_bytes).sum();
        scanned_worktree_bytes = scanned_worktree_bytes.saturating_add(size_bytes);

        let status = run_git_readonly(
            &wt.path,
            &["status", "--porcelain", "--untracked-files=normal"],
        );
        let (status_known, uncommitted_count) = match status {
            Some(text) => (
                true,
                text.lines().filter(|line| !line.trim().is_empty()).count(),
            ),
            None => (false, 0),
        };
        let dirty = !status_known || uncommitted_count > 0;
        let clean = status_known && uncommitted_count == 0;

        let head_oid = run_git_readonly(&wt.path, &["rev-parse", "HEAD"])
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
            .or_else(|| {
                if wt.is_main {
                    main_head_oid.clone()
                } else {
                    None
                }
            });

        let (unpushed_known, unpushed_commits) = if wt.is_main {
            (true, 0)
        } else {
            match compute_unpushed_commits(&wt.path, main_head_oid.as_deref()) {
                Some(count) => (true, count),
                None => (false, 0),
            }
        };

        let merged = if wt.is_main {
            true
        } else {
            match head_oid.as_deref() {
                None => false,
                Some(head) => match main_head_oid.as_deref() {
                    Some(main_head) => {
                        git_success(&wt.path, &["merge-base", "--is-ancestor", head, main_head])
                    }
                    None => {
                        git_success(&wt.path, &["merge-base", "--is-ancestor", head, "main"])
                            || git_success(
                                &wt.path,
                                &["merge-base", "--is-ancestor", head, "master"],
                            )
                    }
                },
            }
        };

        let (safe_to_remove, reason) = if wt.is_main {
            (
                false,
                "main worktree is the repository root and is never removable".to_string(),
            )
        } else if !status_known {
            (
                false,
                "could not determine working-tree cleanliness".to_string(),
            )
        } else if dirty {
            (
                false,
                format!("working tree has {uncommitted_count} uncommitted change(s)"),
            )
        } else if !unpushed_known {
            (
                false,
                "could not verify unpushed commits (git rev-list failed)".to_string(),
            )
        } else if unpushed_commits > 0 {
            (
                false,
                format!(
                    "{unpushed_commits} commit(s) are not reachable from upstream/main/remotes"
                ),
            )
        } else if !merged {
            (
                false,
                "branch HEAD is not merged into the main worktree".to_string(),
            )
        } else {
            (
                true,
                "clean working tree, merged into main, and no unpushed commits".to_string(),
            )
        };

        let path = display_worktree_path(&wt.path, &canonical_root, redact_paths);
        out.push(WorktreeFinding {
            path,
            size_bytes,
            branch: wt.branch,
            is_main: wt.is_main,
            clean,
            status_known,
            dirty,
            uncommitted_count,
            unpushed_commits,
            unpushed_known,
            merged,
            safe_to_remove,
            reason,
        });
    }
    out.sort_by(|a, b| (!a.is_main, &a.path).cmp(&(!b.is_main, &b.path)));
    (out, skipped_out_of_scope, worktrees_complete)
}

fn compute_unpushed_commits(worktree_path: &Path, main_head: Option<&str>) -> Option<u64> {
    if let Some(text) = run_git_readonly(worktree_path, &["rev-list", "--count", "@{u}..HEAD"]) {
        return text.trim().parse::<u64>().ok();
    }
    let text = if let Some(main_head) = main_head {
        run_git_readonly(
            worktree_path,
            &[
                "rev-list",
                "--count",
                "HEAD",
                "--not",
                main_head,
                "--remotes",
            ],
        )
    } else {
        run_git_readonly(
            worktree_path,
            &["rev-list", "--count", "HEAD", "--not", "--remotes"],
        )
    };
    text.and_then(|value| value.trim().parse::<u64>().ok())
}

fn display_worktree_path(path: &Path, root: &Path, redact_paths: bool) -> String {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !redact_paths {
        return canonical.display().to_string();
    }
    if let Ok(relative) = canonical.strip_prefix(root) {
        if relative.as_os_str().is_empty() {
            return "<ROOT>".to_string();
        }
        return format!("<ROOT>/{}", relative.to_string_lossy().replace('\\', "/"));
    }
    if canonical == *root {
        return "<ROOT>".to_string();
    }
    "<REDACTED>".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "diffspan_storage_scan_{tag}_{}_{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn write(&self, rel: &str, bytes: &[u8]) {
            let path = self.0.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(path, bytes).expect("write fixture");
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "DiffSpan Test")
            .env("GIT_AUTHOR_EMAIL", "diffspan@example.invalid")
            .env("GIT_COMMITTER_NAME", "DiffSpan Test")
            .env("GIT_COMMITTER_EMAIL", "diffspan@example.invalid")
            .stdin(Stdio::null())
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn buckets_codex_and_claude_with_hard_protection() {
        let temp = TempDir::new("agents");
        temp.write(".codex/auth.json", b"{\"token\":\"secret-value\"}");
        temp.write(".codex/config.toml", b"model = \"x\"\n");
        temp.write(".codex/cache/blob.bin", b"cachecache");
        temp.write(".codex/sessions/2025/session.jsonl", b"session history");
        temp.write(".claude/settings.json", b"{\"theme\":\"dark\"}");
        temp.write(".claude/projects/p1/chat.jsonl", b"chat");
        temp.write(".claude/cache/tmp.bin", b"tmp");
        temp.write(".npm/_cacache/index-v5/aa/bb", b"npm cache");
        temp.write(".env", b"SECRET=1\n");
        temp.write("project/.env.local", b"SECRET=2\n");
        temp.write("src/main.rs", b"fn main() {}\n");
        temp.write("node_modules/pkg/index.js", b"module.exports = 1;\n");

        let report =
            scan_storage_readonly(&StorageScanConfig::new(temp.path())).expect("scan storage");
        assert_eq!(report.schema_version, STORAGE_SCAN_SCHEMA_VERSION);
        assert!(report.read_only);

        assert!(report.buckets.clearable.bytes >= 8 + 3 + 10 + 20);
        assert!(report.buckets.keep.bytes >= 27 + 16 + 8 + 9 + 9);
        assert!(report.buckets.history.bytes >= 15 + 4);
        assert!(report.buckets.work.bytes >= 13);

        // Protected auth/config must be Keep, never Clearable.
        for finding in &report.agent_findings {
            if finding.path.contains("auth.json")
                || finding.path.ends_with(".env")
                || finding.path.ends_with(".env.local")
                || finding.path.contains("settings.json")
                || finding.path.contains("config.toml")
            {
                assert_eq!(finding.bucket, StorageBucket::Keep, "{finding:?}");
                assert!(!finding.path.is_empty());
            }
        }
        assert!(report
            .agent_findings
            .iter()
            .any(|f| f.path == ".codex/sessions" && f.bucket == StorageBucket::History));
        assert!(report
            .agent_findings
            .iter()
            .any(|f| f.path == ".npm/_cacache" && f.bucket == StorageBucket::Clearable));
        assert!(report
            .agent_findings
            .iter()
            .any(|f| f.path == ".codex/cache" && f.bucket == StorageBucket::Clearable));

        // Duplicate candidate summary must not contain secrets or history.
        let serialized = serde_json::to_string(&report).expect("serialize");
        assert!(!serialized.contains("secret-value"));
        assert!(report.duplicate_summary.group_count == 0);
    }

    #[test]
    fn detects_clean_and_dirty_linked_worktrees_and_excludes_git_duplicates() {
        let temp = TempDir::new("worktrees");
        let main = temp.path().join("repo");
        fs::create_dir_all(&main).expect("create repo");
        run_git(&main, &["init", "-b", "main"]);
        fs::write(main.join("shared.txt"), b"same-content-123456").expect("write main file");
        run_git(&main, &["add", "shared.txt"]);
        run_git(&main, &["commit", "-m", "initial"]);

        // Create a linked worktree inside the scanned root.
        let linked = temp.path().join("linked");
        run_git(
            &main,
            &["worktree", "add", "-b", "feature", linked.to_str().unwrap()],
        );
        // Two byte-identical files in the root and duplicate .git internal
        // ORIG_HEAD-like metadata in worktree gitdirs.
        fs::write(temp.path().join("dup-a.txt"), b"duplicate-content").expect("dup a");
        fs::write(temp.path().join("dup-b.txt"), b"duplicate-content").expect("dup b");
        let git_dir = main.join(".git");
        fs::write(git_dir.join("ORIG_HEAD"), b"deadbeef").expect("orig head");
        let wt_meta = git_dir.join("worktrees").join("linked");
        fs::create_dir_all(&wt_meta).expect("wt meta");
        fs::write(wt_meta.join("ORIG_HEAD"), b"deadbeef").expect("wt orig head");

        let report =
            scan_storage_readonly(&StorageScanConfig::new(temp.path())).expect("scan storage");
        assert!(
            report.worktrees.len() >= 2,
            "worktrees: {:?}",
            report.worktrees
        );
        let main_wt = report
            .worktrees
            .iter()
            .find(|wt| wt.is_main)
            .expect("main worktree");
        assert!(!main_wt.safe_to_remove);
        let linked_wt = report
            .worktrees
            .iter()
            .find(|wt| !wt.is_main)
            .expect("linked worktree");
        assert_eq!(linked_wt.branch, "feature");
        assert!(linked_wt.clean, "linked worktree should start clean");
        assert!(linked_wt.merged, "branch points at main commit");
        assert_eq!(linked_wt.unpushed_commits, 0);
        assert!(
            linked_wt.unpushed_known,
            "unpushed count should be verified"
        );
        assert!(
            linked_wt.safe_to_remove,
            "clean merged linked worktree: {linked_wt:?}"
        );
        assert!(linked_wt.size_bytes >= "same-content-123456".len() as u64);
        assert_eq!(
            PathBuf::from(&linked_wt.path),
            fs::canonicalize(&linked).expect("canonical linked path")
        );

        // Dirty the linked worktree and confirm it becomes unsafe.
        fs::write(linked.join("dirty.txt"), b"uncommitted").expect("write dirty");
        let report =
            scan_storage_readonly(&StorageScanConfig::new(temp.path())).expect("scan storage");
        let linked_wt = report
            .worktrees
            .iter()
            .find(|wt| !wt.is_main)
            .expect("linked worktree");
        assert!(linked_wt.dirty);
        assert!(linked_wt.uncommitted_count >= 1);
        assert!(!linked_wt.safe_to_remove);
        assert!(linked_wt.reason.contains("uncommitted"));

        // Duplicate summary must not mention .git internals.
        let dup_json =
            serde_json::to_string(&report.duplicate_summary).expect("serialize duplicates");
        assert!(
            !dup_json.contains(".git"),
            "git internals leaked: {dup_json}"
        );
        assert!(!dup_json.contains("ORIG_HEAD"));
        assert!(report.duplicate_summary.group_count >= 1);
        assert!(report
            .duplicate_summary
            .groups
            .iter()
            .any(|group| group.member_paths.contains(&"dup-a.txt".to_string())));
    }

    #[test]
    fn residual_preview_is_readonly_redacted_and_flags_safe_cache() {
        let temp = TempDir::new("residuals");
        let home = temp.path().join("home");
        let cache = home.join(".cache");
        let orphan = cache.join("OldUninstalledApp");
        fs::create_dir_all(&orphan).expect("create orphan cache");
        fs::write(orphan.join("pack.tmp"), b"tmp bytes").expect("write cache file");
        let protected = home.join("Documents");
        fs::create_dir_all(&protected).expect("create protected");
        fs::write(protected.join("letter.docx"), b"doc").expect("write doc");

        let layout = PlatformLayout {
            platform: TargetPlatform::Linux,
            container_root: home.clone(),
            home_dir: home.clone(),
            app_data_roots: Vec::new(),
            cache_roots: vec![cache.clone()],
            temp_roots: Vec::new(),
            installed_app_roots: Vec::new(),
            explicit_installed_apps: Vec::new(),
            active_running_apps: Vec::new(),
        };
        let before: Vec<PathBuf> = std::fs::read_dir(&orphan)
            .expect("read orphan")
            .flatten()
            .map(|entry| entry.path())
            .collect();
        let config = StorageScanConfig::new(temp.path())
            .with_residuals(true)
            .with_redact_paths(true)
            .with_residual_layout(layout);
        let report = scan_storage_readonly(&config).expect("scan storage");
        let residual = report.residual_preview.as_ref().expect("residual preview");
        assert!(residual.host_paths_redacted);
        assert!(residual.candidate_count >= 1);
        assert!(
            residual.candidates.iter().any(|candidate| {
                candidate
                    .container_rel_path
                    .contains(".cache/OldUninstalledApp")
                    && candidate.display_path.contains("OldUninstalledApp")
                    && candidate.risk_tier == ResidualRiskTier::SafeAppCache
            }),
            "residual candidates: {:?}",
            residual.candidates
        );
        assert!(!report.root.contains(&temp.path().display().to_string()));
        assert!(!serde_json::to_string(residual)
            .expect("serialize residual")
            .contains(&home.display().to_string()));
        // Read-only: fixture files still exist unchanged.
        assert_eq!(
            before,
            std::fs::read_dir(&orphan)
                .expect("read orphan")
                .flatten()
                .map(|entry| entry.path())
                .collect::<Vec<_>>()
        );
        assert!(orphan.join("pack.tmp").exists());
        // Human and markdown rendering contain the compact conclusion.
        let text = report.render_text();
        assert!(text.contains("Storage scan (read-only)"));
        assert!(text.contains("clearable="));
        assert!(report
            .render_markdown()
            .contains("# Storage scan (read-only)"));
    }

    #[test]
    fn root_scoped_residual_layout_stays_inside_root() {
        let temp = TempDir::new("root_scoped");
        fs::create_dir_all(temp.path().join(".cache/App")).expect("create cache");
        let layout = root_scoped_residual_layout(temp.path());
        assert!(layout
            .container_root
            .starts_with(fs::canonicalize(temp.path()).expect("canonical root")));
        assert!(layout
            .cache_roots
            .iter()
            .all(|root| root.starts_with(&layout.container_root)));
    }

    #[cfg(unix)]
    fn create_file_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(windows)]
    fn create_file_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::windows::fs::symlink_file(target, link)
    }

    #[cfg(not(any(unix, windows)))]
    fn create_file_symlink(_target: &Path, _link: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlink is not supported on this platform",
        ))
    }

    #[test]
    fn compute_unpushed_commits_fails_closed_without_repo_history() {
        let temp = TempDir::new("unpushed_none");
        let broken = temp.path().join("broken");
        fs::create_dir_all(broken.join(".git").join("refs")).expect("create broken gitdir");
        fs::write(
            broken.join(".git").join("HEAD"),
            b"ref: refs/heads/missing\n",
        )
        .expect("write broken head");
        assert_eq!(compute_unpushed_commits(&broken, None), None);
        assert_eq!(
            compute_unpushed_commits(&broken, Some("0000000000000000000000000000000000000000")),
            None
        );

        let invalid = temp.path().join("invalid-git-file");
        fs::create_dir_all(&invalid).expect("create invalid git dir");
        fs::write(invalid.join(".git"), b"not a valid gitdir pointer\n")
            .expect("write invalid git pointer");
        assert_eq!(compute_unpushed_commits(&invalid, None), None);
    }

    #[test]
    fn unverifiable_unpushed_commits_lock_linked_worktree() {
        let temp = TempDir::new("unpushed_linked");
        let main = temp.path().join("repo");
        fs::create_dir_all(&main).expect("create repo");
        run_git(&main, &["init", "-b", "main"]);
        fs::write(main.join("shared.txt"), b"base-content").expect("write main file");
        run_git(&main, &["add", "shared.txt"]);
        run_git(&main, &["commit", "-m", "initial"]);

        let linked = temp.path().join("linked");
        run_git(
            &main,
            &["worktree", "add", "-b", "feature", linked.to_str().unwrap()],
        );

        // Make the linked worktree HEAD unborn and remove its index/files so
        // `git status` still succeeds cleanly while `git rev-list` cannot
        // resolve HEAD and must fail closed.
        let wt_meta = main.join(".git").join("worktrees").join("linked");
        fs::write(wt_meta.join("HEAD"), b"ref: refs/heads/unborn\n").expect("write unborn head");
        let _ = fs::remove_file(wt_meta.join("index"));
        let _ = fs::remove_file(linked.join("shared.txt"));

        let report =
            scan_storage_readonly(&StorageScanConfig::new(temp.path())).expect("scan storage");
        let linked_wt = report
            .worktrees
            .iter()
            .find(|wt| !wt.is_main)
            .expect("linked worktree");
        assert!(linked_wt.status_known, "status: {linked_wt:?}");
        assert!(
            !linked_wt.dirty,
            "linked worktree should appear clean: {linked_wt:?}"
        );
        assert!(
            !linked_wt.unpushed_known,
            "unpushed count must not be assumed known: {linked_wt:?}"
        );
        assert!(!linked_wt.safe_to_remove, "{linked_wt:?}");
        assert!(
            linked_wt
                .reason
                .contains("could not verify unpushed commits"),
            "reason: {}",
            linked_wt.reason
        );
    }

    #[test]
    fn streaming_duplicates_handle_large_files_and_mark_complete() {
        let temp = TempDir::new("stream_dups");
        let large: Vec<u8> = (0..(150usize * 1024))
            .map(|index| (index % 251) as u8)
            .collect();
        temp.write("big-a.bin", &large);
        temp.write("big-b.bin", &large);
        temp.write("small-a.txt", b"same small payload");
        temp.write("small-b.txt", b"same small payload");

        let report =
            scan_storage_readonly(&StorageScanConfig::new(temp.path())).expect("scan storage");
        assert!(
            report.duplicate_summary.complete,
            "duplicate scan should complete cleanly: {:?}",
            report.duplicate_summary
        );
        assert_eq!(report.duplicate_summary.group_count, 2);
        assert!(report
            .duplicate_summary
            .groups
            .iter()
            .any(|group| group.size_bytes == large.len() as u64));
        assert!(
            report.duplicate_summary.reclaimable_bytes >= large.len() as u64,
            "reclaimable: {}",
            report.duplicate_summary.reclaimable_bytes
        );
    }

    #[test]
    fn duplicate_scan_skips_symlink_candidates_without_opening() {
        let temp = TempDir::new("dup_symlink");
        temp.write("data.bin", b"payload-data");
        temp.write("data-copy.bin", b"payload-data");
        let target = temp.path().join("data.bin");
        let link = temp.path().join("link.bin");
        let symlink_created = create_file_symlink(&target, &link).is_ok();

        let report =
            scan_storage_readonly(&StorageScanConfig::new(temp.path())).expect("scan storage");
        if symlink_created {
            let meta = fs::symlink_metadata(&link).expect("symlink metadata");
            assert!(is_symlink_or_reparse(&meta));
            assert!(
                !report.duplicate_summary.complete,
                "symlink candidate must mark duplicate verification incomplete: {:?}",
                report.duplicate_summary
            );
        } else {
            let meta = fs::symlink_metadata(&target).expect("regular file metadata");
            assert!(!is_symlink_or_reparse(&meta));
        }
        assert!(
            report.duplicate_summary.group_count >= 1,
            "real duplicate pair should still be detected: {:?}",
            report.duplicate_summary
        );
    }

    #[test]
    fn mixed_directory_with_document_locks_entire_target() {
        let temp = TempDir::new("mixed_work");
        temp.write("target/debug/app.o", b"object-file-bytes");
        temp.write("target/debug/copy.o", b"object-file-bytes");
        temp.write("target/report.docx", b"document-bytes");

        let report =
            scan_storage_readonly(&StorageScanConfig::new(temp.path())).expect("scan storage");
        assert_eq!(report.buckets.clearable.bytes, 0);
        assert_eq!(report.estimated_reclaimable_bytes, 0);
        assert!(
            !report.agent_findings.iter().any(|finding| {
                finding.bucket == StorageBucket::Clearable
                    && rel_path_in_dir(&finding.path, "target")
            }),
            "no clearable finding for target: {:?}",
            report.agent_findings
        );
        let target_findings: Vec<&AgentDirFinding> = report
            .agent_findings
            .iter()
            .filter(|finding| finding.path == "target")
            .collect();
        assert!(
            !target_findings.is_empty(),
            "target finding missing: {:?}",
            report.agent_findings
        );
        assert!(target_findings.iter().all(|finding| {
            finding.bucket != StorageBucket::Clearable
                && (finding.bucket == StorageBucket::Work || finding.bucket == StorageBucket::Keep)
                && finding
                    .reason
                    .contains("mixed directory locked due to protected content")
        }));
    }

    #[test]
    fn mixed_directory_with_env_locks_target_as_keep() {
        let temp = TempDir::new("mixed_keep");
        temp.write("target/debug/app.o", b"object-data");
        temp.write("target/.env", b"SECRET=1\n");

        let report =
            scan_storage_readonly(&StorageScanConfig::new(temp.path())).expect("scan storage");
        assert_eq!(report.buckets.clearable.bytes, 0);
        assert_eq!(report.estimated_reclaimable_bytes, 0);
        let target = report
            .agent_findings
            .iter()
            .find(|finding| finding.path == "target")
            .expect("target finding");
        assert_eq!(target.bucket, StorageBucket::Keep);
        assert!(
            target
                .reason
                .contains("mixed directory locked due to protected content"),
            "reason: {}",
            target.reason
        );
    }

    #[test]
    fn b1_worktree_scan_clamps_to_sub_root_and_excludes_outer_repo() {
        let temp = TempDir::new("b1_sub_root");
        temp.write("outer/.git/HEAD", b"ref: refs/heads/main\n");
        temp.write("outer/outer_secret.txt", b"outer-secret");
        temp.write("outer/sub/inside.txt", b"inside");

        let report = scan_storage_readonly(&StorageScanConfig::new(temp.path().join("outer/sub")))
            .expect("scan storage");

        assert!(
            report.worktrees.is_empty(),
            "worktrees discovered outside sub root: {:?}",
            report.worktrees
        );
        assert_eq!(report.total_scanned_bytes, b"inside".len() as u64);
    }

    #[test]
    fn b1_untrusted_gitdir_pointer_outside_root_is_blocked_and_counted() {
        let temp = TempDir::new("b1_untrusted_gitdir");
        temp.write("outside/external_secret.txt", &[b'x'; 4096]);
        temp.write("root/inside.txt", &[b'a'; 16]);
        temp.write("root/evil/.git/HEAD", b"ref: refs/heads/main\n");
        let outside_abs = temp.path().join("outside");
        temp.write(
            "root/evil/.git/worktrees/abs_escape/gitdir",
            outside_abs.to_string_lossy().as_bytes(),
        );
        temp.write(
            "root/evil/.git/worktrees/rel_escape/gitdir",
            b"../../../../../outside",
        );

        reset_out_of_scope_read_probe();
        let report = scan_storage_readonly(&StorageScanConfig::new(temp.path().join("root")))
            .expect("scan storage");

        assert_eq!(out_of_scope_read_probe_count(), 0);
        assert!(
            report.skipped_out_of_scope >= 2,
            "skipped_out_of_scope: {}",
            report.skipped_out_of_scope
        );
        assert!(report.worktrees_complete);
        for wt in &report.worktrees {
            assert!(
                !wt.path.contains("outside"),
                "leaked worktree path: {}",
                wt.path
            );
            assert!(
                wt.size_bytes < 4096,
                "leaked worktree size: {}",
                wt.size_bytes
            );
        }
    }

    #[test]
    fn b1_git_file_pointer_outside_root_is_blocked_with_zero_oob_reads() {
        let temp = TempDir::new("b1_git_file_pointer");
        temp.write("outside/external_secret.txt", &[b'x'; 4096]);
        temp.write("root/inside.txt", &[b'a'; 16]);
        let abs_pointer = format!("gitdir: {}\n", temp.path().join("outside").display());
        temp.write("root/evil_abs/.git", abs_pointer.as_bytes());
        temp.write("root/evil_rel/.git", b"gitdir: ../../../outside\n");

        reset_out_of_scope_read_probe();
        let report = scan_storage_readonly(&StorageScanConfig::new(temp.path().join("root")))
            .expect("scan storage");

        assert_eq!(out_of_scope_read_probe_count(), 0);
        assert!(
            report.skipped_out_of_scope >= 2,
            "skipped_out_of_scope: {}",
            report.skipped_out_of_scope
        );
        for wt in &report.worktrees {
            assert!(
                !wt.path.contains("outside"),
                "leaked worktree path: {}",
                wt.path
            );
            assert!(
                wt.size_bytes < 4096,
                "leaked worktree size: {}",
                wt.size_bytes
            );
        }
    }

    #[test]
    fn storage_scan_report_missing_worktrees_complete_defaults_to_false() {
        let temp = TempDir::new("b1_missing_worktrees_complete");
        temp.write("root/inside.txt", &[b'a'; 16]);
        let report = scan_storage_readonly(&StorageScanConfig::new(temp.path().join("root")))
            .expect("scan storage");
        let mut value = serde_json::to_value(&report).expect("serialize report");
        let object = value.as_object_mut().expect("report object");
        let _ = object.remove("worktrees_complete");
        let decoded: StorageScanReport = match serde_json::from_value(value) {
            Ok(report) => report,
            Err(err) => panic!("deserialize report: {err}"),
        };
        assert!(!decoded.worktrees_complete);
    }
}
