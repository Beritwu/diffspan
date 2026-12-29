#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Workspace search hub: registry management, FTS5 synchronization, and commit guards.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use diff_core::ContentRevision;
use diff_local::watch_monitor::{LiveOsDirectoryWatcher, WatchVerifyMode};
use serde::{Deserialize, Serialize};

use crate::fts5_search::{
    is_excluded_rel, is_full_root_excluded, Fts5WorkspaceIndex, FtsSyncMode, FtsSyncOptions,
    IncrementalIndexStats,
};
use crate::workbench_hub::{PersistedAlertHub, WorkspaceChangeIndex};
use crate::workspace_lifecycle::{ExclusionKind, MountState, RegisteredProject, WorkspaceRegistry};

/// Registry file name stored under the hub state directory.
pub const WORKSPACE_REGISTRY_FILE_NAME: &str = "workspace_registry.json";

/// Pending-removal journal file name stored under the hub state directory.
pub const PENDING_REMOVALS_FILE_NAME: &str = "pending_removals.json";

/// Returns the path to the pending removals journal file.
fn pending_removals_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PENDING_REMOVALS_FILE_NAME)
}

/// Loads pending removal entries from the hub state directory.
fn load_pending_removals(
    state_dir: &Path,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let path = pending_removals_path(state_dir);
    match fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str::<std::collections::BTreeMap<String, String>>(&text)
            .map_err(|err| format!("failed to parse {}: {err}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Ok(std::collections::BTreeMap::new())
        }
        Err(err) => Err(format!("failed to read {}: {err}", path.display())),
    }
}

/// Atomically writes pending removal entries to the hub state directory.
fn save_pending_removals_atomic(
    state_dir: &Path,
    map: &std::collections::BTreeMap<String, String>,
) -> Result<(), String> {
    fs::create_dir_all(state_dir)
        .map_err(|err| format!("failed to create state dir {}: {err}", state_dir.display()))?;
    let path = pending_removals_path(state_dir);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let temp_path = state_dir.join(format!("pending_removals.{pid}.{nanos}.tmp"));
    let payload = serde_json::to_string_pretty(map)
        .map_err(|err| format!("failed to serialize pending removals: {err}"))?;
    if let Err(err) = fs::write(&temp_path, payload) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("failed to write {}: {err}", temp_path.display()));
    }
    if let Err(err) = fs::rename(&temp_path, &path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("failed to replace {}: {err}", path.display()));
    }
    Ok(())
}

/// Returns whether a relative path is safely contained without traversal.
fn is_safe_contained_rel_path(rel_path: &str) -> bool {
    let trimmed = rel_path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains(':')
        || Path::new(trimmed).is_absolute()
    {
        return false;
    }
    trimmed
        .split(['/', '\\'])
        .all(|segment| !segment.is_empty() && segment != "..")
}

/// Replaces all ASCII case-insensitive occurrences of a needle with a replacement.
fn replace_ascii_ci(haystack: &str, needle: &str, replacement: &str) -> String {
    let needle_chars: Vec<char> = needle.chars().collect();
    if needle_chars.is_empty() {
        return haystack.to_string();
    }
    let lower_needle: Vec<char> = needle_chars
        .iter()
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    let hay_chars: Vec<char> = haystack.chars().collect();
    let needle_len = lower_needle.len();
    let mut out = String::with_capacity(haystack.len());
    let mut index = 0usize;
    while index < hay_chars.len() {
        let mut matched = index + needle_len <= hay_chars.len();
        if matched {
            for (offset, expected) in lower_needle.iter().enumerate() {
                if hay_chars[index + offset].to_ascii_lowercase() != *expected {
                    matched = false;
                    break;
                }
            }
        }
        if matched {
            out.push_str(replacement);
            index += needle_len;
        } else {
            out.push(hay_chars[index]);
            index += 1;
        }
    }
    out
}

/// Returns whether `needle` matches ASCII case-insensitively at `start`.
fn match_ascii_ci_at(chars: &[char], start: usize, needle: &str) -> bool {
    let mut offset = 0usize;
    for expected in needle.chars() {
        match chars.get(start + offset) {
            Some(actual) if actual.eq_ignore_ascii_case(&expected) => {
                offset += 1;
            }
            _ => return false,
        }
    }
    true
}

/// Returns whether a character terminates a user-name path segment.
fn is_home_segment_stop(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '/' | '\\' | '\'' | '"' | ')' | ']' | ',' | ';' | ':')
}

/// Returns the matched length of a `Users`/`home` path prefix at the start of `chars`.
fn user_home_match_len(chars: &[char]) -> usize {
    if chars.is_empty() {
        return 0;
    }
    let mut pos = if chars.len() >= 4
        && chars[0].is_ascii_alphabetic()
        && chars[1] == ':'
        && (chars[2] == '/' || chars[2] == '\\')
    {
        3usize
    } else if chars[0] == '/' || chars[0] == '\\' {
        1usize
    } else {
        return 0;
    };
    let name_len = if match_ascii_ci_at(chars, pos, "users") {
        5usize
    } else if match_ascii_ci_at(chars, pos, "home") {
        4usize
    } else {
        return 0;
    };
    pos += name_len;
    if pos >= chars.len() {
        return 0;
    }
    if chars[pos] != '/' && chars[pos] != '\\' {
        return 0;
    }
    pos += 1;
    let segment_start = pos;
    while pos < chars.len() && !is_home_segment_stop(chars[pos]) {
        pos += 1;
    }
    if pos == segment_start {
        return 0;
    }
    pos
}

/// Masks remaining user home path segments (for example `C:\Users\name`).
fn mask_user_home_segments(input: &str, placeholder: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut index = 0usize;
    while index < chars.len() {
        let at_boundary = index == 0 || !chars[index - 1].is_ascii_alphanumeric();
        let matched = if at_boundary {
            user_home_match_len(&chars[index..])
        } else {
            0
        };
        if matched > 0 {
            out.push_str(placeholder);
            index += matched;
        } else {
            out.push(chars[index]);
            index += 1;
        }
    }
    out
}

/// Pushes path variants for redaction with a placeholder.
fn push_redaction_variants(pairs: &mut Vec<(String, String)>, raw: &str, placeholder: &str) {
    let trimmed_raw = raw.trim();
    let mut origins: Vec<String> = vec![trimmed_raw.to_string()];
    if let Ok(canonical) = fs::canonicalize(Path::new(trimmed_raw)) {
        let canonical_text = canonical.to_string_lossy().to_string();
        origins.push(canonical_text.clone());
        origins.push(strip_verbatim_prefix_text(&canonical_text).to_string());
    }
    origins.push(strip_verbatim_prefix_text(trimmed_raw).to_string());
    for origin in origins {
        let trimmed = origin.trim().trim_end_matches(['/', '\\']).to_string();
        if trimmed.len() < 2 {
            continue;
        }
        let slashed = trimmed.replace('\\', "/");
        let backslashed = trimmed.replace('/', "\\");
        let variants = vec![
            trimmed,
            slashed,
            backslashed.clone(),
            format!("\\\\?\\{backslashed}"),
        ];
        for variant in variants {
            if variant.len() >= 2 {
                pairs.push((variant, placeholder.to_string()));
            }
        }
    }
}

/// Redacts absolute path roots and account names from a workspace error message.
pub fn redact_workspace_error(
    msg: &str,
    state_dir: Option<&Path>,
    extra_roots: &[&Path],
) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    if let Some(dir) = state_dir {
        push_redaction_variants(&mut pairs, &dir.to_string_lossy(), "<STATE_DIR>");
    }
    for root in extra_roots {
        push_redaction_variants(&mut pairs, &root.to_string_lossy(), "<PROJECT_ROOT>");
    }
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(value) = std::env::var(var) {
            push_redaction_variants(&mut pairs, &value, "<HOME>");
        }
    }
    pairs.sort_by_key(|b| std::cmp::Reverse(b.0.len()));
    let mut result = msg.to_string();
    for (needle, placeholder) in &pairs {
        if needle.len() < 2 {
            continue;
        }
        result = replace_ascii_ci(&result, needle, placeholder);
    }
    result = mask_user_home_segments(&result, "<HOME>");
    for var in ["USERNAME", "USER"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if trimmed.len() >= 3 {
                result = replace_ascii_ci(&result, trimmed, "<user>");
            }
        }
    }
    result
}

/// Public project record alias for registered workspace projects.
pub type ProjectRecord = RegisteredProject;

/// Returns the canonical 16-hex-character BLAKE3 digest prefix for `value`.
fn short_content_hash(value: &str) -> String {
    let revision = ContentRevision::of_bytes(value.as_bytes());
    revision
        .as_str()
        .trim_start_matches("blake3:")
        .chars()
        .take(16)
        .collect()
}

/// Strips the Windows verbatim prefix (`\\?\` or `//?/`) from a path string.
fn strip_verbatim_prefix_text(value: &str) -> &str {
    value
        .strip_prefix("\\\\?\\")
        .or_else(|| value.strip_prefix("//?/"))
        .unwrap_or(value)
}

/// Strips Windows extended-length (`\\?\` / `//?/`) prefixes from a path for
/// registry persistence and display.
fn strip_verbatim_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    let rest = if let Some(rest) = text.strip_prefix("\\\\?\\") {
        rest
    } else if let Some(rest) = text.strip_prefix("//?/") {
        rest
    } else {
        return path.to_path_buf();
    };
    let unc_backslash = rest
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("UNC\\"));
    let unc_slash = rest
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("UNC/"));
    if unc_backslash || unc_slash {
        let tail = &rest[4..];
        return if cfg!(windows) {
            PathBuf::from(format!("\\\\{}", tail.replace('/', "\\")))
        } else {
            PathBuf::from(format!("//{}", tail.replace('\\', "/")))
        };
    }
    PathBuf::from(rest)
}

/// Removes trailing `/` characters while preserving root paths.
fn trim_trailing_slashes(mut value: String) -> String {
    while value.len() > 1 && value.ends_with('/') {
        if value.len() == 3 && value.as_bytes()[1] == b':' {
            break;
        }
        value.pop();
    }
    value
}

/// Applies platform-specific lowercasing for path hash stability.
fn platform_lowercase(s: String) -> String {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        s.to_lowercase()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        s
    }
}

/// Normalizes a path string for hashing: strips verbatim prefix, uses `/`, trims
/// trailing slashes (except roots), and lowercases on Windows/macOS.
fn normalize_path_text(value: &str) -> String {
    let stripped = strip_verbatim_prefix_text(value);
    let slashed = stripped.replace('\\', "/");
    let trimmed = trim_trailing_slashes(slashed);
    platform_lowercase(trimmed)
}

/// Returns the stable comparison key for a project root path.
fn root_key(path: &Path) -> String {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    diff_local::normalize_platform_path_key(&canonical)
}

/// Returns whether a path string starts with a Windows drive prefix.
fn is_windows_drive_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Inserts a hashed candidate database path into `set`.
fn insert_db_candidate(set: &mut BTreeSet<PathBuf>, state_dir: &Path, value: &str) {
    let hash = short_content_hash(value);
    set.insert(state_dir.join("fts5").join(format!("root-{hash}.sqlite3")));
}

/// Inserts raw, stripped, normalized-slash, trailing-trimmed, and lowercase variants.
fn push_path_variants(set: &mut BTreeSet<PathBuf>, state_dir: &Path, base: &str) {
    let stripped = strip_verbatim_prefix_text(base);
    let mut seeds: Vec<String> = Vec::new();
    for value in [base, stripped] {
        seeds.push(value.to_string());
        if value.ends_with('\\') {
            seeds.push(value.trim_end_matches('\\').to_string());
        }
        let slashed = value.replace('\\', "/");
        seeds.push(trim_trailing_slashes(slashed.clone()));
        seeds.push(slashed);
    }
    for seed in seeds {
        insert_db_candidate(set, state_dir, &seed);
        let lowered = seed.to_lowercase();
        if lowered != seed {
            insert_db_candidate(set, state_dir, &lowered);
        }
    }
}

/// Returns the FTS5 database path for a project root under `state_dir`.
pub fn fts5_db_path_for_root(state_dir: &Path, root: &Path) -> PathBuf {
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let text = canonical.to_string_lossy();
    let normalized = normalize_path_text(&text);
    let hash = short_content_hash(&normalized);
    state_dir.join("fts5").join(format!("root-{hash}.sqlite3"))
}

/// Extracts the `server/share` body of a UNC path, if the input is one.
fn extract_unc_body(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let body = if lower.starts_with("//?/unc/") {
        &normalized["//?/unc/".len()..]
    } else if lower.starts_with("//?/") || lower.starts_with("//./") {
        return None;
    } else {
        normalized.strip_prefix("//")?
    };
    let body = body.trim_matches('/');
    let components = body.split('/').filter(|part| !part.is_empty()).count();
    if body.is_empty() || components < 2 {
        return None;
    }
    Some(body.to_string())
}

/// Returns all plausible FTS5 database paths for a project root.
pub fn fts5_candidate_db_paths_for_root(state_dir: &Path, root: &Path) -> Vec<PathBuf> {
    let mut set = BTreeSet::new();
    set.insert(fts5_db_path_for_root(state_dir, root));

    let raw = root.to_string_lossy().to_string();
    let stripped_raw = strip_verbatim_prefix_text(&raw).to_string();
    let normalized_raw = diff_local::normalize_platform_path_key(root);
    push_path_variants(&mut set, state_dir, &raw);
    push_path_variants(&mut set, state_dir, &stripped_raw);
    push_path_variants(&mut set, state_dir, &normalized_raw);

    let canonical_path = fs::canonicalize(root).ok();
    let canonical_text = canonical_path
        .as_ref()
        .map(|path| path.to_string_lossy().to_string());
    if let Some(ref text) = canonical_text {
        push_path_variants(&mut set, state_dir, text);
        let stripped_canonical = strip_verbatim_prefix_text(text).to_string();
        push_path_variants(&mut set, state_dir, &stripped_canonical);
        if let Some(canonical) = canonical_path.as_ref() {
            let normalized_canonical = diff_local::normalize_platform_path_key(canonical);
            push_path_variants(&mut set, state_dir, &normalized_canonical);
        }
    }

    let mut base_candidates: Vec<String> = vec![raw, stripped_raw, normalized_raw];
    if let Some(ref text) = canonical_text {
        base_candidates.push(text.clone());
        base_candidates.push(strip_verbatim_prefix_text(text).to_string());
        if let Some(canonical) = canonical_path.as_ref() {
            base_candidates.push(diff_local::normalize_platform_path_key(canonical));
        }
    }
    for candidate in &base_candidates {
        if is_windows_drive_path(candidate) {
            let backslashed = candidate.replace('/', "\\");
            let verbatim = format!("\\\\?\\{backslashed}");
            push_path_variants(&mut set, state_dir, &verbatim);
        }
    }
    for candidate in &base_candidates {
        if let Some(unc_body) = extract_unc_body(candidate) {
            push_path_variants(&mut set, state_dir, &format!("//{unc_body}"));
            push_path_variants(
                &mut set,
                state_dir,
                &format!("\\\\{}", unc_body.replace('/', "\\")),
            );
            push_path_variants(
                &mut set,
                state_dir,
                &format!("\\\\?\\UNC\\{}", unc_body.replace('/', "\\")),
            );
            push_path_variants(&mut set, state_dir, &format!("//?/UNC/{unc_body}"));
        }
    }

    set.into_iter().collect()
}

/// One hit returned from an authorized workspace search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSearchHit {
    /// Project identifier that owns the hit.
    pub project_id: String,
    /// Path relative to the project root.
    pub rel_path: String,
    /// Source category for the hit.
    pub source: String,
    /// Matching snippet text.
    pub snippet: String,
    /// Score or rank returned by the index.
    pub score_or_rank: i64,
    /// Content digest associated with the hit.
    pub content_digest: String,
}

/// Result of a workspace search query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSearchResult {
    /// Query string that was searched.
    pub query: String,
    /// Number of projects authorized for the query.
    pub authorized_project_count: usize,
    /// Matching hits.
    pub hits: Vec<WorkspaceSearchHit>,
    /// Whether the hit list was truncated.
    pub truncated: bool,
}

/// Receipt describing the effects of removing a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRemovalReceipt {
    /// Project identifier that was removed.
    pub project_id: String,
    /// Whether the project was removed from the registry.
    pub removed_from_registry: bool,
    /// Database files that were removed.
    pub removed_db_files: Vec<String>,
    /// Session directories that were removed.
    pub removed_session_dirs: Vec<String>,
    /// Whether change-index data was cleaned.
    pub change_index_cleaned: bool,
    /// Whether alert data was cleaned.
    pub alerts_cleaned: bool,
    /// Number of other projects preserved.
    pub preserved_other_projects: usize,
    /// Whether a lingering tombstone entry was cleared from `pending_removals.json`.
    #[serde(default)]
    pub pending_removal_cleared: bool,
}

/// Manages workspace project registration, indexing, and synchronization guards.
#[derive(Debug)]
pub struct WorkspaceSearchHub {
    state_dir: PathBuf,
    cancel_flags: BTreeMap<String, Arc<AtomicBool>>,
    project_epochs: BTreeMap<String, Arc<AtomicU64>>,
    watchers: BTreeMap<String, LiveOsDirectoryWatcher>,
}

impl WorkspaceSearchHub {
    /// Opens or creates a workspace search hub rooted at `state_dir`.
    pub fn open(state_dir: impl Into<PathBuf>) -> Result<Self, String> {
        let state_dir = state_dir.into();
        fs::create_dir_all(&state_dir).map_err(|err| {
            let msg = format!(
                "failed to create workspace search state directory {}: {err}",
                state_dir.display()
            );
            redact_workspace_error(&msg, Some(&state_dir), &[])
        })?;
        let registry_path = state_dir.join(WORKSPACE_REGISTRY_FILE_NAME);
        let _ = WorkspaceRegistry::load_or_default(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&state_dir), &[]))?;
        Ok(Self {
            state_dir,
            cancel_flags: BTreeMap::new(),
            project_epochs: BTreeMap::new(),
            watchers: BTreeMap::new(),
        })
    }

    /// Returns the hub state directory.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Returns the path to the workspace registry file.
    pub fn registry_path(&self) -> PathBuf {
        self.state_dir.join(WORKSPACE_REGISTRY_FILE_NAME)
    }

    /// Registers a new project after validating its identifier, root, and uniqueness.
    pub fn register_project(
        &mut self,
        project_id: &str,
        name: &str,
        root: &Path,
    ) -> Result<ProjectRecord, String> {
        if project_id.trim().is_empty() {
            return Err(redact_workspace_error(
                "project_id must not be empty",
                Some(&self.state_dir),
                &[root],
            ));
        }
        if !root.is_dir() {
            return Err(redact_workspace_error(
                &format!(
                    "project root is not an existing directory: {}",
                    root.display()
                ),
                Some(&self.state_dir),
                &[root],
            ));
        }
        let canonical_root = fs::canonicalize(root).map_err(|err| {
            let msg = format!(
                "failed to canonicalize project root {}: {err}",
                root.display()
            );
            redact_workspace_error(&msg, Some(&self.state_dir), &[root])
        })?;

        let registry_path = self.registry_path();
        let mut registry = WorkspaceRegistry::load_or_default(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[root]))?;
        if registry.project(project_id).is_some() {
            return Err(redact_workspace_error(
                &format!("project already registered: {project_id}"),
                Some(&self.state_dir),
                &[root, canonical_root.as_path()],
            ));
        }
        let new_root_key = root_key(&canonical_root);
        for existing in &registry.projects {
            if existing.name == name {
                return Err(redact_workspace_error(
                    &format!("project name already registered: {name}"),
                    Some(&self.state_dir),
                    &[root, canonical_root.as_path()],
                ));
            }
            if root_key(&existing.root_path) == new_root_key {
                return Err(redact_workspace_error(
                    &format!(
                        "project root already registered: {}",
                        canonical_root.display()
                    ),
                    Some(&self.state_dir),
                    &[root, canonical_root.as_path()],
                ));
            }
        }

        let mut pending = load_pending_removals(&self.state_dir).map_err(|err| {
            redact_workspace_error(
                &err,
                Some(&self.state_dir),
                &[root, canonical_root.as_path()],
            )
        })?;
        let canonical_key = diff_local::normalize_platform_path_key(&canonical_root);
        let stale_keys: Vec<String> = pending
            .iter()
            .filter(|(pending_id, pending_root_str)| {
                pending_id.as_str() == project_id
                    || root_key(Path::new(pending_root_str.as_str())).as_str()
                        == new_root_key.as_str()
                    || diff_local::normalize_platform_path_key(Path::new(pending_root_str.as_str()))
                        .as_str()
                        == canonical_key.as_str()
            })
            .map(|(pending_id, _)| pending_id.clone())
            .collect();
        if !stale_keys.is_empty() {
            let mut active_root_keys: std::collections::BTreeSet<String> =
                std::collections::BTreeSet::new();
            for other in &registry.projects {
                active_root_keys.insert(root_key(&other.root_path));
                active_root_keys.insert(diff_local::normalize_platform_path_key(&other.root_path));
            }
            let mut protected_db_keys: std::collections::BTreeSet<String> =
                std::collections::BTreeSet::new();
            for other in &registry.projects {
                for db_path in fts5_candidate_db_paths_for_root(&self.state_dir, &other.root_path) {
                    protected_db_keys.insert(diff_local::normalize_platform_path_key(&db_path));
                    for suffix in ["-wal", "-shm", "-journal"] {
                        let mut sidecar = db_path.as_os_str().to_os_string();
                        sidecar.push(suffix);
                        let sidecar_path = PathBuf::from(sidecar);
                        protected_db_keys
                            .insert(diff_local::normalize_platform_path_key(&sidecar_path));
                    }
                }
            }
            let mut stale_roots: Vec<PathBuf> = vec![canonical_root.clone()];
            for key in &stale_keys {
                if let Some(pending_root_str) = pending.get(key) {
                    stale_roots.push(PathBuf::from(pending_root_str));
                }
            }
            for stale_root in &stale_roots {
                if active_root_keys.contains(root_key(stale_root).as_str())
                    || active_root_keys
                        .contains(diff_local::normalize_platform_path_key(stale_root).as_str())
                {
                    // The root still belongs to an active project: clear only the
                    // tombstone entry and never touch its database or sidecars.
                    continue;
                }
                for db_path in fts5_candidate_db_paths_for_root(&self.state_dir, stale_root) {
                    let mut candidates = vec![db_path.clone()];
                    for suffix in ["-wal", "-shm", "-journal"] {
                        let mut os = db_path.as_os_str().to_os_string();
                        os.push(suffix);
                        candidates.push(PathBuf::from(os));
                    }
                    for candidate in candidates {
                        if protected_db_keys
                            .contains(&diff_local::normalize_platform_path_key(&candidate))
                        {
                            continue;
                        }
                        let meta = match std::fs::symlink_metadata(&candidate) {
                            Ok(meta) => meta,
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(err) => {
                                return Err(redact_workspace_error(
                                    &format!(
                                        "failed to inspect stale FTS5 file {}: {err}",
                                        candidate.display()
                                    ),
                                    Some(&self.state_dir),
                                    &[root, canonical_root.as_path()],
                                ));
                            }
                        };
                        if meta.file_type().is_symlink() || meta.is_dir() {
                            continue;
                        }
                        std::fs::remove_file(&candidate).map_err(|err| {
                            redact_workspace_error(
                                &format!(
                                    "failed to clear stale FTS5 file {}: {err}",
                                    candidate.display()
                                ),
                                Some(&self.state_dir),
                                &[root, canonical_root.as_path()],
                            )
                        })?;
                    }
                }
            }
            for key in &stale_keys {
                pending.remove(key);
            }
            save_pending_removals_atomic(&self.state_dir, &pending).map_err(|err| {
                redact_workspace_error(
                    &err,
                    Some(&self.state_dir),
                    &[root, canonical_root.as_path()],
                )
            })?;
        }

        let clean_root = strip_verbatim_path(&canonical_root);
        let record = RegisteredProject {
            id: project_id.to_string(),
            name: name.to_string(),
            root_path: clean_root,
            volume_hint: None,
            paused: false,
            mount_state: MountState::Online,
            rules: Vec::new(),
            snapshots: Vec::new(),
        };
        registry.projects.push(record.clone());
        registry.save_atomic(&registry_path).map_err(|err| {
            redact_workspace_error(
                &err,
                Some(&self.state_dir),
                &[root, canonical_root.as_path()],
            )
        })?;
        self.cancel_flags
            .insert(project_id.to_string(), Arc::new(AtomicBool::new(false)));
        Ok(record)
    }

    /// Appends a no-scan exclusion rule for a project and invalidates its cached watcher.
    pub fn add_no_scan_exclusion(&mut self, project_id: &str, pattern: &str) -> Result<(), String> {
        let trimmed = pattern.trim();
        let normalized_pattern = if trimmed == "./" { "." } else { trimmed };
        let registry_path = self.registry_path();
        let mut registry = WorkspaceRegistry::load_or_default(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        if registry.project(project_id).is_none() {
            return Err(redact_workspace_error(
                &format!("project not registered: {project_id}"),
                Some(&self.state_dir),
                &[],
            ));
        }
        registry
            .add_exclusion_rule(project_id, ExclusionKind::NoScan, normalized_pattern)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        registry
            .save_atomic(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        let _ = self.watchers.remove(project_id);
        Ok(())
    }

    /// Pauses a registered project, stopping its watcher and bumping its epoch.
    pub fn pause_project(&mut self, project_id: &str) -> Result<(), String> {
        let registry_path = self.registry_path();
        let mut registry = WorkspaceRegistry::load_or_default(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        if registry.project(project_id).is_none() {
            return Err(redact_workspace_error(
                &format!("project not registered: {project_id}"),
                Some(&self.state_dir),
                &[],
            ));
        }
        registry
            .set_paused(project_id, true)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        registry
            .save_atomic(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        if let Some(mut w) = self.watchers.remove(project_id) {
            let _ = w.stop();
        }
        self.project_epochs
            .entry(project_id.to_string())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Resumes a paused project and invalidates any cached watcher.
    pub fn resume_project(&mut self, project_id: &str) -> Result<(), String> {
        let registry_path = self.registry_path();
        let mut registry = WorkspaceRegistry::load_or_default(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        if registry.project(project_id).is_none() {
            return Err(redact_workspace_error(
                &format!("project not registered: {project_id}"),
                Some(&self.state_dir),
                &[],
            ));
        }
        registry
            .set_paused(project_id, false)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        registry
            .save_atomic(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        if let Some(mut w) = self.watchers.remove(project_id) {
            let _ = w.stop();
        }
        Ok(())
    }

    /// Returns the cancel flag, epoch counter, and current epoch for a project commit guard.
    pub fn project_commit_guard(
        &mut self,
        project_id: &str,
    ) -> (Arc<AtomicBool>, Arc<AtomicU64>, u64) {
        let cancel = self
            .cancel_flags
            .entry(project_id.to_string())
            .or_insert_with(|| Arc::new(AtomicBool::new(false)))
            .clone();
        let epoch_arc = self
            .project_epochs
            .entry(project_id.to_string())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone();
        let expected_epoch = epoch_arc.load(Ordering::SeqCst);
        (cancel, epoch_arc, expected_epoch)
    }

    fn cleanup_orphan_db_if_unregistered(
        state_dir: &Path,
        registry_path: &Path,
        project_id: &str,
        db_path: &Path,
    ) {
        let pending = load_pending_removals(state_dir).unwrap_or_default();
        let registry = WorkspaceRegistry::load_or_default(registry_path).ok();
        let registered = registry
            .as_ref()
            .and_then(|reg| reg.project(project_id))
            .is_some();
        if registered && !pending.contains_key(project_id) {
            return;
        }
        if let Some(reg) = registry.as_ref() {
            let target_key = root_key(db_path);
            for project in &reg.projects {
                if project.id == project_id || pending.contains_key(&project.id) {
                    continue;
                }
                let used = fts5_candidate_db_paths_for_root(state_dir, &project.root_path)
                    .iter()
                    .any(|candidate| root_key(candidate) == target_key);
                if used {
                    return;
                }
            }
        }
        let base = db_path.as_os_str().to_os_string();
        let mut candidates = vec![db_path.to_path_buf()];
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut os = base.clone();
            os.push(suffix);
            candidates.push(std::path::PathBuf::from(os));
        }
        for path in candidates {
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if is_symlink_or_reparse(&meta) || !meta.is_file() {
                    continue;
                }
                let _ = fs::remove_file(&path);
            }
        }
    }

    /// Synchronizes a single project's FTS5 index with pre-commit authorization checks.
    pub fn sync_project(
        &mut self,
        project_id: &str,
        mode: FtsSyncMode,
    ) -> Result<IncrementalIndexStats, String> {
        self.sync_project_with_before_commit_hook(project_id, mode, None)
    }

    fn sync_project_with_before_commit_hook(
        &mut self,
        project_id: &str,
        mode: FtsSyncMode,
        test_hook: Option<Box<dyn FnOnce() + Send>>,
    ) -> Result<IncrementalIndexStats, String> {
        let state_dir = self.state_dir.clone();
        let registry_path = self.registry_path();
        let registry = WorkspaceRegistry::load_or_default(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&state_dir), &[]))?;
        let project = registry.project(project_id).ok_or_else(|| {
            redact_workspace_error(
                &format!("project not registered: {project_id}"),
                Some(&state_dir),
                &[],
            )
        })?;
        if project.paused || project.mount_state == MountState::Archived {
            return Err(redact_workspace_error(
                &format!("project is not active: {project_id}"),
                Some(&state_dir),
                &[],
            ));
        }
        let root = project.root_path.clone();
        let no_scan_patterns: Vec<String> = project
            .rules
            .iter()
            .filter(|rule| rule.enabled && rule.kind == ExclusionKind::NoScan)
            .map(|rule| rule.pattern.clone())
            .collect();
        let extra_roots: [&Path; 1] = [root.as_path()];

        let pending = load_pending_removals(&state_dir)
            .map_err(|err| redact_workspace_error(&err, Some(&state_dir), &extra_roots))?;
        if pending.contains_key(project_id) {
            return Err(redact_workspace_error(
                &format!("project removed during sync: {project_id}"),
                Some(&state_dir),
                &extra_roots,
            ));
        }

        let (cancel, epoch_arc, expected_epoch) = self.project_commit_guard(project_id);
        if cancel.load(Ordering::SeqCst) {
            return Err(redact_workspace_error(
                &format!("sync cancelled for project: {project_id}"),
                Some(&state_dir),
                &extra_roots,
            ));
        }

        let db_path = fts5_db_path_for_root(&state_dir, &root);
        let db_existed_before = db_path.exists();
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                redact_workspace_error(
                    &format!(
                        "failed to create fts5 directory {}: {err}",
                        parent.display()
                    ),
                    Some(&state_dir),
                    &extra_roots,
                )
            })?;
        }
        let options = FtsSyncOptions {
            mode,
            exclude_prefixes: no_scan_patterns,
        };

        let cancel_for_guard = cancel.clone();
        let guard_project_id = project_id.to_string();
        let guard_state_dir = state_dir.clone();
        let guard_registry_path = registry_path.clone();
        let expected_root_key = root_key(&root);
        let mut test_hook = test_hook;
        let mut index = Fts5WorkspaceIndex::open(&db_path)
            .map_err(|err| redact_workspace_error(&err, Some(&state_dir), &extra_roots))?;
        let sync_result = index.sync_directory_with_guard(
            &root,
            &options,
            Some(cancel.as_ref()),
            Some(move || {
                if let Some(hook) = test_hook.take() {
                    hook();
                }
                if cancel_for_guard.load(Ordering::SeqCst) {
                    return Err(format!("sync cancelled for project: {guard_project_id}"));
                }
                if epoch_arc.load(Ordering::SeqCst) != expected_epoch {
                    return Err(format!(
                        "project epoch changed during sync: {guard_project_id}"
                    ));
                }
                let pending = load_pending_removals(&guard_state_dir)?;
                if pending.contains_key(&guard_project_id) {
                    return Err(format!("project removed during sync: {guard_project_id}"));
                }
                let latest = WorkspaceRegistry::load_or_default(&guard_registry_path)?;
                let current = latest
                    .project(&guard_project_id)
                    .ok_or_else(|| format!("project removed during sync: {guard_project_id}"))?;
                if current.paused || current.mount_state == MountState::Archived {
                    return Err(format!(
                        "project authorization revoked during sync: {guard_project_id}"
                    ));
                }
                if root_key(&current.root_path) != expected_root_key {
                    return Err(format!(
                        "project root changed during sync: {guard_project_id}"
                    ));
                }
                Ok(())
            }),
        );
        match sync_result {
            Ok(stats) => Ok(stats),
            Err(err) => {
                drop(index);
                let pending_after = load_pending_removals(&state_dir).unwrap_or_default();
                let still_active = WorkspaceRegistry::load_or_default(&registry_path)
                    .ok()
                    .and_then(|reg| {
                        reg.project(project_id)
                            .map(|p| !p.paused && p.mount_state != MountState::Archived)
                    })
                    .unwrap_or(false);
                if !db_existed_before || !still_active || pending_after.contains_key(project_id) {
                    Self::cleanup_orphan_db_if_unregistered(
                        &state_dir,
                        &registry_path,
                        project_id,
                        &db_path,
                    );
                }
                Err(redact_workspace_error(&err, Some(&state_dir), &extra_roots))
            }
        }
    }

    /// Synchronizes all active projects using incremental stamp mode.
    pub fn sync_all_routine(&mut self) -> Result<BTreeMap<String, IncrementalIndexStats>, String> {
        let registry = WorkspaceRegistry::load_or_default(&self.registry_path())
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        let active_ids: Vec<String> = registry
            .projects
            .iter()
            .filter(|project| !project.paused && project.mount_state != MountState::Archived)
            .map(|project| project.id.clone())
            .collect();
        let mut results = BTreeMap::new();
        for project_id in active_ids {
            let stats = self.sync_project(&project_id, FtsSyncMode::IncrementalStamp)?;
            results.insert(project_id, stats);
        }
        Ok(results)
    }

    /// Re-verifies a project's FTS5 index using force hash verification.
    pub fn reverify_project(&mut self, project_id: &str) -> Result<IncrementalIndexStats, String> {
        self.sync_project(project_id, FtsSyncMode::ForceHashVerify)
    }

    /// Polls a project's OS watcher and applies incremental watcher changes to its FTS5 index.
    pub fn poll_project_watch(
        &mut self,
        project_id: &str,
        mode: WatchVerifyMode,
    ) -> Result<IncrementalIndexStats, String> {
        let state_dir = self.state_dir.clone();
        let registry_path = self.registry_path();
        let registry = WorkspaceRegistry::load_or_default(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&state_dir), &[]))?;
        let project = registry.project(project_id).ok_or_else(|| {
            redact_workspace_error(
                &format!("project not registered: {project_id}"),
                Some(&state_dir),
                &[],
            )
        })?;
        if project.paused || project.mount_state == MountState::Archived {
            return Err(redact_workspace_error(
                &format!("project is not active: {project_id}"),
                Some(&state_dir),
                &[],
            ));
        }
        let root = project.root_path.clone();
        let no_scan_patterns: Vec<String> = project
            .rules
            .iter()
            .filter(|rule| rule.enabled && rule.kind == ExclusionKind::NoScan)
            .map(|rule| rule.pattern.clone())
            .collect();
        let extra_roots: [&Path; 1] = [root.as_path()];

        let pending = load_pending_removals(&state_dir)
            .map_err(|err| redact_workspace_error(&err, Some(&state_dir), &extra_roots))?;
        if pending.contains_key(project_id) {
            return Err(redact_workspace_error(
                &format!("project removed during watch: {project_id}"),
                Some(&state_dir),
                &extra_roots,
            ));
        }

        let fts_mode = match mode {
            WatchVerifyMode::IncrementalStamp => FtsSyncMode::IncrementalStamp,
            WatchVerifyMode::ForceHashVerify => FtsSyncMode::ForceHashVerify,
        };

        if is_full_root_excluded(&no_scan_patterns) {
            return self.sync_project(project_id, fts_mode);
        }

        let (cancel, epoch_arc, expected_epoch) = self.project_commit_guard(project_id);
        if cancel.load(Ordering::SeqCst) {
            return Err(redact_workspace_error(
                &format!("project sync cancelled: {project_id}"),
                Some(&state_dir),
                &extra_roots,
            ));
        }
        let db_path = fts5_db_path_for_root(&state_dir, &root);
        let db_existed_before = db_path.exists();

        if !self.watchers.contains_key(project_id) {
            let watcher = LiveOsDirectoryWatcher::with_subscription_id(
                project_id,
                &root,
                no_scan_patterns.clone(),
                None,
            )
            .map_err(|e| {
                redact_workspace_error(
                    &format!("create watcher: {e:?}"),
                    Some(&state_dir),
                    &extra_roots,
                )
            })?;
            self.watchers.insert(project_id.to_string(), watcher);
        }

        let changes = {
            let watcher = self.watchers.get_mut(project_id).ok_or_else(|| {
                redact_workspace_error(
                    &format!("watcher not available: {project_id}"),
                    Some(&state_dir),
                    &extra_roots,
                )
            })?;
            watcher.poll_once_with_mode(mode).map_err(|e| {
                redact_workspace_error(
                    &format!("watch poll: {e:?}"),
                    Some(&state_dir),
                    &extra_roots,
                )
            })?
        };

        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                redact_workspace_error(
                    &format!(
                        "failed to create fts5 directory {}: {err}",
                        parent.display()
                    ),
                    Some(&state_dir),
                    &extra_roots,
                )
            })?;
        }
        let expected_root_key = root_key(&root);
        let before_commit = || -> Result<(), String> {
            if cancel.load(Ordering::SeqCst) {
                return Err(format!("project sync cancelled: {project_id}"));
            }
            if epoch_arc.load(Ordering::SeqCst) != expected_epoch {
                return Err(format!("project epoch changed: {project_id}"));
            }
            let pending = load_pending_removals(&state_dir)?;
            if pending.contains_key(project_id) {
                return Err(format!("project removed during watch: {project_id}"));
            }
            let fresh = WorkspaceRegistry::load_or_default(&registry_path)?;
            let active = fresh
                .project(project_id)
                .ok_or_else(|| format!("project not registered: {project_id}"))?;
            if active.paused || active.mount_state == MountState::Archived {
                return Err(format!("project is not active: {project_id}"));
            }
            if root_key(&active.root_path) != expected_root_key {
                return Err(format!("project root changed: {project_id}"));
            }
            Ok(())
        };

        let mut index = Fts5WorkspaceIndex::open(&db_path)
            .map_err(|err| redact_workspace_error(&err, Some(&state_dir), &extra_roots))?;
        let apply_result = index.apply_watch_changes_with_guard(
            &root,
            &changes,
            &FtsSyncOptions {
                mode: fts_mode,
                exclude_prefixes: no_scan_patterns,
            },
            Some(cancel.as_ref()),
            Some(before_commit),
        );
        match apply_result {
            Ok(stats) => Ok(stats),
            Err(err) => {
                drop(index);
                let pending_after = load_pending_removals(&state_dir).unwrap_or_default();
                let still_active = WorkspaceRegistry::load_or_default(&registry_path)
                    .ok()
                    .and_then(|reg| {
                        reg.project(project_id)
                            .map(|p| !p.paused && p.mount_state != MountState::Archived)
                    })
                    .unwrap_or(false);
                if !db_existed_before || !still_active || pending_after.contains_key(project_id) {
                    Self::cleanup_orphan_db_if_unregistered(
                        &state_dir,
                        &registry_path,
                        project_id,
                        &db_path,
                    );
                }
                Err(redact_workspace_error(&err, Some(&state_dir), &extra_roots))
            }
        }
    }

    /// Searches only projects authorized by the latest on-disk workspace registry.
    pub fn search_authorized(
        &self,
        query: &str,
        scope_project_id: Option<&str>,
        include_deleted: bool,
        include_old_values: bool,
        limit: usize,
    ) -> Result<WorkspaceSearchResult, String> {
        let registry = WorkspaceRegistry::load_or_default(&self.registry_path())
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        let pending = load_pending_removals(&self.state_dir)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        let mut authorized_map: BTreeMap<String, (&RegisteredProject, Vec<String>)> =
            BTreeMap::new();
        for project in &registry.projects {
            if project.paused || project.mount_state == MountState::Archived {
                continue;
            }
            if pending.contains_key(&project.id) {
                continue;
            }
            let no_scan: Vec<String> = project
                .rules
                .iter()
                .filter(|rule| rule.enabled && rule.kind == ExclusionKind::NoScan)
                .map(|rule| rule.pattern.clone())
                .collect();
            if is_full_root_excluded(&no_scan) {
                continue;
            }
            authorized_map.insert(project.id.clone(), (project, no_scan));
        }
        let authorized_project_count = authorized_map.len();

        if query.trim().is_empty() || limit == 0 {
            return Ok(WorkspaceSearchResult {
                query: query.to_string(),
                authorized_project_count,
                hits: Vec::new(),
                truncated: false,
            });
        }

        let entries: Vec<(&RegisteredProject, &Vec<String>)> = match scope_project_id {
            Some(scope) => authorized_map
                .get(scope)
                .into_iter()
                .map(|(project, no_scan)| (*project, no_scan))
                .collect(),
            None => authorized_map
                .values()
                .map(|(project, no_scan)| (*project, no_scan))
                .collect(),
        };

        let mut hits: Vec<WorkspaceSearchHit> = Vec::new();
        for (project, no_scan) in entries {
            let db_path = fts5_db_path_for_root(&self.state_dir, &project.root_path);
            if !db_path.is_file() {
                continue;
            }
            let index = Fts5WorkspaceIndex::open(&db_path)
                .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
            let search_hits = index
                .search_with_history(query, limit.saturating_add(1), include_deleted)
                .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
            for hit in search_hits {
                if !is_safe_contained_rel_path(&hit.rel_path) {
                    continue;
                }
                if is_excluded_rel(&hit.rel_path, no_scan) {
                    continue;
                }
                hits.push(WorkspaceSearchHit {
                    project_id: project.id.clone(),
                    rel_path: hit.rel_path,
                    source: if hit.deleted_history {
                        "fts5_deleted".to_string()
                    } else {
                        "fts5_active".to_string()
                    },
                    snippet: hit.snippet,
                    score_or_rank: hit.score_millis,
                    content_digest: hit.content_revision,
                });
            }
        }

        if include_old_values {
            let change_index = WorkspaceChangeIndex::load_or_default(&self.state_dir);
            let old_hits = change_index.search_current_and_old(query, scope_project_id, None);
            for hit in old_hits {
                if !is_safe_contained_rel_path(&hit.rel_path) {
                    continue;
                }
                let Some((_, no_scan)) = authorized_map.get(&hit.project_id) else {
                    continue;
                };
                if is_excluded_rel(&hit.rel_path, no_scan) {
                    continue;
                }
                hits.push(WorkspaceSearchHit {
                    project_id: hit.project_id,
                    rel_path: hit.rel_path,
                    source: "change_index_old_value".to_string(),
                    snippet: hit.excerpt,
                    score_or_rank: 0,
                    content_digest: hit.revision.as_str().to_string(),
                });
            }
        }

        hits.retain(|hit| authorized_map.contains_key(&hit.project_id));
        hits.sort_by(|a, b| {
            b.score_or_rank
                .cmp(&a.score_or_rank)
                .then_with(|| a.project_id.cmp(&b.project_id))
                .then_with(|| a.rel_path.cmp(&b.rel_path))
                .then_with(|| a.source.cmp(&b.source))
                .then_with(|| a.snippet.cmp(&b.snippet))
        });
        let truncated = hits.len() > limit;
        hits.truncate(limit);

        Ok(WorkspaceSearchResult {
            query: query.to_string(),
            authorized_project_count,
            hits,
            truncated,
        })
    }

    /// Removes a project and all derived state without touching user source directories or shared stores.
    pub fn remove_project_cascade(
        &mut self,
        project_id: &str,
    ) -> Result<ProjectRemovalReceipt, String> {
        if let Some(flag) = self.cancel_flags.get(project_id) {
            flag.store(true, Ordering::SeqCst);
        } else {
            self.cancel_flags
                .insert(project_id.to_string(), Arc::new(AtomicBool::new(true)));
        }
        if let Some(epoch) = self.project_epochs.get(project_id) {
            epoch.fetch_add(1, Ordering::SeqCst);
        } else {
            self.project_epochs
                .insert(project_id.to_string(), Arc::new(AtomicU64::new(1)));
        }
        if let Some(mut watcher) = self.watchers.remove(project_id) {
            let _ = &mut watcher;
            let _ = watcher.stop();
            drop(watcher);
        }

        let registry_path = self.registry_path();
        let mut pending = load_pending_removals(&self.state_dir)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &[]))?;
        let pending_roots: Vec<PathBuf> = pending.values().map(PathBuf::from).collect();
        let pending_refs: Vec<&Path> = pending_roots.iter().map(|p| p.as_path()).collect();
        let mut registry = WorkspaceRegistry::load_or_default(&registry_path)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &pending_refs))?;
        let had_pending_tombstone = pending.contains_key(project_id);
        let removed_root: Option<PathBuf> = registry
            .project(project_id)
            .map(|p| p.root_path.clone())
            .or_else(|| pending.get(project_id).map(PathBuf::from));
        if let Some(ref root) = removed_root {
            pending.insert(project_id.to_string(), root.to_string_lossy().to_string());
        }
        let mut known_roots: Vec<PathBuf> = Vec::new();
        for p in &registry.projects {
            known_roots.push(p.root_path.clone());
        }
        for v in pending.values() {
            known_roots.push(PathBuf::from(v));
        }
        if let Some(ref root) = removed_root {
            known_roots.push(root.clone());
        }
        let root_refs: Vec<&Path> = known_roots.iter().map(|p| p.as_path()).collect();
        if removed_root.is_some() {
            save_pending_removals_atomic(&self.state_dir, &pending)
                .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &root_refs))?;
        }
        let removed_from_registry = registry.remove_project(project_id);
        if removed_from_registry {
            registry
                .save_atomic(&registry_path)
                .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &root_refs))?;
        }
        let remaining_ids: BTreeSet<String> =
            registry.projects.iter().map(|p| p.id.clone()).collect();
        let preserved_other_projects = remaining_ids.len();
        let mut remaining_root_keys: BTreeSet<String> = BTreeSet::new();
        for p in &registry.projects {
            remaining_root_keys.insert(diff_local::normalize_platform_path_key(&p.root_path));
            remaining_root_keys.insert(root_key(&p.root_path));
        }
        let mut removed_root_keys: BTreeSet<String> = BTreeSet::new();
        if let Some(ref root) = removed_root {
            removed_root_keys.insert(diff_local::normalize_platform_path_key(root));
            removed_root_keys.insert(root_key(root));
        }

        let mut removed_db_set: BTreeSet<String> = BTreeSet::new();
        if let Some(root) = removed_root.as_ref() {
            let mut other_db_paths: BTreeSet<PathBuf> = BTreeSet::new();
            for other in &registry.projects {
                for path in fts5_candidate_db_paths_for_root(&self.state_dir, &other.root_path) {
                    other_db_paths.insert(path);
                }
            }
            for db_path in fts5_candidate_db_paths_for_root(&self.state_dir, root) {
                if other_db_paths.contains(&db_path) {
                    continue;
                }
                let mut wal_path = db_path.clone().into_os_string();
                wal_path.push("-wal");
                let mut shm_path = db_path.clone().into_os_string();
                shm_path.push("-shm");
                let mut journal_path = db_path.clone().into_os_string();
                journal_path.push("-journal");
                let candidates = [
                    db_path.clone(),
                    PathBuf::from(wal_path),
                    PathBuf::from(shm_path),
                    PathBuf::from(journal_path),
                ];
                for candidate in candidates {
                    let Ok(meta) = fs::symlink_metadata(&candidate) else {
                        continue;
                    };
                    if is_symlink_or_reparse(&meta) || !meta.is_file() {
                        continue;
                    }
                    fs::remove_file(&candidate).map_err(|err| {
                        redact_workspace_error(
                            &format!("failed to remove fts5 file {}: {err}", candidate.display()),
                            Some(&self.state_dir),
                            &root_refs,
                        )
                    })?;
                    if let Some(file_name) = candidate.file_name().and_then(|name| name.to_str()) {
                        removed_db_set.insert(format!("fts5/{file_name}"));
                    }
                }
            }
        }

        let mut removed_sessions_set: BTreeSet<String> = BTreeSet::new();
        let sessions_dir = self.state_dir.join("sessions");
        if let Ok(sessions_meta) = fs::symlink_metadata(&sessions_dir) {
            if !is_symlink_or_reparse(&sessions_meta) && sessions_meta.is_dir() {
                if let Ok(entries) = fs::read_dir(&sessions_dir) {
                    for entry in entries.flatten() {
                        let entry_path = entry.path();
                        let Ok(entry_meta) = fs::symlink_metadata(&entry_path) else {
                            continue;
                        };
                        if is_symlink_or_reparse(&entry_meta) || !entry_meta.is_dir() {
                            continue;
                        }
                        let Some(dir_name) = entry_path
                            .file_name()
                            .and_then(|name| name.to_str())
                            .map(|name| name.to_string())
                        else {
                            continue;
                        };

                        let session_json_path = entry_path.join("session.json");
                        let json_meta = match fs::symlink_metadata(&session_json_path) {
                            Ok(meta) => meta,
                            Err(_) => continue,
                        };
                        if is_symlink_or_reparse(&json_meta) || !json_meta.is_file() {
                            continue;
                        }
                        let bytes = match fs::read(&session_json_path) {
                            Ok(bytes) => bytes,
                            Err(_) => continue,
                        };
                        let value = match serde_json::from_slice::<serde_json::Value>(&bytes) {
                            Ok(value) if value.is_object() => value,
                            _ => continue,
                        };
                        let session_workspace_root = value
                            .get("workspace_root")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.trim().is_empty());
                        let session_project_id = value
                            .get("project_id")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.trim().is_empty())
                            .map(|s| s.to_string());

                        let belongs = if let Some(ws_root) = session_workspace_root {
                            let ws_path = Path::new(ws_root);
                            let ws_raw = diff_local::normalize_platform_path_key(ws_path);
                            let ws_canon = root_key(ws_path);
                            if remaining_root_keys.contains(&ws_raw)
                                || remaining_root_keys.contains(&ws_canon)
                            {
                                continue;
                            }
                            removed_root_keys.contains(&ws_raw)
                                || removed_root_keys.contains(&ws_canon)
                        } else {
                            dir_name.starts_with("proj_")
                                && session_project_id.as_deref() == Some(project_id)
                                && !remaining_ids.contains(project_id)
                        };
                        if !belongs {
                            continue;
                        }

                        fs::remove_dir_all(&entry_path).map_err(|err| {
                            redact_workspace_error(
                                &format!(
                                    "failed to remove session directory {}: {err}",
                                    entry_path.display()
                                ),
                                Some(&self.state_dir),
                                &root_refs,
                            )
                        })?;
                        removed_sessions_set.insert(format!("sessions/{dir_name}"));
                    }
                }
            }
        }

        let mut change_index = WorkspaceChangeIndex::load_or_default(&self.state_dir);
        let change_index_cleaned = change_index
            .remove_project_persisted(project_id)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &root_refs))?;
        let mut alert_hub = PersistedAlertHub::load_or_default(&self.state_dir);
        let alerts_cleaned = alert_hub
            .remove_project(project_id)
            .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &root_refs))?
            > 0;
        let removed_pending_entry = pending.remove(project_id).is_some();
        if removed_pending_entry {
            save_pending_removals_atomic(&self.state_dir, &pending)
                .map_err(|err| redact_workspace_error(&err, Some(&self.state_dir), &root_refs))?;
        }
        let pending_removal_cleared = had_pending_tombstone && removed_pending_entry;

        Ok(ProjectRemovalReceipt {
            project_id: project_id.to_string(),
            removed_from_registry,
            removed_db_files: removed_db_set.into_iter().collect(),
            removed_session_dirs: removed_sessions_set.into_iter().collect(),
            change_index_cleaned,
            alerts_cleaned,
            preserved_other_projects,
            pending_removal_cleared,
        })
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fts5_search::{Fts5WorkspaceIndex, FtsSyncMode, FtsSyncOptions};
    use crate::workbench_hub::{
        MissedUpdateAlert, PersistedAlertHub, WorkspaceChangeIndex, ALERTS_STORE_FILE_NAME,
        CHANGE_INDEX_FILE_NAME,
    };
    use std::ffi::OsString;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct TempRoot {
        path: PathBuf,
    }

    impl TempRoot {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "ds_p5_2_{}_{}_{}_{}",
                tag,
                std::process::id(),
                n,
                nanos
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sidecar(db: &Path, suffix: &str) -> PathBuf {
        let mut os = OsString::from(db.as_os_str());
        os.push(suffix);
        PathBuf::from(os)
    }

    fn set_file_mtime(path: &Path, t: SystemTime) {
        let f = fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(t).unwrap();
    }

    fn hits_len(
        hub: &WorkspaceSearchHub,
        query: &str,
        scope: Option<&str>,
        include_deleted: bool,
        include_old: bool,
    ) -> usize {
        hub.search_authorized(query, scope, include_deleted, include_old, 20)
            .unwrap()
            .hits
            .len()
    }

    #[test]
    fn p5_2_remove_project_cascade_zero_zombie_after_cold_restart_and_preserves_other_and_backups()
    {
        let tmp = TempRoot::new("t1");
        let state_dir = tmp.path().join("state");
        let root_a = tmp.path().join("root_a");
        let root_b = tmp.path().join("root_b");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&root_a).unwrap();
        fs::create_dir_all(&root_b).unwrap();

        fs::write(root_a.join("alpha_note.txt"), b"AlphaCanaryUnique991").unwrap();
        fs::write(root_b.join("beta_note.txt"), b"BetaCanaryUnique772").unwrap();

        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();
        let registered_root_a = hub
            .register_project("A", "Alpha", &root_a)
            .unwrap()
            .root_path;
        hub.register_project("B", "Beta", &root_b).unwrap();
        hub.sync_project("A", FtsSyncMode::IncrementalStamp)
            .unwrap();
        hub.sync_project("B", FtsSyncMode::IncrementalStamp)
            .unwrap();

        // Pre-seed the primary db plus a dual-hash `\\?\` candidate db when present,
        // with sidecars on every seeded db path. Build candidates from the registered
        // (canonical) root so they match what cascade removes; Windows yields a
        // secondary verbatim candidate, Linux paths typically collapse to one.
        let primary_a = fts5_db_path_for_root(&state_dir, &registered_root_a);
        let candidates_a = fts5_candidate_db_paths_for_root(&state_dir, &registered_root_a);
        let twin_a = candidates_a.iter().find(|p| **p != primary_a).cloned();
        #[cfg(windows)]
        assert!(
            twin_a.is_some(),
            "expected a secondary dual-hash candidate db path for root_a, got {:?}",
            candidates_a
        );
        if let Some(twin_a) = &twin_a {
            if let Some(parent) = twin_a.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(twin_a, b"stale-dual-hash-sqlite-canary").unwrap();
        }
        for db_path in std::iter::once(&primary_a).chain(twin_a.iter()) {
            for suffix in ["-wal", "-shm", "-journal"] {
                fs::write(sidecar(db_path, suffix), b"stale-sidecar-canary").unwrap();
            }
        }

        // Session dirs for both projects.
        fs::create_dir_all(state_dir.join("sessions").join("proj_A_01")).unwrap();
        fs::create_dir_all(state_dir.join("sessions").join("proj_B_01")).unwrap();
        fs::write(
            state_dir.join("sessions/proj_A_01/session.json"),
            br#"{"project_id":"A"}"#,
        )
        .unwrap();
        fs::write(
            state_dir.join("sessions/proj_B_01/session.json"),
            br#"{"project_id":"B"}"#,
        )
        .unwrap();

        // Change index with old values for both A and B.
        let change_index_path = state_dir.join(CHANGE_INDEX_FILE_NAME);
        let mut change_index = WorkspaceChangeIndex::load_or_default(&state_dir);
        let a_old = vec![(
            "alpha_note.txt".to_string(),
            b"price = OldCanaryAlpha881".to_vec(),
        )];
        let a_new = vec![("alpha_note.txt".to_string(), b"price = NEW_VAL_A".to_vec())];
        change_index.ingest_project_files("A", &a_old, 1_700_000_000_000);
        change_index.ingest_project_files("A", &a_new, 1_700_000_000_500);
        let b_old = vec![(
            "beta_note.txt".to_string(),
            b"price = OldCanaryBeta882".to_vec(),
        )];
        let b_new = vec![("beta_note.txt".to_string(), b"price = NEW_VAL_B".to_vec())];
        change_index.ingest_project_files("B", &b_old, 1_700_000_000_000);
        change_index.ingest_project_files("B", &b_new, 1_700_000_000_500);
        drop(change_index);

        // Persisted alerts for both A and B.
        let alerts_path = state_dir.join(ALERTS_STORE_FILE_NAME);
        let mut alert_hub = PersistedAlertHub::load_or_default(&state_dir);
        alert_hub.upsert_missed_update_alerts(&[MissedUpdateAlert {
            project_id: "A".to_string(),
            rel_path: "alpha_note.txt".to_string(),
            line_number_1based: 1,
            excerpt: "AlertCanaryAlpha661".to_string(),
            expected_new_value: "NEW_VAL_A".to_string(),
            source_change_file: CHANGE_INDEX_FILE_NAME.to_string(),
        }]);
        alert_hub.upsert_missed_update_alerts(&[MissedUpdateAlert {
            project_id: "B".to_string(),
            rel_path: "beta_note.txt".to_string(),
            line_number_1based: 1,
            excerpt: "AlertCanaryBeta662".to_string(),
            expected_new_value: "NEW_VAL_B".to_string(),
            source_change_file: CHANGE_INDEX_FILE_NAME.to_string(),
        }]);
        drop(alert_hub);

        // Backups that must be byte-for-byte preserved.
        let anchor_path = state_dir.join("anchors").join("a_anchor.json");
        let vault_path = state_dir.join("history_vault").join("backup.bin");
        fs::create_dir_all(anchor_path.parent().unwrap()).unwrap();
        fs::create_dir_all(vault_path.parent().unwrap()).unwrap();
        let anchor_bytes = br#"{"anchor":"AlphaAnchorPreserve553"}"#.to_vec();
        let vault_bytes = b"HistoryVaultPreserveBinaryBlock998877".to_vec();
        fs::write(&anchor_path, &anchor_bytes).unwrap();
        fs::write(&vault_path, &vault_bytes).unwrap();
        let anchor_hash = ContentRevision::of_bytes(&anchor_bytes);
        let vault_hash = ContentRevision::of_bytes(&vault_bytes);

        // Cascade removal of A.
        let receipt = hub.remove_project_cascade("A").unwrap();
        assert!(receipt.removed_from_registry);
        assert!(
            !receipt.removed_db_files.is_empty(),
            "expected at least one removed db file"
        );
        assert!(
            receipt
                .removed_session_dirs
                .iter()
                .any(|s| s == "sessions/proj_A_01"),
            "expected sessions/proj_A_01 in removed_session_dirs: {:?}",
            receipt.removed_session_dirs
        );
        assert!(receipt.change_index_cleaned);
        assert!(receipt.alerts_cleaned);
        assert_eq!(receipt.preserved_other_projects, 1);

        for rel in &receipt.removed_db_files {
            assert!(
                !rel.contains(':'),
                "db removal path must be relative: {rel}"
            );
            assert!(
                !rel.starts_with('/'),
                "db removal path must be relative: {rel}"
            );
        }
        for rel in &receipt.removed_session_dirs {
            assert!(
                !rel.contains(':'),
                "session removal path must be relative: {rel}"
            );
            assert!(
                !rel.starts_with('/'),
                "session removal path must be relative: {rel}"
            );
        }

        // Cold restart with a brand new hub.
        drop(hub);
        let cold_hub = WorkspaceSearchHub::open(&state_dir).unwrap();

        for cand in &candidates_a {
            assert!(!cand.exists(), "candidate db survived: {}", cand.display());
            for suffix in ["-wal", "-shm", "-journal"] {
                let sc = sidecar(cand, suffix);
                assert!(!sc.exists(), "sidecar survived: {}", sc.display());
            }
        }
        assert!(
            !state_dir.join("sessions/proj_A_01").exists(),
            "sessions/proj_A_01 survived cascade removal"
        );

        assert_eq!(
            hits_len(&cold_hub, "AlphaCanaryUnique991", None, true, true),
            0
        );
        assert_eq!(
            hits_len(&cold_hub, "OldCanaryAlpha881", None, true, true),
            0
        );

        // Raw persisted index/alert files must not retain any A material.
        assert!(change_index_path.exists());
        assert!(alerts_path.exists());
        for path in [&change_index_path, &alerts_path] {
            let raw = fs::read_to_string(path).unwrap_or_default();
            for needle in ["Alpha", "OldCanaryAlpha881", "AlertCanaryAlpha661"] {
                assert!(
                    !raw.contains(needle),
                    "raw file {} still contains {:?}",
                    path.display(),
                    needle
                );
            }
        }

        // B remains fully functional (active + old values).
        assert!(hits_len(&cold_hub, "BetaCanaryUnique772", Some("B"), false, false) >= 1);
        assert!(hits_len(&cold_hub, "OldCanaryBeta882", Some("B"), true, true) >= 1);
        assert!(state_dir.join("sessions/proj_B_01/session.json").exists());

        // Backups byte-identical.
        assert_eq!(
            ContentRevision::of_bytes(&fs::read(&anchor_path).unwrap()),
            anchor_hash
        );
        assert_eq!(
            ContentRevision::of_bytes(&fs::read(&vault_path).unwrap()),
            vault_hash
        );

        // User's original directory untouched.
        assert_eq!(
            fs::read(root_a.join("alpha_note.txt")).unwrap(),
            b"AlphaCanaryUnique991"
        );
        assert_eq!(
            fs::read(root_b.join("beta_note.txt")).unwrap(),
            b"BetaCanaryUnique772"
        );
    }

    #[test]
    fn p5_2_stale_sync_blocked_by_epoch_guard_and_no_scan_hard_purges_glob_prefix_root() {
        let tmp = TempRoot::new("t2");
        let state_dir = tmp.path().join("state");
        let root_a = tmp.path().join("root_a");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&root_a).unwrap();
        fs::write(root_a.join("guard.txt"), b"GuardTokenUnique303").unwrap();

        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();
        hub.register_project("A", "A", &root_a).unwrap();

        // Scenario 1: epoch/guard mismatch aborts the commit and rolls back.
        let (cancel, epoch_arc, expected_epoch) = hub.project_commit_guard("A");
        let db_path_a = fts5_db_path_for_root(&state_dir, &root_a);
        let mut index = Fts5WorkspaceIndex::open(&db_path_a).unwrap();
        let opts = FtsSyncOptions::default();
        let sync_result = index.sync_directory_with_guard(
            &root_a,
            &opts,
            Some(cancel.as_ref()),
            Some(move || -> Result<(), String> {
                epoch_arc.fetch_add(1, Ordering::SeqCst);
                if epoch_arc.load(Ordering::SeqCst) != expected_epoch {
                    return Err("stale project epoch".to_string());
                }
                Ok(())
            }),
        );
        assert!(
            sync_result.is_err(),
            "stale sync must be rejected by the epoch guard"
        );
        drop(index);

        let reopened = Fts5WorkspaceIndex::open(&db_path_a).unwrap();
        assert_eq!(reopened.indexed_file_count().unwrap(), 0);
        assert_eq!(
            hits_len(&hub, "GuardTokenUnique303", Some("A"), true, true),
            0
        );

        // Scenario 2: NoScan exclusions physically purge prefix / glob / root matches.
        let root_n = tmp.path().join("root_n");
        fs::create_dir_all(root_n.join("private")).unwrap();
        fs::create_dir_all(root_n.join("sub")).unwrap();
        fs::write(root_n.join("keep.txt"), b"KeepVisibleToken").unwrap();
        fs::write(
            root_n.join("private").join("secret_dir.txt"),
            b"PrefixPurgeToken",
        )
        .unwrap();
        fs::write(root_n.join("sub").join("hidden.secret"), b"GlobPurgeToken").unwrap();

        hub.register_project("N", "N", &root_n).unwrap();
        hub.sync_project("N", FtsSyncMode::IncrementalStamp)
            .unwrap();

        assert_eq!(
            hits_len(&hub, "KeepVisibleToken", Some("N"), false, false),
            1
        );
        assert_eq!(
            hits_len(&hub, "PrefixPurgeToken", Some("N"), false, false),
            1
        );
        assert_eq!(hits_len(&hub, "GlobPurgeToken", Some("N"), false, false), 1);

        // Prefix exclusion.
        hub.add_no_scan_exclusion("N", "private/").unwrap();
        hub.reverify_project("N").unwrap();
        assert_eq!(
            hits_len(&hub, "PrefixPurgeToken", Some("N"), false, false),
            0
        );
        assert_eq!(hits_len(&hub, "PrefixPurgeToken", Some("N"), true, true), 0);
        assert_eq!(
            hits_len(&hub, "KeepVisibleToken", Some("N"), false, false),
            1
        );
        assert_eq!(hits_len(&hub, "GlobPurgeToken", Some("N"), false, false), 1);

        // Glob exclusion.
        hub.add_no_scan_exclusion("N", "*.secret").unwrap();
        hub.reverify_project("N").unwrap();
        assert_eq!(hits_len(&hub, "GlobPurgeToken", Some("N"), false, false), 0);
        assert_eq!(hits_len(&hub, "GlobPurgeToken", Some("N"), true, true), 0);
        assert_eq!(
            hits_len(&hub, "KeepVisibleToken", Some("N"), false, false),
            1
        );

        // Root exclusion purges everything.
        hub.add_no_scan_exclusion("N", ".").unwrap();
        hub.reverify_project("N").unwrap();
        let idx_n = Fts5WorkspaceIndex::open(&fts5_db_path_for_root(&state_dir, &root_n)).unwrap();
        assert_eq!(idx_n.indexed_file_count().unwrap(), 0);
        assert_eq!(idx_n.soft_deleted_file_count().unwrap(), 0);
        assert_eq!(
            hits_len(&hub, "KeepVisibleToken", Some("N"), false, false),
            0
        );
        assert_eq!(hits_len(&hub, "KeepVisibleToken", Some("N"), true, true), 0);
    }

    #[test]
    fn p5_2_routine_incremental_vs_explicit_reverify_catches_g19_same_len_same_mtime() {
        let tmp = TempRoot::new("t3");
        let state_dir = tmp.path().join("state");
        let root_g = tmp.path().join("root_g");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&root_g).unwrap();

        let g19 = root_g.join("g19.txt");
        fs::write(&g19, b"AlphaToken1234").unwrap();
        let fixed_mtime = SystemTime::now()
            .checked_sub(Duration::from_secs(3600))
            .unwrap_or_else(|| SystemTime::now() - Duration::from_secs(3600));
        set_file_mtime(&g19, fixed_mtime);

        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();
        hub.register_project("G", "G", &root_g).unwrap();
        hub.sync_all_routine().unwrap();

        assert_eq!(hits_len(&hub, "Alpha*", Some("G"), false, false), 1);
        assert_eq!(hits_len(&hub, "Omega*", Some("G"), false, false), 0);

        // Same length (14 bytes) and identical mtime: incremental stamp must skip it.
        fs::write(&g19, b"OmegaToken1234").unwrap();
        set_file_mtime(&g19, fixed_mtime);

        hub.sync_all_routine().unwrap();
        assert_eq!(hits_len(&hub, "Alpha*", Some("G"), false, false), 1);
        assert_eq!(hits_len(&hub, "Omega*", Some("G"), false, false), 0);

        // ForceHashVerify must detect the swap.
        hub.reverify_project("G").unwrap();
        assert_eq!(hits_len(&hub, "Alpha*", Some("G"), false, false), 0);
        assert_eq!(hits_len(&hub, "Omega*", Some("G"), false, false), 1);
    }

    #[test]
    fn p5_2_negative_nonexistent_remove_empty_registry_injection_and_depth_retention() {
        let tmp = TempRoot::new("t4");
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();

        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();

        // Empty registry search: zero hits, zero authorized projects, no error.
        let empty = hub
            .search_authorized("anything", None, true, true, 10)
            .unwrap();
        assert!(empty.hits.is_empty());
        assert_eq!(empty.authorized_project_count, 0);

        // Register and sync P, then remove a nonexistent project id.
        let root_p = tmp.path().join("root_p");
        fs::create_dir_all(&root_p).unwrap();
        fs::write(root_p.join("peacock.txt"), b"PeacockToken555").unwrap();
        hub.register_project("P", "P", &root_p).unwrap();
        hub.sync_project("P", FtsSyncMode::IncrementalStamp)
            .unwrap();

        let receipt = hub.remove_project_cascade("NONEXISTENT_ID").unwrap();
        assert!(!receipt.removed_from_registry);
        assert_eq!(receipt.preserved_other_projects, 1);
        assert!(hits_len(&hub, "PeacockToken555", Some("P"), false, false) >= 1);

        // Empty / whitespace / injection-shaped queries must never error.
        let empty_queries = ["", "   ", "***", "()"];
        for q in empty_queries {
            let res = hub.search_authorized(q, Some("P"), true, true, 20).unwrap();
            assert!(res.hits.is_empty(), "query {:?} should yield empty hits", q);
        }
        let injection_queries = ["\"a\" OR b* NEAR/2 (body:^c) ***", "AND", "NOT", "NEAR"];
        for q in injection_queries {
            let res = hub.search_authorized(q, Some("P"), true, true, 20);
            assert!(res.is_ok(), "query {:?} must not error", q);
        }

        // Depth retention: manual FTS row beyond MAX_WATCH_DEPTH must survive reverify.
        let max_depth = diff_local::watch_monitor::MAX_WATCH_DEPTH;
        let mut deep_dir = fs::canonicalize(&root_p).unwrap_or_else(|_| root_p.clone());
        for _ in 0..(max_depth + 1) {
            deep_dir.push("a");
        }
        fs::create_dir_all(&deep_dir).unwrap();
        fs::write(deep_dir.join("deep.txt"), b"DeepRetainedToken777").unwrap();

        let deep_rel = format!("{}deep.txt", "a/".repeat(max_depth + 1));
        let db_path_p = fts5_db_path_for_root(&state_dir, &root_p);
        {
            let conn = rusqlite::Connection::open(&db_path_p).unwrap();
            conn.execute(
                "INSERT INTO indexed_files \
                 (rel_path, size_bytes, modified_nanos, content_digest, doc_kind, metadata_only, is_deleted) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, 0)",
                rusqlite::params![deep_rel, 20i64, 0i64, "deep-hash-777", "text"],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO chunks_store \
                 (chunk_id, rel_path, container_or_sheet, page_or_row, doc_kind, snippet) \
                 VALUES (900001, ?1, '', '', 'text', 'DeepRetainedToken777')",
                rusqlite::params![deep_rel],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO fts_chunks (chunk_id, body) VALUES (900001, 'DeepRetainedToken777')",
                rusqlite::params![],
            )
            .unwrap();
        }

        let stats = hub.reverify_project("P").unwrap();
        assert!(
            stats.skipped_unreadable_or_truncated >= 1,
            "expected depth-skipped entries to be counted, got {:?}",
            stats
        );
        assert!(
            hits_len(&hub, "DeepRetainedToken777", Some("P"), true, true) >= 1,
            "deep historical row must not be purged"
        );
        assert!(hits_len(&hub, "PeacockToken555", Some("P"), false, false) >= 1);

        // Cleanup the over-depth tree explicitly (long-path safe).
        let canonical_root_p = fs::canonicalize(&root_p).unwrap_or_else(|_| root_p.clone());
        let _ = fs::remove_dir_all(canonical_root_p);
    }

    #[test]
    fn p5_rework1_b2_session_removal_checks_workspace_root_and_protects_colliding_prefix() {
        let base = std::env::temp_dir().join(format!(
            "diff_sdk_ws_search_p5_rework1_b2_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("state");
        let root_a = base.join("root_a");
        let root_b = base.join("root_b");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&root_a).unwrap();
        fs::create_dir_all(&root_b).unwrap();

        #[allow(unused_mut)]
        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();
        hub.register_project("A", "Alpha", &root_a).unwrap();
        hub.register_project("B", "Beta", &root_b).unwrap();

        let sessions_dir = state_dir.join("sessions");

        let real_dir = sessions_dir.join("proj_alpha_real_9f8e7d6c");
        fs::create_dir_all(&real_dir).unwrap();
        fs::write(
            real_dir.join("session.json"),
            serde_json::json!({"workspace_root": fs::canonicalize(&root_a).unwrap()}).to_string(),
        )
        .unwrap();

        let belongs_b_dir = sessions_dir.join("proj_A_belongs_to_b");
        fs::create_dir_all(&belongs_b_dir).unwrap();
        fs::write(
            belongs_b_dir.join("session.json"),
            serde_json::json!({
                "workspace_root": fs::canonicalize(&root_b).unwrap(),
                "project_id": "B"
            })
            .to_string(),
        )
        .unwrap();

        let corrupt_dir = sessions_dir.join("proj_A_corrupt");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("session.json"), b"{not valid json").unwrap();

        let no_json_dir = sessions_dir.join("proj_A_no_json");
        fs::create_dir_all(&no_json_dir).unwrap();
        fs::write(no_json_dir.join("keep.txt"), b"keep").unwrap();

        let receipt = hub.remove_project_cascade("A").unwrap();

        assert!(
            !real_dir.exists(),
            "session dir whose workspace_root matches A must be removed"
        );
        assert!(
            receipt
                .removed_session_dirs
                .iter()
                .any(|p| p.ends_with("proj_alpha_real_9f8e7d6c")),
            "receipt must record the removed session dir"
        );
        assert!(
            belongs_b_dir.exists(),
            "session dir belonging to B must not be removed"
        );
        assert!(
            corrupt_dir.exists(),
            "session dir with corrupt JSON must not be removed"
        );
        assert!(
            no_json_dir.exists(),
            "session dir without session.json must not be removed"
        );

        drop(hub);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn p5_rework1_b4_pending_removal_tombstone_recovers_orphan_db_on_retry() {
        let base = std::env::temp_dir().join(format!(
            "diff_sdk_ws_search_p5_rework1_b4_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("state");
        let root_a = base.join("root_a");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&root_a).unwrap();
        fs::write(root_a.join("doc.txt"), b"orphan token").unwrap();

        #[allow(unused_mut)]
        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();
        hub.register_project("A", "Alpha", &root_a).unwrap();
        let _ = hub.sync_project("A", FtsSyncMode::ForceHashVerify).unwrap();

        let db = fts5_db_path_for_root(&state_dir, &root_a);
        assert!(db.exists(), "expected primary sqlite db after sync");
        fs::write(sidecar(&db, "-wal"), b"wal").unwrap();
        fs::write(sidecar(&db, "-shm"), b"shm").unwrap();
        fs::write(sidecar(&db, "-journal"), b"journal").unwrap();

        drop(hub);

        let root_a_canon = fs::canonicalize(&root_a)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        fs::write(
            state_dir.join(PENDING_REMOVALS_FILE_NAME),
            serde_json::json!({"A": root_a_canon}).to_string(),
        )
        .unwrap();

        let registry_path = state_dir.join("workspace_registry.json");
        let mut registry = WorkspaceRegistry::load_or_default(&registry_path).unwrap();
        let _ = registry.remove_project("A");
        registry.save_atomic(&registry_path).unwrap();

        #[allow(unused_mut)]
        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();
        assert!(
            hub.sync_project("A", FtsSyncMode::ForceHashVerify).is_err(),
            "removed project must not resync"
        );
        assert_eq!(hits_len(&hub, "orphan", None, true, true), 0);

        let receipt = hub.remove_project_cascade("A").unwrap();

        assert!(!db.exists(), "orphan primary sqlite db must be removed");
        assert!(
            !sidecar(&db, "-wal").exists(),
            "orphan -wal must be removed"
        );
        assert!(
            !sidecar(&db, "-shm").exists(),
            "orphan -shm must be removed"
        );
        assert!(
            !sidecar(&db, "-journal").exists(),
            "orphan -journal must be removed"
        );
        assert!(
            !receipt.removed_db_files.is_empty(),
            "receipt must record removed orphan db files"
        );

        let pending_path = state_dir.join(PENDING_REMOVALS_FILE_NAME);
        if pending_path.exists() {
            let pending = fs::read_to_string(&pending_path).unwrap();
            assert!(
                !pending.contains("\"A\""),
                "pending_removals.json must no longer mention A: {pending}"
            );
        }

        drop(hub);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn p5_rework1_b5_multithreaded_barrier_stale_sync_blocked_and_no_empty_db_left() {
        let base = std::env::temp_dir().join(format!(
            "diff_sdk_ws_search_p5_rework1_b5_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("state");
        let root_a = base.join("root_a");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&root_a).unwrap();
        fs::write(root_a.join("race.txt"), b"RaceToken999").unwrap();

        #[allow(unused_mut)]
        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();
        hub.register_project("A", "Alpha", &root_a).unwrap();

        let db = fts5_db_path_for_root(&state_dir, &root_a);
        assert!(!db.exists(), "db must not exist before the first sync");

        let enter_barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let resume_barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let state_dir_bg = state_dir.clone();
        let enter_bg = std::sync::Arc::clone(&enter_barrier);
        let resume_bg = std::sync::Arc::clone(&resume_barrier);

        let handle = std::thread::spawn(move || {
            #[allow(unused_mut)]
            let mut bg_hub = match WorkspaceSearchHub::open(&state_dir_bg) {
                Ok(hub) => hub,
                Err(e) => return Err(e.to_string()),
            };
            bg_hub.sync_project_with_before_commit_hook(
                "A",
                FtsSyncMode::ForceHashVerify,
                Some(Box::new(move || {
                    let _ = enter_bg.wait();
                    let _ = resume_bg.wait();
                })),
            )
        });

        let _ = enter_barrier.wait();
        let first_remove = hub.remove_project_cascade("A");
        let _ = resume_barrier.wait();

        let bg_res = handle.join().unwrap();
        assert!(
            bg_res.is_err(),
            "stale background sync must fail after project removal"
        );
        if first_remove.is_err() {
            // On Windows, finish clearing the pending_removals tombstone once the background thread releases its SQLite handle.
            hub.remove_project_cascade("A").unwrap();
        }

        assert!(!db.exists(), "no empty/orphan sqlite db may remain");
        assert!(!sidecar(&db, "-wal").exists(), "no -wal may remain");
        assert!(!sidecar(&db, "-shm").exists(), "no -shm may remain");
        assert!(!sidecar(&db, "-journal").exists(), "no -journal may remain");

        assert_eq!(hits_len(&hub, "RaceToken999", None, true, true), 0);

        assert!(
            hub.sync_project("A", FtsSyncMode::ForceHashVerify).is_err(),
            "subsequent sync of a removed project must fail"
        );
        assert!(
            !db.exists(),
            "failed subsequent sync must not leave an empty sqlite db"
        );

        drop(hub);
        let _ = fs::remove_dir_all(&base);
    }

    fn p5_set_mtime(path: &std::path::Path, time: std::time::SystemTime) {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(time).unwrap();
    }

    #[test]
    fn p5_rework1_b6_runtime_errors_redact_host_paths_and_username() {
        let tmp = TempRoot::new("b6");
        let state_dir = tmp.path().join("state_b6");
        fs::create_dir_all(&state_dir).unwrap();
        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();

        let missing = tmp.path().join("definitely_missing_root_dir");
        let err1 = match hub.register_project("BAD", "Bad", &missing) {
            Ok(_) => panic!("register_project must fail for a missing project root"),
            Err(err) => err,
        };
        let msg1 = err1.to_string();
        assert!(
            msg1.contains("<PROJECT_ROOT>"),
            "runtime register error must carry redacted project root marker: {msg1}"
        );
        assert!(
            !msg1.contains(tmp.path().to_string_lossy().as_ref()),
            "runtime register error must not leak host temp path: {msg1}"
        );

        let user_env = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_default();
        let user_trim = user_env.trim();
        if user_trim.len() >= 3 {
            assert!(
                !msg1
                    .to_ascii_lowercase()
                    .contains(&user_trim.to_ascii_lowercase()),
                "runtime register error leaked username: {msg1}"
            );
        }

        let root_a = tmp.path().join("root_a");
        fs::create_dir_all(&root_a).unwrap();
        let mut synthetic = format!(
            "state={} root={} home=C:\\Users\\SomeHostUser\\secret.txt",
            state_dir.display(),
            root_a.display()
        );
        if user_trim.len() >= 3 {
            synthetic.push_str(&format!(" username={user_trim}"));
        }
        let redacted =
            redact_workspace_error(&synthetic, Some(state_dir.as_path()), &[root_a.as_path()]);
        assert!(
            redacted.contains("<STATE_DIR>"),
            "missing <STATE_DIR> in redacted error: {redacted}"
        );
        assert!(
            redacted.contains("<PROJECT_ROOT>"),
            "missing <PROJECT_ROOT> in redacted error: {redacted}"
        );
        assert!(
            redacted.contains("<HOME>"),
            "missing <HOME> in redacted error: {redacted}"
        );
        let state_raw = state_dir.to_string_lossy().to_string();
        let root_raw = root_a.to_string_lossy().to_string();
        assert!(
            !redacted.contains(&state_raw),
            "redacted error leaked state dir: {redacted}"
        );
        assert!(
            !redacted.contains(&root_raw),
            "redacted error leaked project root: {redacted}"
        );
        if user_trim.len() >= 3 {
            assert!(
                !redacted
                    .to_ascii_lowercase()
                    .contains(&user_trim.to_ascii_lowercase()),
                "redacted error leaked username: {redacted}"
            );
        }
    }

    #[test]
    fn p5_rework1_b7_table16_pause_resume_event_loss_unreadable_cancel_with_g19() {
        use std::time::{Duration, SystemTime};

        let tmp = TempRoot::new("b7");
        let state_dir = tmp.path().join("state_b7");
        fs::create_dir_all(&state_dir).unwrap();
        let root = tmp.path().join("root_t16");
        fs::create_dir_all(&root).unwrap();
        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();
        hub.register_project("T16", "T16", &root).unwrap();

        macro_rules! t16_hits {
            ($hub:expr, $query:expr) => {
                $hub.search_authorized($query, Some("T16"), true, true, 20)
                    .unwrap()
                    .hits
                    .len()
            };
        }

        let old_time = SystemTime::now() - Duration::from_secs(3600);
        let g19 = root.join("g19.txt");

        // (1) Pause -> same-length/same-mtime G19 rewrite -> Resume -> Reverify.
        fs::write(&g19, b"AlphaToken1234").unwrap();
        p5_set_mtime(&g19, old_time);
        hub.sync_project("T16", FtsSyncMode::IncrementalStamp)
            .unwrap();
        assert_eq!(t16_hits!(hub, "Alpha*"), 1);

        hub.pause_project("T16").unwrap();
        assert!(hub
            .sync_project("T16", FtsSyncMode::IncrementalStamp)
            .is_err());
        assert_eq!(t16_hits!(hub, "Alpha*"), 0);

        fs::write(&g19, b"OmegaToken1234").unwrap();
        p5_set_mtime(&g19, old_time);

        hub.resume_project("T16").unwrap();
        hub.sync_project("T16", FtsSyncMode::IncrementalStamp)
            .unwrap();
        assert_eq!(t16_hits!(hub, "Alpha*"), 1);
        assert_eq!(t16_hits!(hub, "Omega*"), 0);

        hub.reverify_project("T16").unwrap();
        assert_eq!(t16_hits!(hub, "Omega*"), 1);
        assert_eq!(t16_hits!(hub, "Alpha*"), 0);

        // (2) Lost watch event: poll with ForceHashVerify catches the G19 rewrite.
        hub.poll_project_watch("T16", WatchVerifyMode::IncrementalStamp)
            .unwrap();
        fs::write(&g19, b"GammaToken1234").unwrap();
        p5_set_mtime(&g19, old_time);
        hub.poll_project_watch("T16", WatchVerifyMode::ForceHashVerify)
            .unwrap();
        assert_eq!(t16_hits!(hub, "Gamma*"), 1);
        assert_eq!(t16_hits!(hub, "Omega*"), 0);

        // (3) Temporarily unreadable file preserves its old entry, then recovers.
        let lockable = root.join("lockable.txt");
        fs::write(&lockable, b"LockKeepToken42").unwrap();
        hub.reverify_project("T16").unwrap();
        assert_eq!(t16_hits!(hub, "LockKeepToken42"), 1);

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let lock = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&lockable)
                .unwrap();
            hub.reverify_project("T16").unwrap();
            assert_eq!(t16_hits!(hub, "LockKeepToken42"), 1);
            drop(lock);
            fs::write(&lockable, b"LockRecovered99").unwrap();
            hub.reverify_project("T16").unwrap();
            assert_eq!(t16_hits!(hub, "LockRecovered99"), 1);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&lockable, fs::Permissions::from_mode(0o000)).unwrap();
            hub.reverify_project("T16").unwrap();
            assert_eq!(t16_hits!(hub, "LockKeepToken42"), 1);
            fs::set_permissions(&lockable, fs::Permissions::from_mode(0o644)).unwrap();
            fs::write(&lockable, b"LockRecovered99").unwrap();
            hub.reverify_project("T16").unwrap();
            assert_eq!(t16_hits!(hub, "LockRecovered99"), 1);
        }

        // (4) Cancellation interrupts the rebuild without corrupting the existing index.
        let (cancel, _, _) = hub.project_commit_guard("T16");
        cancel.store(true, std::sync::atomic::Ordering::SeqCst);
        fs::write(root.join("new_cancel.txt"), b"CancelShouldNotCommit88").unwrap();
        assert!(hub.reverify_project("T16").is_err());
        assert_eq!(t16_hits!(hub, "Gamma*"), 1);
        assert_eq!(t16_hits!(hub, "LockRecovered99"), 1);
        assert_eq!(t16_hits!(hub, "CancelShouldNotCommit88"), 0);
        cancel.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn p5_rework1_k2_k7_unc_dual_hash_and_rel_path_containment() {
        let tmp = TempRoot::new("k2k7");
        let state_dir = tmp.path().join("state_k");
        fs::create_dir_all(&state_dir).unwrap();

        // K-2: UNC roots must produce both plain and extended-prefix candidate DB names.
        let candidates = fts5_candidate_db_paths_for_root(
            &state_dir,
            std::path::Path::new("//filesrv/share/project"),
        );
        let names: Vec<String> = candidates
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
            .collect();
        let plain = format!(
            "root-{}.sqlite3",
            short_content_hash("//filesrv/share/project")
        );
        let unc_a = format!(
            "root-{}.sqlite3",
            short_content_hash(r"\\?\unc\filesrv\share\project")
        );
        let unc_b = format!(
            "root-{}.sqlite3",
            short_content_hash(r"\\?\UNC\filesrv\share\project")
        );
        assert!(
            names.iter().any(|n| n == &plain),
            "candidate db names must contain {plain}: {names:?}"
        );
        assert!(
            names.iter().any(|n| n == &unc_a || n == &unc_b),
            "candidate db names must contain UNC variant {unc_a}/{unc_b}: {names:?}"
        );

        // K-7: malicious relative paths injected into FTS rows must be filtered out.
        let root = tmp.path().join("root_k7");
        fs::create_dir_all(&root).unwrap();
        let mut hub = WorkspaceSearchHub::open(&state_dir).unwrap();
        hub.register_project("K7", "K7", &root).unwrap();
        fs::write(root.join("safe.txt"), b"SafeContainmentToken").unwrap();
        hub.sync_project("K7", FtsSyncMode::IncrementalStamp)
            .unwrap();
        let baseline = hub
            .search_authorized("SafeContainmentToken", Some("K7"), true, true, 20)
            .unwrap();
        assert_eq!(baseline.hits.len(), 1);

        let db_path = fts5_candidate_db_paths_for_root(&state_dir, &root)
            .into_iter()
            .find(|p| p.exists())
            .expect("k7 fts5 db should exist after sync");

        let conn = rusqlite::Connection::open(&db_path).unwrap();
        for (idx, rel) in ["../escape.txt", "/etc/passwd", r"C:\Windows\evil.txt"]
            .into_iter()
            .enumerate()
        {
            let chunk_id = 9_000_001_i64 + idx as i64;
            conn.execute(
                "INSERT INTO indexed_files (rel_path, size_bytes, modified_nanos, content_digest, doc_kind, metadata_only, is_deleted) VALUES (?1, 20, 0, ?2, 'text', 0, 0)",
                rusqlite::params![rel, format!("evil-digest-{idx}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO chunks_store (chunk_id, rel_path, container_or_sheet, page_or_row, doc_kind, snippet) VALUES (?1, ?2, '', '', 'text', 'SafeContainmentToken')",
                rusqlite::params![chunk_id, rel],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO fts_chunks (chunk_id, body) VALUES (?1, 'SafeContainmentToken')",
                rusqlite::params![chunk_id],
            )
            .unwrap();
        }
        drop(conn);

        let res = hub
            .search_authorized("SafeContainmentToken", Some("K7"), true, true, 20)
            .unwrap();
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].rel_path, "safe.txt");
    }

    #[test]
    fn r15_register_project_clears_lingering_tombstone_and_allows_search() {
        let temp = TempRoot::new("r15_register");
        let state_dir = temp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let root_p = temp.path().join("project_r15");
        std::fs::create_dir_all(&root_p).unwrap();

        let mut pending = std::collections::BTreeMap::new();
        pending.insert("P_RE".to_string(), root_p.to_string_lossy().to_string());
        super::save_pending_removals_atomic(&state_dir, &pending).unwrap();

        let db_path = super::fts5_candidate_db_paths_for_root(&state_dir, &root_p)
            .into_iter()
            .next()
            .unwrap_or_else(|| state_dir.join("fts5").join("orphan.sqlite"));
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&db_path, b"stale-db").unwrap();
        let wal_path = std::path::PathBuf::from(format!("{}-wal", db_path.display()));
        std::fs::write(&wal_path, b"stale-wal").unwrap();

        let mut hub = super::WorkspaceSearchHub::open(&state_dir).unwrap();
        hub.register_project("P_RE", "P_RE", &root_p).unwrap();
        let remaining = super::load_pending_removals(&state_dir).unwrap();
        assert!(!remaining.contains_key("P_RE"));
        assert!(!wal_path.exists());

        std::fs::write(root_p.join("fresh.txt"), "FreshReRegisteredToken999").unwrap();
        hub.sync_project("P_RE", FtsSyncMode::IncrementalStamp)
            .unwrap();
        let res = hub
            .search_authorized("FreshReRegisteredToken999", Some("P_RE"), false, false, 10)
            .unwrap();
        assert_eq!(res.authorized_project_count, 1);
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].rel_path, "fresh.txt");
    }

    #[test]
    fn r5_remove_project_distinguishes_tombstone_cleanup_from_noop() {
        let temp = TempRoot::new("r5_remove_tombstone");
        let state_dir = temp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let root_p = temp.path().join("project_r5");
        std::fs::create_dir_all(&root_p).unwrap();
        let mut hub = super::WorkspaceSearchHub::open(&state_dir).unwrap();

        let unknown = hub.remove_project_cascade("unknown_r5").unwrap();
        assert!(!unknown.removed_from_registry);
        assert!(unknown.removed_db_files.is_empty());
        assert!(!unknown.pending_removal_cleared);

        let mut pending = std::collections::BTreeMap::new();
        pending.insert("ghost_r5".to_string(), root_p.to_string_lossy().to_string());
        super::save_pending_removals_atomic(&state_dir, &pending).unwrap();

        let ghost = hub.remove_project_cascade("ghost_r5").unwrap();
        assert!(!ghost.removed_from_registry);
        assert!(ghost.removed_db_files.is_empty());
        assert!(ghost.pending_removal_cleared);
        assert!(!super::load_pending_removals(&state_dir)
            .unwrap()
            .contains_key("ghost_r5"));
    }

    #[test]
    fn b4_register_project_tombstone_preserves_active_project_db_and_sidecars() {
        let temp = TempRoot::new("b4_tombstone");
        let state_dir = temp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let mut hub = super::WorkspaceSearchHub::open(&state_dir).unwrap();

        let root_q_raw = temp.path().join("project_q");
        let root_new_raw = temp.path().join("project_new");
        std::fs::create_dir_all(&root_q_raw).unwrap();
        std::fs::create_dir_all(&root_new_raw).unwrap();
        std::fs::write(root_q_raw.join("doc.txt"), "ActiveProjectQToken777").unwrap();

        hub.register_project("Q", "Q", &root_q_raw).unwrap();
        hub.sync_project("Q", FtsSyncMode::IncrementalStamp)
            .unwrap();

        let root_q = super::strip_verbatim_path(&root_q_raw.canonicalize().unwrap());
        let root_new = super::strip_verbatim_path(&root_new_raw.canonicalize().unwrap());
        let initial_hits = hub
            .search_authorized("ActiveProjectQToken777", Some("Q"), false, false, 10)
            .unwrap();
        assert_eq!(initial_hits.hits.len(), 1);
        assert!(format!("{initial_hits:?}").contains("doc.txt"));

        let db_path = super::fts5_db_path_for_root(&state_dir, &root_q);
        assert!(
            db_path.exists(),
            "expected FTS5 db at {}",
            db_path.display()
        );
        let sidecar_path = |suffix: &str| {
            let mut os = db_path.as_os_str().to_os_string();
            os.push(suffix);
            std::path::PathBuf::from(os)
        };
        let wal_path = sidecar_path("-wal");
        let shm_path = sidecar_path("-shm");
        let journal_path = sidecar_path("-journal");
        std::fs::write(&wal_path, b"wal-sentinel-b4-token").unwrap();
        std::fs::write(&shm_path, b"shm-sentinel-b4-token").unwrap();
        std::fs::write(&journal_path, b"journal-sentinel-b4-token").unwrap();
        let expected_files: Vec<(std::path::PathBuf, Vec<u8>)> = vec![
            (db_path.clone(), std::fs::read(&db_path).unwrap()),
            (wal_path.clone(), std::fs::read(&wal_path).unwrap()),
            (shm_path.clone(), std::fs::read(&shm_path).unwrap()),
            (journal_path.clone(), std::fs::read(&journal_path).unwrap()),
        ];

        let mut pending = std::collections::BTreeMap::new();
        pending.insert("P".to_string(), root_q.to_string_lossy().to_string());
        super::save_pending_removals_atomic(&state_dir, &pending).unwrap();

        let record = hub.register_project("P", "P_new", &root_new).unwrap();

        let pending_after = super::load_pending_removals(&state_dir).unwrap();
        assert!(!pending_after.contains_key("P"));

        for (path, expected) in &expected_files {
            assert!(
                path.exists(),
                "expected {} to survive tombstone cleanup",
                path.display()
            );
            assert_eq!(&std::fs::read(path).unwrap(), expected);
        }

        let hits_after = hub
            .search_authorized("ActiveProjectQToken777", Some("Q"), false, false, 10)
            .unwrap();
        assert_eq!(hits_after.hits.len(), 1);
        assert!(format!("{hits_after:?}").contains("doc.txt"));

        let record_root = record.root_path.to_string_lossy();
        assert!(
            !record_root.contains("\\\\?\\"),
            "root_path was {record_root}"
        );
        assert!(!record_root.contains("//?/"), "root_path was {record_root}");
        let registry_text =
            std::fs::read_to_string(state_dir.join("workspace_registry.json")).unwrap();
        assert!(!registry_text.contains("\\\\?\\"));
        assert!(!registry_text.contains("//?/"));
    }

    #[test]
    fn b4_register_project_different_id_same_root_case_and_verbatim_variant_preserves_active_db() {
        let temp = TempRoot::new("b4_variant");
        let state_dir = temp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let mut hub = super::WorkspaceSearchHub::open(&state_dir).unwrap();

        let root_q_raw = temp.path().join("project_q");
        let root_p2_raw = temp.path().join("project_p2");
        let root_legacy_raw = temp.path().join("project_legacy");
        std::fs::create_dir_all(&root_q_raw).unwrap();
        std::fs::create_dir_all(&root_p2_raw).unwrap();
        std::fs::create_dir_all(&root_legacy_raw).unwrap();
        std::fs::write(root_q_raw.join("doc.txt"), "ActiveProjectQToken888").unwrap();

        hub.register_project("Q", "Q", &root_q_raw).unwrap();
        hub.sync_project("Q", FtsSyncMode::IncrementalStamp)
            .unwrap();

        let root_q = super::strip_verbatim_path(&root_q_raw.canonicalize().unwrap());
        let db_path = super::fts5_db_path_for_root(&state_dir, &root_q);
        assert!(
            db_path.exists(),
            "expected FTS5 db at {}",
            db_path.display()
        );
        let sidecar_path = |suffix: &str| {
            let mut os = db_path.as_os_str().to_os_string();
            os.push(suffix);
            std::path::PathBuf::from(os)
        };
        let wal_path = sidecar_path("-wal");
        let shm_path = sidecar_path("-shm");
        let journal_path = sidecar_path("-journal");
        std::fs::write(&wal_path, b"wal-sentinel-legacy-token").unwrap();
        std::fs::write(&shm_path, b"shm-sentinel-legacy-token").unwrap();
        std::fs::write(&journal_path, b"journal-sentinel-legacy-token").unwrap();
        let expected_files: Vec<(std::path::PathBuf, Vec<u8>)> = vec![
            (db_path.clone(), std::fs::read(&db_path).unwrap()),
            (wal_path.clone(), std::fs::read(&wal_path).unwrap()),
            (shm_path.clone(), std::fs::read(&shm_path).unwrap()),
            (journal_path.clone(), std::fs::read(&journal_path).unwrap()),
        ];

        let variant_root = if cfg!(windows) {
            format!("\\\\?\\{}", root_q.to_string_lossy().to_uppercase())
        } else {
            format!("//?/{}", root_q.to_string_lossy())
        };
        let mut pending = std::collections::BTreeMap::new();
        pending.insert("LEGACY_P".to_string(), variant_root);
        super::save_pending_removals_atomic(&state_dir, &pending).unwrap();

        let assert_q_files_intact = || {
            for (path, expected) in &expected_files {
                assert!(
                    path.exists(),
                    "expected {} to survive tombstone cleanup",
                    path.display()
                );
                assert_eq!(&std::fs::read(path).unwrap(), expected);
            }
        };

        hub.register_project("P2", "P2", &root_p2_raw).unwrap();
        assert!(super::load_pending_removals(&state_dir)
            .unwrap()
            .contains_key("LEGACY_P"));
        assert_q_files_intact();

        hub.register_project("LEGACY_P", "LEGACY_P", &root_legacy_raw)
            .unwrap();
        assert!(!super::load_pending_removals(&state_dir)
            .unwrap()
            .contains_key("LEGACY_P"));
        assert_q_files_intact();

        let hits = hub
            .search_authorized("ActiveProjectQToken888", Some("Q"), false, false, 10)
            .unwrap();
        assert_eq!(hits.hits.len(), 1);
        assert!(format!("{hits:?}").contains("doc.txt"));
    }
}
