//! Path resolution hints and bounded directory expansion for MCP tools.
//!
//! This module centralizes three path-handling concerns shared by the MCP
//! stdio tools:
//!
//! * detection of cloud-backed placeholder files without external
//!   dependencies;
//! * strict allowed-root path resolution that, when a requested path is
//!   missing, returns deterministic matching-name candidates as hints rather
//!   than selecting a path automatically;
//! * bounded, deterministic breadth-first expansion of draft directories that
//!   skips symlinks, cloud placeholders, and sensitive secret paths.
//!
//! None of these helpers writes to the filesystem or follows symlinks inside
//! the allowed root.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Value};

/// Maximum number of immediate directory entries inspected while searching
/// for missing-extension path candidates.
const MAX_CANDIDATE_SCAN_ENTRIES: usize = 512;

/// Maximum number of matching candidate paths returned for a missing path.
const MAX_MATCHING_CANDIDATES: usize = 10;

/// Maximum number of directory entries visited while expanding draft files.
const MAX_TRAVERSAL_ENTRIES: usize = 4_096;

/// Whether file metadata describes a cloud placeholder that must not be read.
///
/// On Windows, files carrying the offline, recall-on-open, or
/// recall-on-data-access attribute bits are treated as cloud placeholders so a
/// local read never triggers a remote hydration. On Unix, a non-empty regular
/// file with zero allocated blocks (a sparse/dehydrated placeholder stub) is
/// treated as a cloud placeholder. On other platforms this always returns
/// `false`.
pub fn is_cloud_placeholder(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;

        is_cloud_placeholder_attributes(meta.file_attributes())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        meta.is_file() && meta.len() > 0 && meta.blocks() == 0
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = meta;
        false
    }
}

/// Whether Windows file attribute bits mark a cloud placeholder.
#[cfg(windows)]
fn is_cloud_placeholder_attributes(attributes: u32) -> bool {
    const OFFLINE: u32 = 0x0000_1000;
    const RECALL_ON_OPEN: u32 = 0x0004_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

    (attributes & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS)) != 0
}

/// Result of expanding one draft directory under a bounded file budget.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DraftExpansion {
    /// Canonical paths of collected draft files in deterministic relative-path
    /// order.
    pub files: Vec<PathBuf>,
    /// Number of files or entries skipped because of sensitive names,
    /// symlinks, cloud placeholders, unreadable metadata, traversal bounds,
    /// or the file budget.
    pub skipped_files: usize,
    /// Whether any entry was skipped or the traversal was truncated, meaning
    /// the collected file set is not a complete view of the directory.
    pub coverage_partial: bool,
}

/// Resolve a client-supplied path inside `allowed_root`, optionally returning
/// missing-extension candidate hints when the path cannot be found.
///
/// Security checks are fail-closed: parent-directory traversal, symlinks
/// inside the allowed root, and canonical paths outside
/// `canon_allowed_root` are rejected with `-32603`. A missing path whose
/// normalized relative form is sensitive returns `sensitive_error()` without
/// scanning the parent directory or exposing candidate names. A missing
/// non-sensitive path returns `-32602` with a hint and a deterministic list
/// of at most ten matching candidate relative paths; callers must surface
/// those candidates to the user rather than choosing one automatically.
pub fn resolve_path_or_suggest(
    allowed_root: &Path,
    canon_allowed_root: &Path,
    raw: &str,
    role: &str,
    is_sensitive: fn(&Path) -> bool,
    sensitive_error: fn() -> (i64, String, Option<Value>),
    normalize_rel: fn(&Path, &Path) -> String,
) -> Result<PathBuf, (i64, String, Option<Value>)> {
    if raw.trim().is_empty() {
        return Err((
            -32602,
            format!(
                "Invalid params: `{role}` path must not be empty Hint: pass a relative path inside allowed_root"
            ),
            Some(json!({"hint": "pass a relative path inside allowed_root"})),
        ));
    }

    let candidate_raw = Path::new(raw);
    if candidate_raw
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err((
            -32603,
            "Scope violation: path escapes allowed root via `..`".to_string(),
            None,
        ));
    }

    let joined = if candidate_raw.is_absolute() {
        candidate_raw.to_path_buf()
    } else {
        allowed_root.join(candidate_raw)
    };

    if let Ok(meta) = fs::symlink_metadata(&joined) {
        if meta.file_type().is_symlink() {
            return Err(scope_symlink_error());
        }
    }

    reject_symlinks_under_root(allowed_root, canon_allowed_root, &joined)?;

    if let Some(ancestor) = deepest_existing_ancestor(&joined) {
        if let Ok(meta) = fs::symlink_metadata(&ancestor) {
            if meta.file_type().is_symlink() {
                return Err(scope_symlink_error());
            }
        }
        let canonical_ancestor = ancestor.canonicalize().map_err(|error| {
            (
                -32603,
                format!("Scope violation: path outside allowed root or unreadable: {error}"),
                None,
            )
        })?;
        if !canonical_ancestor.starts_with(canon_allowed_root) {
            return Err(scope_outside_error());
        }
    }

    match joined.canonicalize() {
        Ok(canonical) => {
            if !canonical.starts_with(canon_allowed_root) {
                return Err(scope_outside_error());
            }
            reject_symlinks_under_root(allowed_root, canon_allowed_root, &joined)?;
            Ok(canonical)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let relative_candidate = joined.strip_prefix(allowed_root).unwrap_or(candidate_raw);
            let normalized_relative = normalize_rel(allowed_root, &joined);
            if is_sensitive(relative_candidate)
                || is_sensitive(Path::new(&normalized_relative))
                || is_sensitive(candidate_raw)
            {
                return Err(sensitive_error());
            }

            let candidates = find_missing_path_candidates(
                &joined,
                allowed_root,
                canon_allowed_root,
                is_sensitive,
                normalize_rel,
            );

            if candidates.is_empty() {
                let hint = "pass an existing relative path inside allowed_root";
                let message = format!(
                    "Invalid params: {role} path `{raw}` does not exist inside allowed_root Hint: {hint}"
                );
                Err((
                    -32602,
                    message,
                    Some(json!({
                        "path": raw,
                        "candidates": [],
                        "hint": hint,
                    })),
                ))
            } else {
                let hint = format!(
                    "file not found verbatim; matching candidates: {} — pass the exact path including extension",
                    candidates.join(", ")
                );
                let message = format!(
                    "Invalid params: {role} path `{raw}` does not exist inside allowed_root. Hint: {hint}"
                );
                Err((
                    -32602,
                    message,
                    Some(json!({
                        "path": raw,
                        "candidates": candidates,
                        "hint": hint,
                    })),
                ))
            }
        }
        Err(error) => Err((
            -32603,
            format!("Scope violation: path outside allowed root or unreadable: {error}"),
            None,
        )),
    }
}

/// Build the `-32603` error for an unauthorized symlink inside the root.
fn scope_symlink_error() -> (i64, String, Option<Value>) {
    (
        -32603,
        "Scope violation: unauthorized symlink rejected".to_string(),
        None,
    )
}

/// Build the `-32603` error for a path outside the allowed root.
fn scope_outside_error() -> (i64, String, Option<Value>) {
    (
        -32603,
        "Scope violation: path outside allowed root".to_string(),
        None,
    )
}

/// Reject any existing symlink component below `allowed_root` or
/// `canon_allowed_root` along `path`.
pub(crate) fn reject_symlinks_under_root(
    allowed_root: &Path,
    canon_allowed_root: &Path,
    path: &Path,
) -> Result<(), (i64, String, Option<Value>)> {
    let matched = strip_root_for_symlink_walk(allowed_root, path)
        .map(|relative| (allowed_root, relative))
        .or_else(|| {
            strip_root_for_symlink_walk(canon_allowed_root, path)
                .map(|relative| (canon_allowed_root, relative))
        });
    let Some((base, relative)) = matched else {
        return Ok(());
    };
    let mut probe = base.to_path_buf();
    for component in relative.components() {
        if matches!(component, Component::CurDir) {
            continue;
        }
        probe.push(component.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&probe) {
            if meta.file_type().is_symlink() {
                return Err(scope_symlink_error());
            }
        }
    }
    Ok(())
}

/// Strip `root` from `path`, returning the remaining components relative to
/// that root.
///
/// On Windows the comparison strips verbatim `\\?\` prefixes and matches
/// components case-insensitively; on other platforms it compares components
/// exactly. `Component::CurDir` is ignored on both sides on every platform.
#[cfg(windows)]
fn strip_root_for_symlink_walk(root: &Path, path: &Path) -> Option<PathBuf> {
    fn strip_windows_verbatim_prefix(raw: &str) -> String {
        if raw
            .as_bytes()
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(br"\\?\UNC\"))
        {
            format!(r"\\{}", &raw[8..])
        } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
            rest.to_string()
        } else {
            raw.to_string()
        }
    }

    let root_normalized = strip_windows_verbatim_prefix(&root.to_string_lossy());
    let path_normalized = strip_windows_verbatim_prefix(&path.to_string_lossy());
    let root_components: Vec<String> = Path::new(&root_normalized)
        .components()
        .filter(|component| !matches!(component, Component::CurDir))
        .map(|component| component.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    let path_components: Vec<Component<'_>> = Path::new(&path_normalized)
        .components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect();
    if path_components.len() < root_components.len() {
        return None;
    }
    for (root_component, path_component) in root_components.iter().zip(path_components.iter()) {
        let path_part = path_component.as_os_str().to_string_lossy().to_lowercase();
        if *root_component != path_part {
            return None;
        }
    }
    let mut remaining = PathBuf::new();
    for component in &path_components[root_components.len()..] {
        remaining.push(component.as_os_str());
    }
    Some(remaining)
}

/// Strip `root` from `path`, returning the remaining components relative to
/// that root, skipping `Component::CurDir` on both sides.
#[cfg(not(windows))]
fn strip_root_for_symlink_walk(root: &Path, path: &Path) -> Option<PathBuf> {
    let root_components: Vec<Component<'_>> = root
        .components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect();
    let path_components: Vec<Component<'_>> = path
        .components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect();
    if path_components.len() < root_components.len() {
        return None;
    }
    let matches_prefix = root_components
        .iter()
        .zip(path_components.iter())
        .all(|(root_component, path_component)| root_component == path_component);
    if !matches_prefix {
        return None;
    }
    let mut remaining = PathBuf::new();
    for component in &path_components[root_components.len()..] {
        remaining.push(component.as_os_str());
    }
    Some(remaining)
}

/// Return the deepest ancestor of `path` (including `path`) that exists,
/// without following a final symlink.
fn deepest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut current = Some(path);
    while let Some(candidate) = current {
        if fs::symlink_metadata(candidate).is_ok() {
            return Some(candidate.to_path_buf());
        }
        current = candidate.parent();
    }
    None
}

/// Resolve the existing parent directory of a missing path inside the allowed
/// root and return sorted, non-secret sibling entries whose names or stems
/// match the missing target.
fn find_missing_path_candidates(
    joined: &Path,
    allowed_root: &Path,
    canon_allowed_root: &Path,
    is_sensitive: fn(&Path) -> bool,
    normalize_rel: fn(&Path, &Path) -> String,
) -> Vec<String> {
    let Some(target_name_os) = joined.file_name() else {
        return Vec::new();
    };
    let target_name = target_name_os.to_string_lossy().to_lowercase();
    let target_stem = joined
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let Some(parent) = joined.parent() else {
        return Vec::new();
    };
    let Some(canon_parent) = resolve_candidate_parent(parent, allowed_root, canon_allowed_root)
    else {
        return Vec::new();
    };

    let Ok(read_dir) = fs::read_dir(&canon_parent) else {
        return Vec::new();
    };
    let mut children: BTreeSet<PathBuf> = BTreeSet::new();
    for child in read_dir.flatten().map(|entry| entry.path()) {
        children.insert(child);
        if children.len() > MAX_CANDIDATE_SCAN_ENTRIES {
            if let Some(largest) = children.iter().next_back().cloned() {
                children.remove(&largest);
            }
        }
    }

    let target_prefix = format!("{target_name}.");
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    for child in children {
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() || is_cloud_placeholder(&meta) {
            continue;
        }
        let relative = normalize_rel(canon_allowed_root, &child);
        if is_sensitive(Path::new(&relative)) {
            continue;
        }

        let Some(entry_name_os) = child.file_name() else {
            continue;
        };
        let entry_name = entry_name_os.to_string_lossy().to_lowercase();
        let entry_stem = child
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let matches = entry_stem == target_stem
            || entry_name == target_name
            || entry_name.starts_with(&target_prefix)
            || (!target_stem.is_empty() && entry_stem.starts_with(&target_stem));
        if !matches {
            continue;
        }

        let Ok(child_canon) = child.canonicalize() else {
            continue;
        };
        if !child_canon.starts_with(canon_allowed_root) {
            continue;
        }
        let relative_canon = normalize_rel(canon_allowed_root, &child_canon);
        if is_sensitive(Path::new(&relative_canon)) {
            continue;
        }
        candidates.insert(relative_canon);
    }

    candidates
        .into_iter()
        .take(MAX_MATCHING_CANDIDATES)
        .collect()
}

/// Resolve an existing candidate parent directory inside the allowed root,
/// refusing symlinks under the root and checking canonical containment.
fn resolve_candidate_parent(
    parent: &Path,
    allowed_root: &Path,
    canon_allowed_root: &Path,
) -> Option<PathBuf> {
    if parent != allowed_root {
        if let Ok(meta) = fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() {
                return None;
            }
        }
    }
    if reject_symlinks_under_root(allowed_root, canon_allowed_root, parent).is_err() {
        return None;
    }
    let canon_parent = parent.canonicalize().ok()?;
    if !canon_parent.starts_with(canon_allowed_root) {
        return None;
    }
    if !canon_parent.is_dir() {
        return None;
    }
    Some(canon_parent)
}

/// Collect draft files under `dir_canon` with deterministic breadth-first
/// traversal and bounded output.
///
/// Children are sorted at every directory level. Each entry is inspected with
/// `symlink_metadata`; symlinks, cloud placeholders, sensitive paths,
/// unreadable entries, and entries beyond `remaining_slots.min(max_files)` or
/// the 4096-entry traversal cap are skipped and mark `coverage_partial`.
/// Collected files are canonicalized, verified inside `canon_allowed_root`,
/// and finally sorted by normalized relative path.
pub fn collect_draft_files_bounded(
    dir_canon: &Path,
    canon_allowed_root: &Path,
    max_files: usize,
    remaining_slots: usize,
    is_sensitive: fn(&Path) -> bool,
    normalize_rel: fn(&Path, &Path) -> String,
) -> DraftExpansion {
    let cap = remaining_slots.min(max_files);
    let mut expansion = DraftExpansion::default();
    let mut queue: VecDeque<PathBuf> = VecDeque::new();
    queue.push_back(dir_canon.to_path_buf());
    let mut visited_entries: usize = 0;

    while let Some(current_dir) = queue.pop_front() {
        let read_dir = match fs::read_dir(&current_dir) {
            Ok(read_dir) => read_dir,
            Err(_) => {
                expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                expansion.coverage_partial = true;
                continue;
            }
        };
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in read_dir {
            match entry {
                Ok(entry) => children.push(entry.path()),
                Err(_) => {
                    expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                    expansion.coverage_partial = true;
                }
            }
        }
        children.sort();

        for child in children {
            if visited_entries >= MAX_TRAVERSAL_ENTRIES {
                expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                expansion.coverage_partial = true;
                continue;
            }
            visited_entries += 1;

            let meta = match fs::symlink_metadata(&child) {
                Ok(meta) => meta,
                Err(_) => {
                    expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                    expansion.coverage_partial = true;
                    continue;
                }
            };
            if meta.file_type().is_symlink() || is_cloud_placeholder(&meta) {
                expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                expansion.coverage_partial = true;
                continue;
            }

            let relative = normalize_rel(canon_allowed_root, &child);
            if is_sensitive(Path::new(&relative)) {
                expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                expansion.coverage_partial = true;
                continue;
            }

            if meta.is_dir() {
                if visited_entries >= MAX_TRAVERSAL_ENTRIES {
                    expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                    expansion.coverage_partial = true;
                } else {
                    queue.push_back(child);
                }
            } else if meta.is_file() {
                let Ok(canon_child) = child.canonicalize() else {
                    expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                    expansion.coverage_partial = true;
                    continue;
                };
                if !canon_child.starts_with(canon_allowed_root) {
                    expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                    expansion.coverage_partial = true;
                    continue;
                }
                if expansion.files.len() < cap {
                    expansion.files.push(canon_child);
                } else {
                    expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                    expansion.coverage_partial = true;
                }
            } else {
                expansion.skipped_files = expansion.skipped_files.saturating_add(1);
                expansion.coverage_partial = true;
            }
        }
    }

    expansion
        .files
        .sort_by_cached_key(|path| normalize_rel(canon_allowed_root, path));
    expansion
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let seq = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "diff_mcp_path_hints_{tag}_{}_{nanos}_{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create test dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn normalize_rel(root: &Path, path: &Path) -> String {
        let rel = path.strip_prefix(root).unwrap_or(path);
        let rendered = rel.to_string_lossy().replace('\\', "/");
        if rendered.is_empty() {
            ".".to_string()
        } else {
            rendered
        }
    }

    fn is_sensitive_for_test(path: &Path) -> bool {
        for component in path.components() {
            if let Component::Normal(part) = component {
                let part = part.to_string_lossy().to_lowercase();
                if part == "secret" || part == ".ssh" {
                    return true;
                }
            }
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return false;
        };
        let name = name.to_lowercase();
        name == ".env"
            || name.starts_with(".env.")
            || name.ends_with(".pem")
            || name.ends_with(".key")
            || name.starts_with("id_rsa")
            || name.starts_with("id_ed25519")
    }

    fn sensitive_error_for_test() -> (i64, String, Option<Value>) {
        (
            -32603,
            "Scope violation: sensitive secret files are blocked by default".to_string(),
            Some(json!({"abort_reason": "sensitive_file_blocked"})),
        )
    }

    fn resolve(
        root: &Path,
        canon_root: &Path,
        raw: &str,
    ) -> Result<PathBuf, (i64, String, Option<Value>)> {
        resolve_path_or_suggest(
            root,
            canon_root,
            raw,
            "left",
            is_sensitive_for_test,
            sensitive_error_for_test,
            normalize_rel,
        )
    }

    #[test]
    fn missing_extension_returns_matching_candidate() {
        let temp = TestDir::new("missing_ext");
        let root = temp.path().join("root");
        fs::create_dir_all(root.join("sheets")).expect("create sheets");
        fs::write(root.join("sheets").join("before.xlsx"), b"x").expect("write fixture");
        let canon_root = root.canonicalize().expect("canonical root");

        let err = resolve(&root, &canon_root, "sheets/before").expect_err("must suggest");
        assert_eq!(err.0, -32602);
        assert!(err.1.contains("file not found verbatim"), "{}", err.1);
        let data = err.2.expect("error data");
        assert_eq!(data["path"], json!("sheets/before"));
        assert_eq!(data["candidates"], json!(["sheets/before.xlsx"]));
        let hint = data["hint"].as_str().expect("hint string");
        assert!(hint.contains("sheets/before.xlsx"), "{hint}");
    }

    #[test]
    fn ambiguous_missing_path_returns_multiple_candidates_without_auto_selecting() {
        let temp = TestDir::new("ambiguous");
        let root = temp.path().join("root");
        fs::create_dir_all(root.join("reports")).expect("create reports");
        fs::write(root.join("reports").join("summary.xlsx"), b"x").expect("write xlsx");
        fs::write(root.join("reports").join("summary.csv"), b"x").expect("write csv");
        fs::write(root.join("reports").join("summary.txt"), b"x").expect("write txt");
        let canon_root = root.canonicalize().expect("canonical root");

        let err = resolve(&root, &canon_root, "reports/summary").expect_err("must not auto-select");
        assert_eq!(err.0, -32602);
        let data = err.2.expect("error data");
        assert_eq!(
            data["candidates"],
            json!([
                "reports/summary.csv",
                "reports/summary.txt",
                "reports/summary.xlsx"
            ])
        );
    }

    #[test]
    fn sensitive_missing_paths_are_blocked_and_never_emitted_as_candidates() {
        let temp = TestDir::new("sensitive");
        let root = temp.path().join("root");
        fs::create_dir_all(root.join("sub")).expect("create sub");
        fs::create_dir_all(root.join("secret")).expect("create secret dir");
        fs::write(root.join("sub").join("priv.key"), b"secret").expect("write key");
        let canon_root = root.canonicalize().expect("canonical root");

        // Direct sensitive missing paths short-circuit with the sensitive error.
        for raw in [".env", "priv.key", "secret/missing"] {
            let err = resolve(&root, &canon_root, raw).expect_err("sensitive must fail");
            assert_eq!(err.0, -32603, "raw={raw}");
            assert_eq!(
                err.2.as_ref().and_then(|v| v.get("abort_reason")),
                Some(&json!("sensitive_file_blocked")),
                "raw={raw}"
            );
        }

        // A matching but sensitive sibling is filtered out before candidate output.
        let err = resolve(&root, &canon_root, "sub/priv").expect_err("must be missing");
        assert_eq!(err.0, -32602);
        let data = err.2.expect("error data");
        assert_eq!(data["candidates"], json!([]));
        let rendered = format!("{} {}", err.1, data);
        assert!(!rendered.contains(".env"), "{rendered}");
        assert!(!rendered.contains("priv.key"), "{rendered}");
    }

    #[test]
    fn parent_dir_traversal_is_rejected() {
        let temp = TestDir::new("traversal");
        let root = temp.path().join("root");
        fs::create_dir_all(&root).expect("create root");
        let canon_root = root.canonicalize().expect("canonical root");

        let err = resolve(&root, &canon_root, "../outside").expect_err("traversal must fail");
        assert_eq!(err.0, -32603);
        assert!(err.1.contains("escapes allowed root via `..`"), "{}", err.1);
        assert!(err.2.is_none());
    }

    #[test]
    fn empty_path_returns_invalid_params_hint() {
        let temp = TestDir::new("empty");
        let root = temp.path().join("root");
        fs::create_dir_all(&root).expect("create root");
        let canon_root = root.canonicalize().expect("canonical root");

        let err = resolve(&root, &canon_root, "   ").expect_err("empty must fail");
        assert_eq!(err.0, -32602);
        assert!(err.1.contains("path must not be empty Hint"), "{}", err.1);
        assert_eq!(
            err.2,
            Some(json!({"hint": "pass a relative path inside allowed_root"}))
        );
    }

    #[test]
    fn draft_expansion_respects_remaining_slots_and_marks_partial_coverage() {
        let temp = TestDir::new("drafts_budget");
        let root = temp.path().join("root");
        fs::create_dir_all(root.join("docs").join("a")).expect("create docs/a");
        fs::write(root.join("docs").join("a").join("a.txt"), b"a").expect("write a");
        fs::write(root.join("docs").join("a").join("z.txt"), b"z").expect("write z");
        fs::write(root.join("docs").join("b.txt"), b"b").expect("write b");
        let canon_root = root.canonicalize().expect("canonical root");
        let docs_canon = root.join("docs").canonicalize().expect("canonical docs");

        let expansion = collect_draft_files_bounded(
            &docs_canon,
            &canon_root,
            10,
            2,
            is_sensitive_for_test,
            normalize_rel,
        );
        let relative: Vec<String> = expansion
            .files
            .iter()
            .map(|path| normalize_rel(&canon_root, path))
            .collect();
        assert_eq!(relative, vec!["docs/a/a.txt", "docs/b.txt"]);
        assert_eq!(expansion.skipped_files, 1);
        assert!(expansion.coverage_partial);
    }

    #[test]
    fn draft_expansion_skips_sensitive_entries_and_honors_max_files() {
        let temp = TestDir::new("drafts_sensitive");
        let root = temp.path().join("root");
        fs::create_dir_all(root.join("docs").join("secret")).expect("create secret subdir");
        fs::write(root.join("docs").join("one.txt"), b"one").expect("write one");
        fs::write(root.join("docs").join("two.txt"), b"two").expect("write two");
        fs::write(root.join("docs").join("priv.key"), b"key").expect("write key");
        fs::write(
            root.join("docs").join("secret").join("hidden.txt"),
            b"hidden",
        )
        .expect("write hidden");
        let canon_root = root.canonicalize().expect("canonical root");
        let docs_canon = root.join("docs").canonicalize().expect("canonical docs");

        let expansion = collect_draft_files_bounded(
            &docs_canon,
            &canon_root,
            1,
            10,
            is_sensitive_for_test,
            normalize_rel,
        );
        let relative: Vec<String> = expansion
            .files
            .iter()
            .map(|path| normalize_rel(&canon_root, path))
            .collect();
        assert_eq!(relative, vec!["docs/one.txt"]);
        // two.txt over budget, priv.key and secret/ are sensitive/skipped.
        assert!(expansion.skipped_files >= 3);
        assert!(expansion.coverage_partial);
    }

    #[test]
    fn cloud_placeholder_attributes_are_detected() {
        let temp = TestDir::new("cloud");
        let path = temp.path().join("regular.txt");
        fs::write(&path, b"hello").expect("write regular file");
        let meta = fs::metadata(&path).expect("metadata");

        assert!(!is_cloud_placeholder(&meta));
        #[cfg(windows)]
        {
            assert!(is_cloud_placeholder_attributes(0x0000_1000));
            assert!(is_cloud_placeholder_attributes(0x0004_0000));
            assert!(is_cloud_placeholder_attributes(0x0040_0000));
            assert!(is_cloud_placeholder_attributes(0x0044_1000));
            assert!(!is_cloud_placeholder_attributes(0));
            assert!(!is_cloud_placeholder_attributes(0x0000_0020));
        }
    }

    #[test]
    fn strip_root_for_symlink_walk_matches_platform_prefix_rules() {
        #[cfg(windows)]
        {
            let root = Path::new(r"C:\Users\Root");
            assert_eq!(
                strip_root_for_symlink_walk(root, Path::new(r"c:\users\root\sub\file.txt")),
                Some(PathBuf::from(r"sub\file.txt"))
            );
            assert_eq!(
                strip_root_for_symlink_walk(
                    Path::new(r"\\?\C:\Users\Root"),
                    Path::new(r"C:\Users\Root\sub\file.txt"),
                ),
                Some(PathBuf::from(r"sub\file.txt"))
            );
            assert_eq!(
                strip_root_for_symlink_walk(root, Path::new(r"\\?\C:\Users\Root\sub\file.txt")),
                Some(PathBuf::from(r"sub\file.txt"))
            );
            assert_eq!(
                strip_root_for_symlink_walk(
                    Path::new(r"\\?\UNC\server\share"),
                    Path::new(r"\\server\share\sub\file.txt"),
                ),
                Some(PathBuf::from(r"sub\file.txt"))
            );
            assert_eq!(
                strip_root_for_symlink_walk(
                    Path::new(r"\\?\unc\server\share"),
                    Path::new(r"\\server\share\sub\file.txt"),
                ),
                Some(PathBuf::from(r"sub\file.txt"))
            );
            assert_eq!(
                strip_root_for_symlink_walk(root, Path::new(r"C:\Users\Root2\file.txt")),
                None
            );
            assert_eq!(
                strip_root_for_symlink_walk(root, Path::new(r"D:\Users\Root\file.txt")),
                None
            );
            assert_eq!(
                strip_root_for_symlink_walk(root, Path::new(r"C:\Users\Other\file.txt")),
                None
            );
        }
        #[cfg(not(windows))]
        {
            let root = Path::new("/tmp/root");
            assert_eq!(
                strip_root_for_symlink_walk(root, Path::new("/tmp/root/sub/file.txt")),
                Some(PathBuf::from("sub/file.txt"))
            );
            assert_eq!(
                strip_root_for_symlink_walk(root, Path::new("/tmp/./root/./sub/file.txt")),
                Some(PathBuf::from("sub/file.txt"))
            );
            assert_eq!(
                strip_root_for_symlink_walk(root, Path::new("/tmp/root2/file.txt")),
                None
            );
            assert_eq!(
                strip_root_for_symlink_walk(root, Path::new("/var/tmp/root/file.txt")),
                None
            );
        }
    }
}
