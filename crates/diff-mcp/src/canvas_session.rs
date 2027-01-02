//! Co-create visual canvas session store, non-blocking draft/commit annotation
//! protocol, and `@ds` zero-plaintext atomic disk persistence.
//!
//! All paths are strictly confined to `<sessions_root>/<session_id>` with
//! ASCII `[A-Za-z0-9_-]{4,64}` session-ID validation and symlink rejection at
//! every path component. MCP tools may only write `scene.json` for an already
//! existing valid session and may never touch workspace source files or forge
//! human approvals.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::ContentRevision;
use diff_sdk::dsvault_container::restrict_owner_only_permissions;
use diff_sdk::outbound_leak_gate::{scan_outbound_bytes, OutboundGateOptions};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ds_gateway_redact::{is_ds_anchor_token, DsGatewayState};
use crate::svg_sanitizer::{sanitize_markdown_note, sanitize_svg};

/// Schema version for `session.json`.
pub const SESSION_SCHEMA_VERSION: &str = "diffspan-cocreate-session/1";
/// Schema version for `scene.json`.
pub const SCENE_SCHEMA_VERSION: &str = "diffspan-canvas-scene/1";
/// Schema version for `annotations.json`.
pub const ANNOTATIONS_SCHEMA_VERSION: &str = "diffspan-canvas-annotations/1";
/// Schema version for individual annotation entries.
pub const ANNOTATION_SCHEMA_VERSION: &str = "diffspan-canvas-annotation/1";

/// Maximum serialized byte size of `scene.json` (2 MiB).
pub const MAX_SCENE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of blocks allowed in one `scene.json`.
pub const MAX_SCENE_BLOCKS: usize = 64;

/// Strictly allowlisted canvas block types.
pub const ALLOWED_BLOCK_TYPES: [&str; 7] = [
    "sheet_diff_grid",
    "doc_split_diff",
    "node_graph",
    "chart_card",
    "checklist_approval",
    "markdown_note",
    "svg_diagram",
];

const SESSION_FILE: &str = "session.json";
const SCENE_FILE: &str = "scene.json";
const ANNOTATIONS_FILE: &str = "annotations.json";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Structured error returned by canvas session operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanvasError {
    /// JSON-RPC error code (`-32602` invalid params/validation, `-32603` internal/security).
    pub code: i64,
    /// Human-readable message (never contains raw secret text).
    pub message: String,
}

impl CanvasError {
    /// Construct an invalid-params / validation error (`-32602`).
    #[must_use]
    pub fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: -32602,
            message: message.into(),
        }
    }

    /// Construct an internal / IO / security-gate error (`-32603`).
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            code: -32603,
            message: message.into(),
        }
    }

    /// Convert to a JSON-RPC error tuple.
    #[must_use]
    pub fn into_rpc_err(self) -> (i64, String, Option<Value>) {
        (self.code, self.message, None)
    }
}

impl std::fmt::Display for CanvasError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CanvasError {}

/// On-disk session metadata persisted at `<sessions_root>/<session_id>/session.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoCreateSessionV1 {
    /// Schema identifier (`"diffspan-cocreate-session/1"`).
    pub schema_version: String,
    /// Validated session identifier (`[A-Za-z0-9_-]{4,64}`).
    pub session_id: String,
    /// Absolute workspace root path opened by the desktop app.
    pub workspace_root: String,
    /// Human-friendly workspace name.
    pub workspace_name: String,
    /// Target kind (e.g. `"directory"`, `"xlsx"`, `"docx"`, `"csv"`, `"file"`).
    pub target_kind: String,
    /// Selected workspace-relative paths.
    pub selected_rel_paths: Vec<String>,
    /// Baseline content anchor digest/id created when the session opened.
    pub baseline_anchor_id: String,
    /// Whether baseline bytes were verified.
    pub baseline_verified_bytes: bool,
    /// When true (`@ds` mode), zero-plaintext checks and owner-only ACLs are mandatory.
    pub redaction_mode: bool,
    /// Whether desktop fell back to read-only review mode.
    pub read_only_fallback: bool,
    /// Current session lifecycle status.
    pub status: String,
    /// Unix timestamp in milliseconds when the session was created.
    pub created_at_ms: u64,
}

/// One typed visual block inside a [`CanvasSceneV1`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanvasBlockV1 {
    /// Block identifier unique within the scene.
    pub id: String,
    /// Block type; must be one of [`ALLOWED_BLOCK_TYPES`].
    #[serde(rename = "type")]
    pub block_type: String,
    /// Optional human-readable block title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Block-type-specific JSON payload fields.
    #[serde(flatten)]
    pub payload: BTreeMap<String, Value>,
}

/// Visual canvas scene persisted at `<sessions_root>/<session_id>/scene.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanvasSceneV1 {
    /// Schema identifier (`"diffspan-canvas-scene/1"`).
    pub schema_version: String,
    /// Owning session identifier.
    pub session_id: String,
    /// Monotonically increasing scene revision number.
    pub scene_version: u64,
    /// Optional scene heading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Ordered allowlisted blocks (at most [`MAX_SCENE_BLOCKS`]).
    pub blocks: Vec<CanvasBlockV1>,
    /// Unix timestamp in milliseconds when the scene was updated.
    pub updated_at_ms: u64,
}

/// One human annotation entry persisted inside `annotations.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanvasAnnotationV1 {
    /// Schema identifier (`"diffspan-canvas-annotation/1"`).
    pub schema_version: String,
    /// Unique annotation identifier.
    pub annotation_id: String,
    /// Monotonic sequence number assigned when drafted.
    pub seq: u64,
    /// Whether a human explicitly committed this annotation to the AI agent.
    pub committed: bool,
    /// Owning session identifier.
    pub session_id: String,
    /// Annotation tool name (e.g. `"pin"`, `"rect"`, `"ink"`, `"approve"`, `"edit"`).
    pub tool: String,
    /// Structured target anchor (block id, cell ref, line range, etc.).
    pub anchor: Value,
    /// Optional human decision (`"approve"`, `"reject"`, `"defer"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    /// Optional edited replacement value supplied by the human.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_value: Option<Value>,
    /// Optional free-text human note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Optional SVG path data (`d`) for freehand ink strokes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ink_svg_path: Option<String>,
    /// Optional normalized bounding box `[x, y, w, h]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub norm_bbox: Option<[f64; 4]>,
    /// Unix timestamp in milliseconds when the annotation was created.
    pub created_at_ms: u64,
}

/// Annotation ledger persisted at `<sessions_root>/<session_id>/annotations.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanvasAnnotationsFileV1 {
    /// Schema identifier (`"diffspan-canvas-annotations/1"`).
    pub schema_version: String,
    /// Owning session identifier.
    pub session_id: String,
    /// Highest drafted annotation sequence number (private until committed).
    pub draft_seq: u64,
    /// Highest human-committed annotation sequence number visible to MCP tools.
    pub committed_seq: u64,
    /// All recorded draft and committed annotations in sequence order.
    pub annotations: Vec<CanvasAnnotationV1>,
}

/// Non-blocking response returned by [`read_committed_annotations`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReadAnnotationsResultV1 {
    /// Either `"awaiting_human_commit"` or `"committed"`.
    pub status: String,
    /// Owning session identifier.
    pub session_id: String,
    /// Highest committed sequence number.
    pub committed_seq: u64,
    /// Highest drafted sequence number.
    pub draft_seq: u64,
    /// Count of annotations not yet committed by the human.
    pub uncommitted_draft_count: usize,
    /// Cursor value equal to `committed_seq` for the next non-blocking read.
    pub latest_seq: u64,
    /// Committed annotations matching `since_seq < seq <= committed_seq`.
    pub annotations: Vec<CanvasAnnotationV1>,
    /// Baseline anchor identifier bound to the session.
    pub baseline_anchor_id: String,
    /// Number of checklist approval items without a committed human decision.
    pub pending_approval_count: usize,
}

/// Concise summary returned by [`write_scene`] and `diffspan_canvas_render`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneWriteSummaryV1 {
    /// Owning session identifier.
    pub session_id: String,
    /// New scene revision number.
    pub scene_version: u64,
    /// Number of blocks accepted into `scene.json`.
    pub accepted_blocks: usize,
    /// Unique lowercase SVG/HTML tags stripped across all blocks.
    pub sanitized_removed_tags: Vec<String>,
    /// Total count of attributes stripped across all `svg_diagram` blocks.
    pub sanitized_removed_attrs: usize,
    /// True if any `svg_diagram` block hit the 500-element cap.
    pub truncated: bool,
    /// Brief instruction guiding the agent on next visual review step.
    pub canvas_hint: String,
    /// Optional one-time localhost review link issued when a local gateway is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_url: Option<String>,
}

/// Validate a canvas `session_id` strictly against ASCII `[A-Za-z0-9_-]{4,64}`.
///
/// Rejects path separators, `..`, `:`, null bytes, whitespace, non-ASCII, and
/// out-of-range lengths.
///
/// # Errors
///
/// Returns [`CanvasError::invalid`] when `session_id` violates the allowlist.
pub fn validate_session_id(session_id: &str) -> Result<(), CanvasError> {
    if session_id.len() < 4 || session_id.len() > 64 {
        return Err(CanvasError::invalid(
            "invalid session_id: length must be between 4 and 64 ASCII characters",
        ));
    }
    if session_id.contains("..")
        || session_id.contains('/')
        || session_id.contains('\\')
        || session_id.contains(':')
        || session_id.contains('\0')
    {
        return Err(CanvasError::invalid(
            "invalid session_id: forbidden path character detected",
        ));
    }
    if !session_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CanvasError::invalid(
            "invalid session_id: only ASCII [A-Za-z0-9_-] characters are allowed",
        ));
    }
    Ok(())
}

/// Normalize a canonical directory path into a stable hash input key.
fn canonical_root_key(canon_root: &Path) -> String {
    let raw = canon_root.to_string_lossy();
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!("//{unc}")
    } else if let Some(win) = raw.strip_prefix(r"\\?\") {
        win.to_string()
    } else {
        raw.into_owned()
    };
    let normalized = stripped.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Sanitize a directory basename into ASCII `[A-Za-z0-9_-]` bytes.
fn sanitize_dir_label(canon_root: &Path, max_len: usize) -> String {
    let raw = canon_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_sep = false;
        } else if ch == '-' || ch == '_' {
            if !out.is_empty() && !prev_sep {
                out.push(ch);
                prev_sep = true;
            }
        } else if !out.is_empty() && !prev_sep {
            out.push('_');
            prev_sep = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    let trimmed = out.trim_matches(|c| c == '_' || c == '-');
    if trimmed.is_empty() {
        "root".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Derive a deterministic project-bound canvas session ID from `canon_root`.
///
/// Format: `proj_<sanitized_dir_name>_<short_blake3_8hex>`.
/// Guaranteed to match ASCII `[A-Za-z0-9_-]{4,64}`.
#[must_use]
pub fn project_session_id_for_root(canon_root: &Path) -> String {
    let key = canonical_root_key(canon_root);
    let digest = ContentRevision::of_bytes(key.as_bytes()).0;
    let hex = digest.strip_prefix("blake3:").unwrap_or(digest.as_str());
    let short_hex: String = hex.chars().take(8).collect();
    // "proj_" (5) + sanitized (<= 50) + "_" (1) + short_hex (8) <= 64.
    let label = sanitize_dir_label(canon_root, 50);
    format!("proj_{label}_{short_hex}")
}

/// Ensure a deterministic project-bound `session.json` exists for `canon_root`
/// under `sessions_root`, preserving any existing session's `redaction_mode`.
///
/// Rejects symlinked `sessions_root` or session directory paths and applies
/// owner-only permissions when `redaction_mode` is true.
///
/// # Errors
///
/// Returns [`CanvasError`] on symlinked paths, invalid session data, or I/O error.
pub fn ensure_project_session(
    sessions_root: &Path,
    canon_root: &Path,
    redaction_mode: bool,
) -> Result<CoCreateSessionV1, CanvasError> {
    let session_id = project_session_id_for_root(canon_root);
    validate_session_id(&session_id)?;
    if is_symlink(sessions_root) {
        return Err(CanvasError::invalid(
            "refusing symlinked canvas sessions_root",
        ));
    }
    let candidate = sessions_root.join(&session_id);
    if is_symlink(&candidate) {
        return Err(CanvasError::invalid(format!(
            "refusing symlinked session directory for `{session_id}`"
        )));
    }
    if candidate.join(SESSION_FILE).exists() {
        return load_session(sessions_root, &session_id);
    }
    let workspace_name = canon_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| "workspace".to_string());
    let baseline_anchor_id = ContentRevision::of_bytes(canonical_root_key(canon_root).as_bytes()).0;
    let session = CoCreateSessionV1 {
        schema_version: SESSION_SCHEMA_VERSION.to_string(),
        session_id,
        workspace_root: canon_root.display().to_string(),
        workspace_name,
        target_kind: "directory".to_string(),
        selected_rel_paths: Vec::new(),
        baseline_anchor_id,
        baseline_verified_bytes: false,
        redaction_mode,
        read_only_fallback: false,
        status: "active".to_string(),
        created_at_ms: now_unix_ms(),
    };
    write_session(sessions_root, &session)?;
    Ok(session)
}

/// Resolve and authorize an optional `project_root` against `allowed_roots`.
///
/// When `raw_project_root` is `None`, returns `allowed_roots[0]`. Rejects
/// empty paths, `..` traversal, symlinks, non-directories, and paths outside
/// every entry in `allowed_roots` with [`CanvasError::internal`] (`-32603`).
fn resolve_authorized_project_root(
    allowed_roots: &[PathBuf],
    raw_project_root: Option<&str>,
) -> Result<PathBuf, CanvasError> {
    if allowed_roots.is_empty() {
        return Err(CanvasError::invalid(
            "invalid params: `session_id` required when no project root is configured",
        ));
    }
    let Some(raw) = raw_project_root else {
        return Ok(allowed_roots[0].clone());
    };
    if raw.trim().is_empty() {
        return Err(CanvasError::internal(
            "Scope violation: `project_root` must not be empty",
        ));
    }
    let candidate_raw = Path::new(raw);
    if candidate_raw
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(CanvasError::internal(
            "Scope violation: `project_root` escapes allowed root via `..`",
        ));
    }
    let joined = if candidate_raw.is_absolute() {
        candidate_raw.to_path_buf()
    } else {
        allowed_roots[0].join(candidate_raw)
    };
    if is_symlink(&joined) {
        return Err(CanvasError::internal(
            "Scope violation: symlinked `project_root` rejected",
        ));
    }
    for root in allowed_roots {
        crate::path_hints::reject_symlinks_under_root(root, root, &joined)
            .map_err(|(_, msg, _)| CanvasError::internal(msg))?;
    }
    let canonical = fs::canonicalize(&joined).map_err(|e| {
        CanvasError::internal(format!(
            "Scope violation: `project_root` outside allowed roots or unreadable: {e}"
        ))
    })?;
    let Some(matched_root) = allowed_roots
        .iter()
        .find(|r| canonical.starts_with(r.as_path()))
    else {
        return Err(CanvasError::internal(
            "Scope violation: `project_root` outside allowed roots",
        ));
    };
    if !canonical.is_dir() {
        return Err(CanvasError::invalid(
            "invalid params: `project_root` must be a directory",
        ));
    }
    crate::path_hints::reject_symlinks_under_root(matched_root, matched_root, &joined)
        .map_err(|(_, msg, _)| CanvasError::internal(msg))?;
    Ok(canonical)
}

fn is_symlink_or_reparse_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| is_symlink_or_reparse_meta(&meta))
        .unwrap_or(false)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Resolve and confine `<sessions_root>/<session_id>`, rejecting symlinks and
/// any canonical path escape.
///
/// Requires `sessions_root` and the session directory to already exist and not
/// be symbolic links.
///
/// # Errors
///
/// Returns [`CanvasError`] on invalid `session_id`, missing/symlinked root or
/// session directory, or canonical containment failure.
pub fn resolve_session_dir(sessions_root: &Path, session_id: &str) -> Result<PathBuf, CanvasError> {
    validate_session_id(session_id)?;
    if is_symlink(sessions_root) {
        return Err(CanvasError::invalid(
            "refusing symlinked canvas sessions_root",
        ));
    }
    let root_meta = fs::symlink_metadata(sessions_root)
        .map_err(|e| CanvasError::invalid(format!("canvas sessions_root unavailable: {e}")))?;
    if !root_meta.file_type().is_dir() {
        return Err(CanvasError::invalid(
            "canvas sessions_root must be a directory",
        ));
    }
    let canon_root = fs::canonicalize(sessions_root)
        .map_err(|e| CanvasError::internal(format!("failed to canonicalize sessions_root: {e}")))?;
    let candidate = sessions_root.join(session_id);
    if is_symlink(&candidate) {
        return Err(CanvasError::invalid(format!(
            "refusing symlinked session directory for `{session_id}`"
        )));
    }
    let meta = fs::symlink_metadata(&candidate).map_err(|_| {
        CanvasError::invalid(format!("canvas session `{session_id}` does not exist"))
    })?;
    if !meta.file_type().is_dir() {
        return Err(CanvasError::invalid(format!(
            "canvas session path for `{session_id}` is not a directory"
        )));
    }
    let canon_dir = fs::canonicalize(&candidate)
        .map_err(|e| CanvasError::internal(format!("failed to canonicalize session dir: {e}")))?;
    if !canon_dir.starts_with(&canon_root) || canon_dir.parent() != Some(canon_root.as_path()) {
        return Err(CanvasError::invalid(format!(
            "canvas session path for `{session_id}` escapes sessions_root"
        )));
    }
    Ok(canon_dir)
}

fn ensure_regular_or_absent(path: &Path, label: &str) -> Result<(), CanvasError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse_meta(&meta) {
                return Err(CanvasError::invalid(format!("refusing symlinked {label}")));
            }
            if !meta.file_type().is_file() {
                return Err(CanvasError::invalid(format!(
                    "{label} must be a regular file"
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CanvasError::internal(format!(
            "failed to inspect {label}: {err}"
        ))),
    }
}

#[cfg(target_os = "macos")]
fn is_macos_system_root_symlink(ancestor: &Path, target: &Path) -> bool {
    if ancestor == target {
        return false;
    }
    let expected = match ancestor.to_str() {
        Some("/var") => "private/var",
        Some("/tmp") => "private/tmp",
        Some("/etc") => "private/etc",
        _ => return false,
    };
    fs::read_link(ancestor)
        .map(|link_target| {
            link_target == Path::new(expected) || link_target == Path::new("/").join(expected)
        })
        .unwrap_or(false)
}

#[cfg(not(target_os = "macos"))]
fn is_macos_system_root_symlink(_ancestor: &Path, _target: &Path) -> bool {
    false
}

fn check_no_symlink_or_reparse_ancestors(path: &Path) -> Result<(), ()> {
    let mut found_existing = false;
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                found_existing = true;
                if is_symlink_or_reparse_meta(&meta)
                    && !is_macos_system_root_symlink(ancestor, path)
                {
                    return Err(());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(()),
        }
    }
    if found_existing {
        Ok(())
    } else {
        Err(())
    }
}

#[cfg(unix)]
fn current_uid_cached() -> Result<u32, ()> {
    static CACHED_UID: std::sync::OnceLock<Result<u32, ()>> = std::sync::OnceLock::new();
    *CACHED_UID.get_or_init(|| {
        let output = std::process::Command::new("id")
            .arg("-u")
            .output()
            .map_err(|_| ())?;
        if !output.status.success() {
            return Err(());
        }
        let text = String::from_utf8(output.stdout).map_err(|_| ())?;
        text.trim().parse::<u32>().map_err(|_| ())
    })
}

#[cfg(windows)]
fn windows_path_arg(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let text = raw.as_ref();
    if let Some(rest) = text.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = text.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else if let Some(rest) = text.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else if let Some(rest) = text.strip_prefix("//?/") {
        rest.to_string()
    } else {
        text.to_string()
    }
}

#[cfg(windows)]
fn current_windows_sid_cached() -> Result<String, ()> {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    static CACHED_SID: std::sync::OnceLock<Result<String, ()>> = std::sync::OnceLock::new();
    CACHED_SID
        .get_or_init(|| {
            let output = std::process::Command::new("whoami")
                .args(["/user", "/fo", "csv", "/nh"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|_| ())?;
            if !output.status.success() {
                return Err(());
            }
            let text = String::from_utf8(output.stdout).map_err(|_| ())?;
            let line = text
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .ok_or(())?;
            let (_, sid_raw) = line.rsplit_once(',').ok_or(())?;
            let sid = sid_raw.trim().trim_matches('"').trim();
            if sid.len() < 6
                || !sid.starts_with("S-1-")
                || !sid.chars().all(|c| matches!(c, 'S' | '-' | '0'..='9'))
            {
                return Err(());
            }
            Ok(sid.to_string())
        })
        .clone()
}

#[cfg(windows)]
fn verify_windows_dir_acl(
    dir: &Path,
    current_sid: &str,
    allow_system_admins: bool,
) -> Result<(), ()> {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const ACL_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$p = $env:DIFFSPAN_ACL_PATH
$sec = [System.IO.Directory]::GetAccessControl($p, [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access)
Write-Output ('OWNER=' + $sec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value)
foreach ($r in $sec.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
    if ($r.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) {
        Write-Output ('ALLOW=' + $r.IdentityReference.Value)
    }
}
"#;
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ACL_SCRIPT])
        .env("DIFFSPAN_ACL_PATH", windows_path_arg(dir))
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| ())?;
    if !output.status.success() {
        return Err(());
    }
    let text = String::from_utf8(output.stdout).map_err(|_| ())?;
    let mut owner: Option<&str> = None;
    let mut current_allowed = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(value) = line.strip_prefix("OWNER=") {
            owner = Some(value.trim());
        } else if let Some(value) = line.strip_prefix("ALLOW=") {
            let sid = value.trim();
            let is_current = sid.eq_ignore_ascii_case(current_sid);
            if is_current {
                current_allowed = true;
            }
            let permitted = is_current
                || (allow_system_admins
                    && (sid.eq_ignore_ascii_case("S-1-5-18")
                        || sid.eq_ignore_ascii_case("S-1-5-32-544")));
            if !permitted {
                return Err(());
            }
        }
    }
    let Some(owner) = owner else {
        return Err(());
    };
    if !owner.eq_ignore_ascii_case(current_sid) || !current_allowed {
        return Err(());
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_owner_only_ticket_dir(dir: &Path) -> Result<(), ()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    check_no_symlink_or_reparse_ancestors(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse_meta(&meta) || !meta.is_dir() {
                return Err(());
            }
            let current_uid = current_uid_cached()?;
            if meta.uid() != current_uid || (meta.mode() & 0o077) != 0 {
                return Err(());
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let current_uid = current_uid_cached()?;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(dir).map_err(|_| ())?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|_| ())?;
            let post = fs::symlink_metadata(dir).map_err(|_| ())?;
            if is_symlink_or_reparse_meta(&post)
                || !post.is_dir()
                || post.uid() != current_uid
                || (post.mode() & 0o777) != 0o700
            {
                return Err(());
            }
            Ok(())
        }
        Err(_) => Err(()),
    }
}

#[cfg(windows)]
fn ensure_owner_only_ticket_dir(dir: &Path) -> Result<(), ()> {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    check_no_symlink_or_reparse_ancestors(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse_meta(&meta) || !meta.is_dir() {
                return Err(());
            }
            let sid = current_windows_sid_cached()?;
            verify_windows_dir_acl(dir, &sid, true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            const SET_OWNER_ONLY_ACL_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$p = $env:DIFFSPAN_ACL_PATH
$sid = New-Object System.Security.Principal.SecurityIdentifier($env:DIFFSPAN_ACL_SID)
$sec = [System.IO.Directory]::GetAccessControl($p, [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access)
if ($sec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $sid.Value) {
    $sec.SetOwner($sid)
}
$sec.SetAccessRuleProtection($true, $false)
foreach ($r in @($sec.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
    [void]$sec.RemoveAccessRuleSpecific($r)
}
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    $sid,
    [System.Security.AccessControl.FileSystemRights]::FullControl,
    ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$sec.SetAccessRule($rule)
[System.IO.Directory]::SetAccessControl($p, $sec)
"#;
            let sid = current_windows_sid_cached()?;
            fs::create_dir(dir).map_err(|_| ())?;
            let acl_ok = std::process::Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    SET_OWNER_ONLY_ACL_SCRIPT,
                ])
                .env("DIFFSPAN_ACL_PATH", windows_path_arg(dir))
                .env("DIFFSPAN_ACL_SID", &sid)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map(|output| output.status.success())
                .unwrap_or(false);
            if !acl_ok {
                return Err(());
            }
            if verify_windows_dir_acl(dir, &sid, false).is_err() {
                return Err(());
            }
            Ok(())
        }
        Err(_) => Err(()),
    }
}

#[cfg(not(any(unix, windows)))]
fn ensure_owner_only_ticket_dir(dir: &Path) -> Result<(), ()> {
    check_no_symlink_or_reparse_ancestors(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse_meta(&meta) || !meta.is_dir() {
                return Err(());
            }
            Err(())
        }
        Err(_) => Err(()),
    }
}

fn sweep_expired_tickets(ticket_dir: &Path, now_secs: u64) {
    let Ok(entries) = fs::read_dir(ticket_dir) else {
        return;
    };
    for entry in entries.take(512).flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("ticket_") || !name.ends_with(".json") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_meta(&meta) || !meta.is_file() || meta.len() > 65_536 {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let expires = parsed.get("expires_at_unix_secs").and_then(Value::as_u64);
        if expires.is_some_and(|exp| now_secs > exp) {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Mask valid `<<DS:[A-Z0-9_]+>>` session anchors so outbound leak scanning
/// allows clean anchored references while still catching raw secrets.
fn mask_ds_anchors(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<<DS:") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let Some(end) = after.find(">>") else {
            out.push_str(after);
            return out;
        };
        let token = &after[..end + 2];
        if is_ds_anchor_token(token) {
            out.push_str("<DS>");
        } else {
            out.push_str(token);
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Collect every object key and string leaf from a JSON value so text leak
/// scanners never falsely flag numeric epoch-millisecond timestamps as Luhn cards.
fn collect_json_strings(value: &Value, out: &mut String) {
    match value {
        Value::String(text) => {
            if !text.is_empty() {
                out.push_str(text);
                out.push('\n');
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (key, entry) in map {
                if !key.is_empty() {
                    out.push_str(key);
                    out.push('\n');
                }
                collect_json_strings(entry, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Enforce the `@ds` zero-plaintext disk boundary using both
/// `diff_sdk::outbound_leak_gate::scan_outbound_bytes` and
/// `DsGatewayState::ensure_zero_raw_leak_value`.
///
/// Fails closed without modifying `ds_state` or echoing any raw secret text.
fn enforce_ds_zero_plaintext(
    logical_name: &str,
    serialized_json: &str,
    ds_state: Option<&DsGatewayState>,
) -> Result<(), CanvasError> {
    let value: Value = serde_json::from_str(serialized_json)
        .map_err(|e| CanvasError::internal(format!("invalid JSON for leak check: {e}")))?;
    let canonical = serde_json::to_string(&value)
        .map_err(|e| CanvasError::internal(format!("re-serialize JSON for leak check: {e}")))?;

    // 1. Check registered mapped secrets verbatim against the full canonical JSON.
    if let Some(state) = ds_state {
        if state
            .anchor_to_secret
            .values()
            .any(|secret| !secret.is_empty() && canonical.contains(secret.as_str()))
        {
            return Err(CanvasError::internal(
                "blocked by @ds zero-plaintext boundary: registered secret detected",
            ));
        }
    }

    // 2. Run outbound leak gate (including redact-core) on anchor-masked string leaves & keys.
    let mut strings_blob = String::new();
    collect_json_strings(&value, &mut strings_blob);
    let masked = mask_ds_anchors(&strings_blob);
    let report = scan_outbound_bytes(
        logical_name,
        masked.as_bytes(),
        &OutboundGateOptions::default(),
    );
    if !report.passed || !report.findings.is_empty() {
        let mut categories: BTreeSet<String> = BTreeSet::new();
        for finding in &report.findings {
            categories.insert(format!("{:?}", finding.category));
        }
        let summary = if categories.is_empty() {
            "incomplete scan coverage".to_string()
        } else {
            categories.into_iter().collect::<Vec<_>>().join(", ")
        };
        return Err(CanvasError::internal(format!(
            "blocked by @ds zero-plaintext boundary: {summary}"
        )));
    }

    // 3. Re-verify via DsGatewayState::ensure_zero_raw_leak_value on a throwaway clone;
    //    reject if it errors OR would have had to scrub any token.
    let mut checker = ds_state.cloned().unwrap_or_default();
    let mut scrubbed_value = value.clone();
    checker
        .ensure_zero_raw_leak_value(&mut scrubbed_value)
        .map_err(|(_, _, _)| {
            CanvasError::internal(
                "blocked by @ds zero-plaintext boundary: raw leak rejected by gateway scrubber",
            )
        })?;
    if scrubbed_value != value {
        return Err(CanvasError::internal(
            "blocked by @ds zero-plaintext boundary: unredacted secret pattern detected",
        ));
    }
    Ok(())
}

/// Write `bytes` atomically into `target` inside `session_dir`, applying
/// owner-only permissions on both temp and final files when `restrict_acl` is true.
fn atomic_write_file(
    session_dir: &Path,
    file_name: &str,
    bytes: &[u8],
    restrict_acl: bool,
) -> Result<(), CanvasError> {
    let target = session_dir.join(file_name);
    ensure_regular_or_absent(&target, file_name)?;

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!("{file_name}.{}.{seq}.tmp", std::process::id());
    let tmp = session_dir.join(tmp_name);
    ensure_regular_or_absent(&tmp, "temp file")?;

    let mut file = fs::File::create(&tmp)
        .map_err(|e| CanvasError::internal(format!("failed to create temp file: {e}")))?;
    let write_res = file
        .write_all(bytes)
        .and_then(|()| {
            if restrict_acl {
                restrict_owner_only_permissions(&tmp).map_err(|e| {
                    std::io::Error::new(e.kind(), format!("restrict temp permissions: {e}"))
                })
            } else {
                Ok(())
            }
        })
        .and_then(|()| file.sync_all());
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(CanvasError::internal(format!(
            "failed to write temp file: {err}"
        )));
    }
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(CanvasError::internal(format!(
            "failed to atomically replace {file_name}: {err}"
        )));
    }
    if restrict_acl {
        restrict_owner_only_permissions(&target).map_err(|e| {
            CanvasError::internal(format!("failed to restrict {file_name} permissions: {e}"))
        })?;
    }
    Ok(())
}

/// Load and validate `session.json` for an existing canvas session.
///
/// # Errors
///
/// Returns [`CanvasError`] if the session does not exist, fails confinement or
/// symlink checks, is unreadable, or has an invalid schema/session ID.
pub fn load_session(
    sessions_root: &Path,
    session_id: &str,
) -> Result<CoCreateSessionV1, CanvasError> {
    let dir = resolve_session_dir(sessions_root, session_id)?;
    let path = dir.join(SESSION_FILE);
    ensure_regular_or_absent(&path, SESSION_FILE)?;
    let text = fs::read_to_string(&path).map_err(|_| {
        CanvasError::invalid(format!(
            "canvas session `{session_id}` missing {SESSION_FILE}"
        ))
    })?;
    let session: CoCreateSessionV1 = serde_json::from_str(&text)
        .map_err(|e| CanvasError::invalid(format!("invalid {SESSION_FILE}: {e}")))?;
    if session.schema_version != SESSION_SCHEMA_VERSION {
        return Err(CanvasError::invalid(format!(
            "unsupported {SESSION_FILE} schema_version `{}`",
            session.schema_version
        )));
    }
    if session.session_id != session_id {
        return Err(CanvasError::invalid(format!(
            "{SESSION_FILE} session_id mismatch"
        )));
    }
    Ok(session)
}

/// Create or update `session.json` inside `<sessions_root>/<session.session_id>`.
///
/// Applies owner-only permissions when `session.redaction_mode` is true.
///
/// # Errors
///
/// Returns [`CanvasError`] on invalid `session_id`, symlinked paths, or I/O error.
pub fn write_session(
    sessions_root: &Path,
    session: &CoCreateSessionV1,
) -> Result<PathBuf, CanvasError> {
    validate_session_id(&session.session_id)?;
    if session.schema_version != SESSION_SCHEMA_VERSION {
        return Err(CanvasError::invalid(format!(
            "session schema_version must be `{SESSION_SCHEMA_VERSION}`"
        )));
    }
    if is_symlink(sessions_root) {
        return Err(CanvasError::invalid(
            "refusing symlinked canvas sessions_root",
        ));
    }
    fs::create_dir_all(sessions_root)
        .map_err(|e| CanvasError::internal(format!("failed to create sessions_root: {e}")))?;
    let dir = sessions_root.join(&session.session_id);
    if is_symlink(&dir) {
        return Err(CanvasError::invalid(
            "refusing symlinked canvas session directory",
        ));
    }
    fs::create_dir_all(&dir)
        .map_err(|e| CanvasError::internal(format!("failed to create session directory: {e}")))?;
    let canon_dir = resolve_session_dir(sessions_root, &session.session_id)?;
    let json_text = serde_json::to_string(session)
        .map_err(|e| CanvasError::internal(format!("failed to serialize {SESSION_FILE}: {e}")))?;
    atomic_write_file(
        &canon_dir,
        SESSION_FILE,
        json_text.as_bytes(),
        session.redaction_mode,
    )?;
    Ok(canon_dir)
}

/// Load `scene.json` if present for an existing canvas session.
///
/// # Errors
///
/// Returns [`CanvasError`] on invalid session, symlinked path, or corrupt JSON.
pub fn load_scene(
    sessions_root: &Path,
    session_id: &str,
) -> Result<Option<CanvasSceneV1>, CanvasError> {
    let dir = resolve_session_dir(sessions_root, session_id)?;
    let path = dir.join(SCENE_FILE);
    ensure_regular_or_absent(&path, SCENE_FILE)?;
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path)
        .map_err(|e| CanvasError::internal(format!("failed to read {SCENE_FILE}: {e}")))?;
    if bytes.len() > MAX_SCENE_BYTES {
        return Err(CanvasError::invalid(format!(
            "{SCENE_FILE} exceeds {MAX_SCENE_BYTES} byte cap"
        )));
    }
    let scene: CanvasSceneV1 = serde_json::from_slice(&bytes)
        .map_err(|e| CanvasError::invalid(format!("invalid {SCENE_FILE}: {e}")))?;
    if scene.schema_version != SCENE_SCHEMA_VERSION || scene.session_id != session_id {
        return Err(CanvasError::invalid(format!(
            "{SCENE_FILE} schema or session_id mismatch"
        )));
    }
    Ok(Some(scene))
}

fn sanitize_blocks(
    raw_blocks: Vec<CanvasBlockV1>,
    removed_tags: &mut Vec<String>,
    removed_attrs: &mut usize,
    truncated: &mut bool,
) -> Result<Vec<CanvasBlockV1>, CanvasError> {
    let mut out = Vec::with_capacity(raw_blocks.len());
    for mut block in raw_blocks {
        if !ALLOWED_BLOCK_TYPES.contains(&block.block_type.as_str()) {
            return Err(CanvasError::invalid(format!(
                "unsupported canvas block type `{}`",
                block.block_type
            )));
        }
        if block.id.trim().is_empty() || block.id.len() > 128 {
            return Err(CanvasError::invalid(
                "canvas block `id` must be a non-empty string up to 128 bytes",
            ));
        }
        if block.block_type == "svg_diagram" {
            if let Some(Value::String(raw_svg)) = block.payload.get("svg").cloned() {
                let res = sanitize_svg(&raw_svg);
                for tag in res.removed_tags {
                    if !removed_tags.contains(&tag) && removed_tags.len() < 128 {
                        removed_tags.push(tag);
                    }
                }
                *removed_attrs += res.removed_attrs;
                *truncated |= res.truncated;
                block
                    .payload
                    .insert("svg".to_string(), Value::String(res.sanitized_svg));
            }
        } else if block.block_type == "markdown_note" {
            for key in ["markdown", "content", "body", "text", "note"] {
                if let Some(Value::String(raw_md)) = block.payload.get(key).cloned() {
                    let clean = sanitize_markdown_note(&raw_md);
                    block.payload.insert(key.to_string(), Value::String(clean));
                }
            }
        }
        out.push(block);
    }
    Ok(out)
}

/// Validate, sanitize, zero-leak-check (in `@ds` mode), and atomically write
/// `<sessions_root>/<session_id>/scene.json`.
///
/// Never touches workspace source files and never creates a missing session.
///
/// # Errors
///
/// Returns [`CanvasError`] if the session is missing/invalid, block types or
/// limits (`<= 64` blocks, `<= 2 MiB`) are violated, `@ds` zero-plaintext
/// enforcement fails, or atomic disk persistence fails.
pub fn write_scene(
    sessions_root: &Path,
    session_id: &str,
    title: Option<String>,
    blocks: Vec<CanvasBlockV1>,
    replace: bool,
    ds_state: Option<&DsGatewayState>,
) -> Result<SceneWriteSummaryV1, CanvasError> {
    let session = load_session(sessions_root, session_id)?;
    let dir = resolve_session_dir(sessions_root, session_id)?;
    let existing = load_scene(sessions_root, session_id)?;

    let mut removed_tags = Vec::new();
    let mut removed_attrs = 0usize;
    let mut truncated = false;

    let sanitized_new = sanitize_blocks(
        blocks,
        &mut removed_tags,
        &mut removed_attrs,
        &mut truncated,
    )?;

    let (next_version, final_title, final_blocks) = if replace {
        let ver = existing
            .as_ref()
            .map_or(1, |s| s.scene_version.saturating_add(1));
        (ver, title, sanitized_new)
    } else {
        let (ver, mut combined, prev_title) = match existing {
            Some(prev) => (
                prev.scene_version.saturating_add(1),
                prev.blocks,
                prev.title,
            ),
            None => (1, Vec::new(), None),
        };
        combined.extend(sanitized_new);
        (ver, title.or(prev_title), combined)
    };

    if final_blocks.len() > MAX_SCENE_BLOCKS {
        return Err(CanvasError::invalid(format!(
            "canvas scene exceeds maximum of {MAX_SCENE_BLOCKS} blocks (got {})",
            final_blocks.len()
        )));
    }

    let scene = CanvasSceneV1 {
        schema_version: SCENE_SCHEMA_VERSION.to_string(),
        session_id: session_id.to_string(),
        scene_version: next_version,
        title: final_title,
        blocks: final_blocks,
        updated_at_ms: now_unix_ms(),
    };

    let serialized = serde_json::to_string(&scene)
        .map_err(|e| CanvasError::internal(format!("failed to serialize {SCENE_FILE}: {e}")))?;
    if serialized.len() > MAX_SCENE_BYTES {
        return Err(CanvasError::invalid(format!(
            "canvas scene exceeds maximum size of {MAX_SCENE_BYTES} bytes (got {})",
            serialized.len()
        )));
    }

    if session.redaction_mode {
        enforce_ds_zero_plaintext(SCENE_FILE, &serialized, ds_state)?;
    }

    atomic_write_file(
        &dir,
        SCENE_FILE,
        serialized.as_bytes(),
        session.redaction_mode,
    )?;

    fn maybe_issue_gateway_review_url(
        sessions_root: &std::path::Path,
        session_id: &str,
    ) -> Option<String> {
        let state_dir = sessions_root.parent()?;
        check_no_symlink_or_reparse_ancestors(state_dir).ok()?;
        let state_meta = fs::symlink_metadata(state_dir).ok()?;
        if is_symlink_or_reparse_meta(&state_meta) || !state_meta.is_dir() {
            return None;
        }
        let runtime_path = state_dir.join("gateway_runtime.json");
        let runtime_meta = fs::symlink_metadata(&runtime_path).ok()?;
        if is_symlink_or_reparse_meta(&runtime_meta) || !runtime_meta.is_file() {
            return None;
        }
        let raw = fs::read_to_string(&runtime_path).ok()?;
        let parsed: serde_json::Value = serde_json::from_str(&raw).ok()?;
        if parsed.get("schema_version")?.as_str()? != "diffspan-gateway-runtime/1" {
            return None;
        }
        if parsed.get("ticket_dir")?.as_str()? != "gateway_tickets" {
            return None;
        }
        let port_u64 = parsed.get("port")?.as_u64()?;
        if port_u64 == 0 || port_u64 > u16::MAX as u64 {
            return None;
        }
        let port = port_u64 as u16;
        let ticket_dir = state_dir.join("gateway_tickets");
        check_no_symlink_or_reparse_ancestors(&ticket_dir).ok()?;
        let ticket_meta = fs::symlink_metadata(&ticket_dir).ok()?;
        if is_symlink_or_reparse_meta(&ticket_meta) || !ticket_meta.is_dir() {
            return None;
        }
        ensure_owner_only_ticket_dir(&ticket_dir).ok()?;
        let ticket = diff_sdk::dsvault_container::generate_random_token_hex();
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        sweep_expired_tickets(&ticket_dir, now_secs);
        let expires = now_secs.saturating_add(300);
        let ticket_json = serde_json::json!({
            "session_id": session_id,
            "expires_at_unix_secs": expires,
        });
        let final_path = ticket_dir.join(format!("ticket_{ticket}.json"));
        let tmp_path = ticket_dir.join(format!(".ticket_{ticket}.tmp"));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp_path).ok()?;
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;

            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let Ok(sid) = current_windows_sid_cached() else {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return None;
            };
            let grant = format!("*{sid}:F");
            let icacls_ok = std::process::Command::new("icacls")
                .arg(windows_path_arg(&tmp_path))
                .arg("/inheritance:r")
                .arg("/grant:r")
                .arg(grant)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map(|output| output.status.success())
                .unwrap_or(false);
            if !icacls_ok {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return None;
            }
        }
        let write_res = file
            .write_all(ticket_json.to_string().as_bytes())
            .and_then(|()| {
                restrict_owner_only_permissions(&tmp_path).map_err(|e| {
                    std::io::Error::new(e.kind(), format!("restrict ticket permissions: {e}"))
                })
            })
            .and_then(|()| file.sync_all());
        drop(file);
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
            return None;
        }
        if fs::symlink_metadata(&final_path).is_ok() {
            let _ = fs::remove_file(&tmp_path);
            return None;
        }
        if fs::rename(&tmp_path, &final_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return None;
        }
        Some(format!("http://127.0.0.1:{port}/review?ticket={ticket}"))
    }

    Ok(SceneWriteSummaryV1 {
        session_id: session_id.to_string(),
        scene_version: scene.scene_version,
        accepted_blocks: scene.blocks.len(),
        sanitized_removed_tags: removed_tags,
        sanitized_removed_attrs: removed_attrs,
        truncated,
        canvas_hint: "Scene updated in desktop canvas. Call diffspan_canvas_read_annotations to check whether the human has committed annotations.".to_string(),
        review_url: maybe_issue_gateway_review_url(sessions_root, session_id),
    })
}

/// Load `annotations.json` for an existing session, returning an empty ledger
/// when the file does not yet exist.
///
/// # Errors
///
/// Returns [`CanvasError`] on invalid session, symlinked path, or corrupt JSON.
pub fn load_annotations(
    sessions_root: &Path,
    session_id: &str,
) -> Result<CanvasAnnotationsFileV1, CanvasError> {
    let dir = resolve_session_dir(sessions_root, session_id)?;
    let path = dir.join(ANNOTATIONS_FILE);
    ensure_regular_or_absent(&path, ANNOTATIONS_FILE)?;
    if !path.exists() {
        return Ok(CanvasAnnotationsFileV1 {
            schema_version: ANNOTATIONS_SCHEMA_VERSION.to_string(),
            session_id: session_id.to_string(),
            draft_seq: 0,
            committed_seq: 0,
            annotations: Vec::new(),
        });
    }
    let text = fs::read_to_string(&path)
        .map_err(|e| CanvasError::internal(format!("failed to read {ANNOTATIONS_FILE}: {e}")))?;
    let file: CanvasAnnotationsFileV1 = serde_json::from_str(&text)
        .map_err(|e| CanvasError::invalid(format!("invalid {ANNOTATIONS_FILE}: {e}")))?;
    if file.schema_version != ANNOTATIONS_SCHEMA_VERSION || file.session_id != session_id {
        return Err(CanvasError::invalid(format!(
            "{ANNOTATIONS_FILE} schema or session_id mismatch"
        )));
    }
    Ok(file)
}

/// Persist `annotations.json` atomically for an existing session, enforcing
/// `@ds` zero-plaintext checks and owner-only permissions when `session.redaction_mode` is true.
///
/// # Errors
///
/// Returns [`CanvasError`] on invalid session/schema, `@ds` leak rejection, or I/O error.
pub fn write_annotations(
    sessions_root: &Path,
    annotations: &CanvasAnnotationsFileV1,
    ds_state: Option<&DsGatewayState>,
) -> Result<(), CanvasError> {
    if annotations.schema_version != ANNOTATIONS_SCHEMA_VERSION {
        return Err(CanvasError::invalid(format!(
            "annotations schema_version must be `{ANNOTATIONS_SCHEMA_VERSION}`"
        )));
    }
    let session = load_session(sessions_root, &annotations.session_id)?;
    let dir = resolve_session_dir(sessions_root, &annotations.session_id)?;
    let serialized = serde_json::to_string(annotations).map_err(|e| {
        CanvasError::internal(format!("failed to serialize {ANNOTATIONS_FILE}: {e}"))
    })?;
    if session.redaction_mode {
        enforce_ds_zero_plaintext(ANNOTATIONS_FILE, &serialized, ds_state)?;
    }
    atomic_write_file(
        &dir,
        ANNOTATIONS_FILE,
        serialized.as_bytes(),
        session.redaction_mode,
    )
}

/// Advance `committed_seq` up to `target_seq` (clamped to `draft_seq`) and mark
/// matching annotations as `committed = true`.
///
/// Intended for the desktop host upon explicit human commit, never exposed to MCP.
///
/// # Errors
///
/// Returns [`CanvasError`] on invalid session, `@ds` leak rejection, or I/O error.
pub fn commit_annotations_up_to(
    sessions_root: &Path,
    session_id: &str,
    target_seq: u64,
    ds_state: Option<&DsGatewayState>,
) -> Result<CanvasAnnotationsFileV1, CanvasError> {
    let mut file = load_annotations(sessions_root, session_id)?;
    let next_committed = target_seq.min(file.draft_seq).max(file.committed_seq);
    file.committed_seq = next_committed;
    for ann in &mut file.annotations {
        if ann.seq <= next_committed {
            ann.committed = true;
        }
    }
    write_annotations(sessions_root, &file, ds_state)?;
    Ok(file)
}

fn count_pending_approvals(
    scene: Option<&CanvasSceneV1>,
    annotations: &CanvasAnnotationsFileV1,
) -> usize {
    let Some(scene) = scene else {
        return 0;
    };
    let decided_ids: BTreeSet<String> = annotations
        .annotations
        .iter()
        .filter(|a| a.seq <= annotations.committed_seq && a.decision.is_some())
        .filter_map(|a| {
            a.anchor
                .get("item_id")
                .or_else(|| a.anchor.get("id"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    let mut pending = 0usize;
    for block in &scene.blocks {
        if block.block_type != "checklist_approval" {
            continue;
        }
        let Some(items) = block.payload.get("items").and_then(Value::as_array) else {
            continue;
        };
        for item in items {
            let id = item.get("id").and_then(Value::as_str);
            if let Some(id) = id {
                if !decided_ids.contains(id) {
                    pending += 1;
                }
            } else {
                pending += 1;
            }
        }
    }
    pending
}

/// Immediately read committed annotations strictly satisfying
/// `since_seq < seq <= committed_seq`.
///
/// **Never blocks or sleeps.** Uncommitted human drafts (`seq > committed_seq`)
/// are never returned in `annotations`; only their count (`uncommitted_draft_count`)
/// and `draft_seq` watermark are surfaced so the agent can yield cleanly.
///
/// # Errors
///
/// Returns [`CanvasError`] on invalid session, symlinked path, or corrupt files.
pub fn read_committed_annotations(
    sessions_root: &Path,
    session_id: &str,
    since_seq: u64,
) -> Result<ReadAnnotationsResultV1, CanvasError> {
    let session = load_session(sessions_root, session_id)?;
    let file = load_annotations(sessions_root, session_id)?;
    let scene = load_scene(sessions_root, session_id)?;

    let uncommitted_draft_count = file
        .annotations
        .iter()
        .filter(|a| a.seq > file.committed_seq)
        .count();
    let pending_approval_count = count_pending_approvals(scene.as_ref(), &file);

    if file.committed_seq <= since_seq {
        return Ok(ReadAnnotationsResultV1 {
            status: "awaiting_human_commit".to_string(),
            session_id: session_id.to_string(),
            committed_seq: file.committed_seq,
            draft_seq: file.draft_seq,
            uncommitted_draft_count,
            latest_seq: file.committed_seq,
            annotations: Vec::new(),
            baseline_anchor_id: session.baseline_anchor_id,
            pending_approval_count,
        });
    }

    let committed: Vec<CanvasAnnotationV1> = file
        .annotations
        .into_iter()
        .filter(|a| a.seq <= file.committed_seq && a.seq > since_seq)
        .collect();

    Ok(ReadAnnotationsResultV1 {
        status: "committed".to_string(),
        session_id: session_id.to_string(),
        committed_seq: file.committed_seq,
        draft_seq: file.draft_seq,
        uncommitted_draft_count,
        latest_seq: file.committed_seq,
        annotations: committed,
        baseline_anchor_id: session.baseline_anchor_id,
        pending_approval_count,
    })
}

/// Public MCP tool names for the co-create visual canvas.
pub const CANVAS_TOOL_NAMES: [&str; 2] =
    ["diffspan_canvas_render", "diffspan_canvas_read_annotations"];

/// Build MCP tool descriptors (with explicit MCP annotations) for the two
/// co-create visual canvas tools.
#[must_use]
pub fn canvas_tool_definitions() -> Vec<Value> {
    serde_json::json!([
        {
            "name": "diffspan_canvas_render",
            "description": "Call after diff/investigation/draft evidence is ready when you need a visual co-review canvas: render sanitized review blocks into a co-create canvas session's scene.json (<= 64 blocks, <= 2 MiB). Omit session_id to auto-resolve the deterministic project-bound session for project_root or the primary allowed root. Never modifies workspace source files or self-approves changes.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {
                        "type": "string",
                        "pattern": "^[A-Za-z0-9_-]{4,64}$",
                        "description": "Optional explicit co-create canvas session ID. When omitted, resolves automatically to a deterministic project-bound session."
                    },
                    "project_root": {
                        "type": "string",
                        "description": "Optional authorized project root directory used to resolve the project-bound session when session_id is omitted. Must lie within allowed roots."
                    },
                    "title": {
                        "type": "string",
                        "description": "Optional scene title."
                    },
                    "blocks": {
                        "type": "array",
                        "maxItems": MAX_SCENE_BLOCKS,
                        "items": { "type": "object" },
                        "description": "Allowlisted canvas blocks (sheet_diff_grid, doc_split_diff, node_graph, chart_card, checklist_approval, markdown_note, svg_diagram)."
                    },
                    "replace": {
                        "type": "boolean",
                        "default": true,
                        "description": "Whether to replace existing scene blocks (true) or append to them (false)."
                    }
                },
                "required": ["blocks"],
                "additionalProperties": false
            }
        },
        {
            "name": "diffspan_canvas_read_annotations",
            "description": "Call to read human-committed annotations from a co-review canvas previously populated with diffspan_canvas_render: non-blocking read of committed annotations strictly after since_seq. Omit session_id to auto-resolve the deterministic project-bound session for project_root or the primary allowed root. Immediately returns status=awaiting_human_commit when no new human commit exists; never leaks uncommitted drafts.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {
                        "type": "string",
                        "pattern": "^[A-Za-z0-9_-]{4,64}$",
                        "description": "Optional explicit co-create canvas session ID. When omitted, resolves automatically to a deterministic project-bound session."
                    },
                    "project_root": {
                        "type": "string",
                        "description": "Optional authorized project root directory used to resolve the project-bound session when session_id is omitted. Must lie within allowed roots."
                    },
                    "since_seq": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Return only committed annotations with seq > since_seq."
                    }
                },
                "required": [],
                "additionalProperties": false
            }
        }
    ])
    .as_array()
    .cloned()
    .unwrap_or_default()
}

/// Resolve explicit `session_id`, or derive and auto-initialize a
/// project-bound session ID when `session_id` is omitted.
fn resolve_or_init_session_id(
    sessions_root: &Path,
    allowed_roots: &[PathBuf],
    default_redaction_mode: bool,
    params: &Value,
) -> Result<String, CanvasError> {
    match params.get("session_id") {
        Some(Value::String(explicit)) => Ok(explicit.clone()),
        Some(Value::Null) | None => {
            let raw_project_root = match params.get("project_root") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.as_str()),
                Some(_) => {
                    return Err(CanvasError::invalid(
                        "invalid params: `project_root` must be a string",
                    ));
                }
            };
            let canon_root = resolve_authorized_project_root(allowed_roots, raw_project_root)?;
            let session =
                ensure_project_session(sessions_root, &canon_root, default_redaction_mode)?;
            Ok(session.session_id)
        }
        Some(_) => Err(CanvasError::invalid(
            "invalid params: `session_id` must be a string",
        )),
    }
}

/// Dispatch one of [`CANVAS_TOOL_NAMES`] against `sessions_root`.
///
/// Requires explicit `session_id` pointing to an existing session.
///
/// # Errors
///
/// Returns a JSON-RPC error tuple on invalid parameters, path/session errors,
/// block/size violations, or `@ds` zero-plaintext rejections.
pub fn dispatch_canvas_tool(
    sessions_root: &Path,
    ds_state: Option<&DsGatewayState>,
    name: &str,
    params: &Value,
) -> Result<Value, (i64, String, Option<Value>)> {
    dispatch_canvas_tool_with_roots(sessions_root, ds_state, &[], false, name, params)
}

/// Dispatch one of [`CANVAS_TOOL_NAMES`] against `sessions_root`, supporting
/// automatic deterministic project-bound session resolution when `session_id`
/// is omitted.
///
/// # Errors
///
/// Returns a JSON-RPC error tuple on invalid parameters, unauthorized
/// `project_root` (`-32603`), path/session errors, block/size violations, or
/// `@ds` zero-plaintext rejections.
pub fn dispatch_canvas_tool_with_roots(
    sessions_root: &Path,
    ds_state: Option<&DsGatewayState>,
    allowed_roots: &[PathBuf],
    default_redaction_mode: bool,
    name: &str,
    params: &Value,
) -> Result<Value, (i64, String, Option<Value>)> {
    match name {
        "diffspan_canvas_render" => {
            let redaction_mode =
                default_redaction_mode || ds_state.is_some_and(|s| !s.anchor_to_secret.is_empty());
            let session_id =
                resolve_or_init_session_id(sessions_root, allowed_roots, redaction_mode, params)
                    .map_err(CanvasError::into_rpc_err)?;
            let title = match params.get("title") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => {
                    return Err(
                        CanvasError::invalid("invalid params: `title` must be a string")
                            .into_rpc_err(),
                    );
                }
            };
            let replace = match params.get("replace") {
                None | Some(Value::Null) => true,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(CanvasError::invalid(
                        "invalid params: `replace` must be a boolean",
                    )
                    .into_rpc_err());
                }
            };
            let raw_blocks = params
                .get("blocks")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    CanvasError::invalid("invalid params: `blocks` array required").into_rpc_err()
                })?;
            let mut blocks = Vec::with_capacity(raw_blocks.len());
            for (idx, item) in raw_blocks.iter().enumerate() {
                let mut obj = item.as_object().cloned().ok_or_else(|| {
                    CanvasError::invalid(format!("invalid params: blocks[{idx}] must be an object"))
                        .into_rpc_err()
                })?;
                if !obj.contains_key("id") {
                    obj.insert(
                        "id".to_string(),
                        Value::String(format!("block-{}", idx + 1)),
                    );
                }
                let block: CanvasBlockV1 =
                    serde_json::from_value(Value::Object(obj)).map_err(|e| {
                        CanvasError::invalid(format!("invalid params: blocks[{idx}]: {e}"))
                            .into_rpc_err()
                    })?;
                blocks.push(block);
            }
            let summary = write_scene(sessions_root, &session_id, title, blocks, replace, ds_state)
                .map_err(CanvasError::into_rpc_err)?;
            serde_json::to_value(summary).map_err(|e| {
                CanvasError::internal(format!("serialize summary: {e}")).into_rpc_err()
            })
        }
        "diffspan_canvas_read_annotations" => {
            let redaction_mode =
                default_redaction_mode || ds_state.is_some_and(|s| !s.anchor_to_secret.is_empty());
            let session_id =
                resolve_or_init_session_id(sessions_root, allowed_roots, redaction_mode, params)
                    .map_err(CanvasError::into_rpc_err)?;
            let since_seq = match params.get("since_seq") {
                None | Some(Value::Null) => 0u64,
                Some(v) => v.as_u64().ok_or_else(|| {
                    CanvasError::invalid(
                        "invalid params: `since_seq` must be a non-negative integer",
                    )
                    .into_rpc_err()
                })?,
            };
            let result = read_committed_annotations(sessions_root, &session_id, since_seq)
                .map_err(CanvasError::into_rpc_err)?;
            serde_json::to_value(result).map_err(|e| {
                CanvasError::internal(format!("serialize annotations: {e}")).into_rpc_err()
            })
        }
        _ => Err((-32601, format!("Method not found: `{name}`"), None)),
    }
}

#[cfg(test)]
mod ticket_dir_tests {
    use super::ensure_owner_only_ticket_dir;
    use std::fs;
    use std::path::PathBuf;

    fn unique_temp_root(label: &str) -> PathBuf {
        let mut root = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        root.push(format!("diffspan-{label}-{}-{nanos}", std::process::id()));
        root
    }

    fn assert_region_has_no_remove_dir(source: &str, signature: &str) {
        let mut offset = 0usize;
        let mut found = false;
        while let Some(rel) = source[offset..].find(signature) {
            found = true;
            let start = offset + rel;
            let rest = &source[start..];
            let end = rest.find("\n}\n").map(|i| i + 3).unwrap_or(rest.len());
            assert!(
                !rest[..end].contains("remove_dir"),
                "{signature} must not remove directories"
            );
            offset = start + signature.len();
        }
        assert!(found, "{signature} must exist");
    }

    #[test]
    fn ensure_owner_only_ticket_dir_fails_closed_on_regular_file() {
        let root = unique_temp_root("ticket-dir");
        fs::create_dir_all(&root).expect("create temp root");
        let target = root.join("ticket");
        fs::write(&target, b"not a directory").expect("create target file");

        assert!(ensure_owner_only_ticket_dir(&target).is_err());
        assert!(target.is_file());

        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn ticket_dir_creation_does_not_call_remove_dir() {
        let source = include_str!("canvas_session.rs");
        let code = source
            .split("mod ticket_dir_tests")
            .next()
            .unwrap_or(source);
        assert_region_has_no_remove_dir(code, "fn ensure_owner_only_ticket_dir");
    }
}
