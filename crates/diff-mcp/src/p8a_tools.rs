//! P8a MCP tools for duplicate discovery, workspace search, outbound leak
//! checks, quarantine flows, and checkpoint restore.
//!
//! The module compiles in both `directory`-enabled and minimal builds. Tools
//! that require filesystem indexing return a structured `feature_disabled`
//! JSON-RPC error when the `directory` feature is unavailable.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Value};

use crate::path_hints::reject_symlinks_under_root;
use diff_sdk::agent_context_guard::redact_host_paths;
use diff_sdk::outbound_leak_gate::{scan_outbound_path, LeakSeverity, OutboundGateOptions};

#[cfg(feature = "directory")]
use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "directory")]
use diff_core::ContentRevision;
#[cfg(feature = "directory")]
use diff_sdk::desktop_organizer_flows::{DesktopSpaceConfig, DesktopSpaceError, DesktopSpaceFlow};
#[cfg(feature = "directory")]
use diff_sdk::history_store::{HistoryVault, CHUNK_SIZE_DEFAULT};
#[cfg(feature = "directory")]
use diff_sdk::space_dups::{
    discover_exact_duplicates_streaming, scan_real_directory_for_workspace, DuplicateDisposition,
    DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
};
#[cfg(feature = "directory")]
use diff_sdk::tree_restore_engine::{RestoreAuthorization, RestoreScope};
#[cfg(feature = "directory")]
use diff_sdk::workbench_hub::{TimelineKind, UnifiedTimeMachine, UnifiedTimelineEntry};
#[cfg(feature = "directory")]
use diff_sdk::workspace_lifecycle::WorkspaceRegistry;
#[cfg(feature = "directory")]
use diff_sdk::workspace_search_hub::{
    WorkspaceSearchHub, PENDING_REMOVALS_FILE_NAME, WORKSPACE_REGISTRY_FILE_NAME,
};

/// Read-only P8a MCP tool names added to `HIGH_LEVERAGE_TOOL_NAMES`.
pub const P8A_READONLY_TOOL_NAMES: [&str; 3] =
    ["diffspan_dup", "diffspan_search", "diffspan_outbound_check"];

/// Controlled write/restore P8a MCP tool names (only advertised in `full` and `ds-gateway`).
pub const P8A_WRITE_TOOL_NAMES: [&str; 2] = ["diffspan_quarantine", "diffspan_restore"];

/// Execution context passed from `StdioToolServer` into P8a tool handlers.
pub struct P8aToolContext<'a> {
    /// Raw configured allowed roots (primary root first).
    pub allowed_roots: &'a [PathBuf],
    /// Canonicalized allowed roots (primary root first).
    pub canon_allowed_roots: &'a [PathBuf],
    /// Optional configured state directory.
    pub state_dir: Option<&'a Path>,
    /// Maximum allowed JSON-RPC response size in bytes.
    pub max_response_bytes: usize,
}

/// Output produced by one P8a MCP tool invocation.
pub struct P8aToolOutput {
    /// Lean Markdown representation (used when `format != "json"`).
    pub markdown: String,
    /// Structured JSON payload.
    pub payload: Value,
    /// Number of scanned files for telemetry metrics.
    pub scanned_files: usize,
    /// Number of skipped files for telemetry metrics.
    pub skipped_files: usize,
    /// Number of returned items/findings/groups for telemetry metrics.
    pub returned_fragments: usize,
    /// Whether coverage was partial.
    pub coverage_partial: bool,
}

type ToolError = (i64, String, Option<Value>);

/// Whether `name` is one of [`P8A_READONLY_TOOL_NAMES`].
pub fn is_p8a_readonly_tool(name: &str) -> bool {
    P8A_READONLY_TOOL_NAMES.contains(&name)
}

/// Whether `name` is one of [`P8A_WRITE_TOOL_NAMES`].
pub fn is_p8a_write_tool(name: &str) -> bool {
    P8A_WRITE_TOOL_NAMES.contains(&name)
}

/// MCP tool definitions for the three read-only P8a tools.
pub fn p8a_readonly_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "diffspan_dup",
            "description": "Find exact duplicate files under an allowed root using streaming byte verification. Read-only; never modifies files.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory to scan, relative to or inside an allowed root. Defaults to the primary root."
                    },
                    "min_bytes": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Minimum logical file size in bytes to consider. Defaults to 1."
                    },
                    "include_hidden": {
                        "type": "boolean",
                        "description": "Include files inside hidden directories. Defaults to false."
                    },
                    "redact_paths": {
                        "type": "boolean",
                        "description": "Redact host and display paths in the response. Defaults to false."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Response format preference. Defaults to markdown."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "diffspan_search",
            "description": "Search authorized DiffSpan workspace projects. Read-only and confined to registered allowed roots.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Non-empty search query."
                    },
                    "project_id": {
                        "type": "string",
                        "description": "Optional project identifier to restrict the search."
                    },
                    "include_deleted": {
                        "type": "boolean",
                        "description": "Include deleted items in the search. Defaults to false."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "description": "Maximum number of hits to return. Defaults to 20."
                    },
                    "redact_paths": {
                        "type": "boolean",
                        "description": "Redact relative paths in returned hits. Defaults to false."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Response format preference. Defaults to markdown."
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "diffspan_outbound_check",
            "description": "Scan one or more allowed files for outbound secret or host-path leaks without emitting raw secret values. Read-only.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "string"
                        },
                        "description": "One or more file paths inside allowed roots to scan."
                    },
                    "ocr_model_dir": {
                        "type": "string",
                        "description": "Optional existing directory containing OCR model files."
                    },
                    "redact_paths": {
                        "type": "boolean",
                        "description": "Redact paths and locations in the response. Defaults to false."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Response format preference. Defaults to markdown."
                    }
                },
                "required": ["paths"],
                "additionalProperties": false
            }
        }),
    ]
}

/// MCP tool definitions for the two controlled write P8a tools.
pub fn p8a_write_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "diffspan_quarantine",
            "description": "Manage the DiffSpan quarantine flow: list active entries, preview or stage quarantine, restore entries, or preview and purge quarantined files. Mutating actions require explicit confirmation.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "preview_stage", "stage", "restore", "preview_purge", "purge"],
                        "description": "Quarantine operation to perform."
                    },
                    "root": {
                        "type": "string",
                        "description": "Directory inside an allowed root to use as the quarantine root. Defaults to the primary root."
                    },
                    "paths": {
                        "type": "array",
                        "items": {
                            "type": "string"
                        },
                        "description": "Relative paths under root used for staging or matching quarantine entries."
                    },
                    "entry_ids": {
                        "type": "array",
                        "items": {
                            "type": "string"
                        },
                        "description": "Quarantine entry identifiers used for restore or purge."
                    },
                    "confirm": {
                        "type": "boolean",
                        "description": "Explicit confirmation for stage, restore, and purge actions. Defaults to false."
                    },
                    "confirmation_token": {
                        "type": "string",
                        "description": "Token returned by preview_purge, required for purge."
                    },
                    "expected_revisions": {
                        "type": "object",
                        "additionalProperties": {
                            "type": "string"
                        },
                        "description": "Optional mapping of relative path to expected live content revision (blake3:<64hex>) authorizing overwrite of occupied targets during restore."
                    },
                    "redact_paths": {
                        "type": "boolean",
                        "description": "Redact paths in the response. Defaults to false."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Response format preference. Defaults to markdown."
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "diffspan_restore",
            "description": "List checkpoint anchors, preview a scoped checkpoint restore, or apply a confirmed checkpoint restore into an allowed destination.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list_anchors", "preview", "apply"],
                        "description": "Restore operation to perform."
                    },
                    "root": {
                        "type": "string",
                        "description": "Optional directory inside allowed roots used to filter listed anchors by project."
                    },
                    "anchor_id": {
                        "type": "string",
                        "description": "Checkpoint anchor identifier, required for preview and apply."
                    },
                    "dest": {
                        "type": "string",
                        "description": "Destination directory inside allowed roots, required for preview and apply."
                    },
                    "scope": {
                        "type": "string",
                        "enum": ["full", "subtree", "selected"],
                        "description": "Restore scope. Defaults to full."
                    },
                    "prefix": {
                        "type": "string",
                        "description": "Relative subtree prefix, required when scope is subtree."
                    },
                    "paths": {
                        "type": "array",
                        "items": {
                            "type": "string"
                        },
                        "description": "Relative paths to restore, required when scope is selected."
                    },
                    "expected_revisions": {
                        "type": "object",
                        "additionalProperties": {
                            "type": "string"
                        },
                        "description": "Mapping of relative path to expected content revision ID authorizing overwrite."
                    },
                    "confirm": {
                        "type": "boolean",
                        "description": "Explicit confirmation for apply. Defaults to false."
                    },
                    "redact_paths": {
                        "type": "boolean",
                        "description": "Redact paths in the response. Defaults to false."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Response format preference. Defaults to markdown."
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        }),
    ]
}

/// Execute one read-only P8a tool (`diffspan_dup`, `diffspan_search`, `diffspan_outbound_check`).
pub fn run_p8a_readonly_tool(
    ctx: &P8aToolContext<'_>,
    name: &str,
    params: &Value,
) -> Result<P8aToolOutput, (i64, String, Option<Value>)> {
    match name {
        "diffspan_dup" => run_dup(ctx, params),
        "diffspan_search" => run_search(ctx, params),
        "diffspan_outbound_check" => run_outbound_check(ctx, params),
        _ => Err(invalid_params(format!(
            "Invalid params: unknown P8a read-only tool `{name}`"
        ))),
    }
}

/// Execute one controlled write P8a tool (`diffspan_quarantine`, `diffspan_restore`).
pub fn run_p8a_write_tool(
    ctx: &P8aToolContext<'_>,
    name: &str,
    params: &Value,
) -> Result<P8aToolOutput, (i64, String, Option<Value>)> {
    match name {
        "diffspan_quarantine" => run_quarantine(ctx, params),
        "diffspan_restore" => run_restore(ctx, params),
        _ => Err(invalid_params(format!(
            "Invalid params: unknown P8a write tool `{name}`"
        ))),
    }
}

fn invalid_params(message: impl Into<String>) -> ToolError {
    (-32602, message.into(), None)
}

fn scope_error(message: &str) -> ToolError {
    (-32603, message.to_string(), None)
}

fn sensitive_error() -> ToolError {
    (
        -32603,
        "Scope violation: sensitive secret files (.env, *.pem, *.key, credentials) are blocked by default"
            .to_string(),
        Some(json!({ "abort_reason": "sensitive_file_blocked" })),
    )
}

fn internal_error(message: impl Into<String>) -> ToolError {
    (-32603, redact_host_paths(&message.into()), None)
}

#[cfg(not(feature = "directory"))]
fn feature_disabled_error(no_files_modified: bool) -> ToolError {
    let mut data = json!({
        "abort_reason": "feature_disabled",
        "feature": "directory"
    });
    if no_files_modified {
        data["no_files_modified"] = json!(true);
    }
    (
        -32603,
        "Feature disabled: this tool requires the `directory` feature".to_string(),
        Some(data),
    )
}

fn param_optional_string<'a>(params: &'a Value, key: &str) -> Result<Option<&'a str>, ToolError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err(invalid_params(format!(
            "Invalid params: `{key}` must be a string"
        ))),
    }
}

fn param_required_string<'a>(params: &'a Value, key: &str) -> Result<&'a str, ToolError> {
    match param_optional_string(params, key)? {
        Some(value) => Ok(value),
        None => Err(invalid_params(format!(
            "Invalid params: `{key}` is required and must be a string"
        ))),
    }
}

fn param_optional_bool(params: &Value, key: &str) -> Result<Option<bool>, ToolError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(invalid_params(format!(
            "Invalid params: `{key}` must be a boolean"
        ))),
    }
}

fn param_optional_i64(params: &Value, key: &str) -> Result<Option<i64>, ToolError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid_params(format!("Invalid params: `{key}` must be an integer"))),
        Some(_) => Err(invalid_params(format!(
            "Invalid params: `{key}` must be an integer"
        ))),
    }
}

fn collect_optional_string_array(
    params: &Value,
    key: &str,
) -> Result<Option<Vec<String>>, ToolError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut result = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(value) => result.push(value.clone()),
                    _ => {
                        return Err(invalid_params(format!(
                            "Invalid params: `{key}` must be an array of strings"
                        )));
                    }
                }
            }
            Ok(Some(result))
        }
        Some(_) => Err(invalid_params(format!(
            "Invalid params: `{key}` must be an array of strings"
        ))),
    }
}

fn validate_format(params: &Value) -> Result<String, ToolError> {
    match param_optional_string(params, "format")? {
        None => Ok("markdown".to_string()),
        Some("markdown") => Ok("markdown".to_string()),
        Some("json") => Ok("json".to_string()),
        Some(_) => Err(invalid_params(
            "Invalid params: `format` must be `markdown` or `json`",
        )),
    }
}

fn strip_verbatim_prefix(raw: &str) -> String {
    let text = raw.replace('\\', "/");
    if let Some(tail) = text.strip_prefix("//?/UNC/") {
        return format!("//{tail}");
    }
    if let Some(tail) = text.strip_prefix("//?/") {
        return tail.to_string();
    }
    text
}

fn is_windows_reserved_device_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || (stem.len() == 4
            && (stem.starts_with("com") || stem.starts_with("lpt"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'))
}

fn validate_relative_subpath(raw: &str, context: &str) -> Result<(), ToolError> {
    if raw.trim().is_empty() {
        return Err(invalid_params(format!(
            "Invalid params: {context} entries must be non-empty strings"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(invalid_params(format!(
            "Invalid params: {context} entries must not contain control characters"
        )));
    }
    if raw.contains(':') {
        return Err(scope_error_with_reason(
            "Scope violation: path must be relative to the allowed root",
            "path_outside_allowed_roots",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(scope_error_with_reason(
            "Scope violation: path must be relative to the allowed root",
            "path_outside_allowed_roots",
        ));
    }
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() {
            continue;
        }
        if segment == ".." {
            return Err(scope_error_with_reason(
                "Scope violation: path escapes allowed root via `..`",
                "path_outside_allowed_roots",
            ));
        }
        if segment != "." && (segment.ends_with('.') || segment.ends_with(' ')) {
            return Err(invalid_params(format!(
                "Invalid params: {context} entries must not contain segments ending with `.` or space"
            )));
        }
        if is_windows_reserved_device_name(segment) {
            return Err(invalid_params(format!(
                "Invalid params: {context} entries must not use Windows reserved device names"
            )));
        }
    }
    let path = Path::new(raw);
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::ParentDir => {
                return Err(scope_error_with_reason(
                    "Scope violation: path escapes allowed root via `..`",
                    "path_outside_allowed_roots",
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(scope_error_with_reason(
                    "Scope violation: path must be relative to the allowed root",
                    "path_outside_allowed_roots",
                ));
            }
            Component::Normal(_) => {
                has_normal = true;
            }
            Component::CurDir => {}
        }
    }
    if !has_normal {
        return Err(invalid_params(format!(
            "Invalid params: {context} entries must name a file or directory"
        )));
    }
    if is_sensitive_secret_path(path) {
        return Err(sensitive_error());
    }
    Ok(())
}

#[allow(dead_code)]
fn validate_relative_subpath_under_root(
    canon_root: &Path,
    raw: &str,
    context: &str,
) -> Result<PathBuf, ToolError> {
    validate_relative_subpath(raw, context)?;
    let mut cur = canon_root.to_path_buf();
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(part) => {
                cur.push(part);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                        return Err(symlink_error());
                    }
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(scope_error_with_reason(
                    "Scope violation: path must be relative to the allowed root",
                    "path_outside_allowed_roots",
                ));
            }
            Component::CurDir => {}
        }
    }
    if fs::symlink_metadata(&cur).is_ok() {
        let canonical = fs::canonicalize(&cur).map_err(|_| path_unreadable_error())?;
        if !canonical.starts_with(canon_root) {
            return Err(scope_error_with_reason(
                "Scope violation: path escapes allowed root",
                "path_escapes_root",
            ));
        }
        refuse_if_sensitive_path(canon_root, &canonical)?;
    }
    Ok(cur)
}

fn normalize_sensitive_component(component: &str) -> String {
    component
        .trim()
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
        .to_ascii_lowercase()
}

fn is_sensitive_secret_path(path: &Path) -> bool {
    for component in path.components() {
        if let Component::Normal(part) = component {
            let normalized = normalize_sensitive_component(&part.to_string_lossy());
            if matches!(
                normalized.as_str(),
                "secret" | "secrets" | ".ssh" | ".aws" | ".azure" | ".env" | ".kube" | ".docker"
            ) || normalized.starts_with(".env.")
            {
                return true;
            }
        }
    }

    let Some(file_name) = path.file_name() else {
        return false;
    };
    let normalized_name = normalize_sensitive_component(&file_name.to_string_lossy());
    if normalized_name == ".env"
        || normalized_name.starts_with(".env.")
        || matches!(
            normalized_name.as_str(),
            ".git-credentials" | ".npmrc" | ".netrc" | ".htpasswd"
        )
    {
        return true;
    }
    if normalized_name.starts_with("id_rsa")
        || normalized_name.starts_with("id_ed25519")
        || normalized_name.starts_with("id_dsa")
        || normalized_name.starts_with("id_ecdsa")
    {
        return true;
    }
    normalized_name.ends_with(".pem")
        || normalized_name.ends_with(".key")
        || normalized_name.ends_with(".p12")
        || normalized_name.ends_with(".pfx")
        || normalized_name.ends_with(".dsvault")
        || normalized_name.ends_with(".kdbx")
        || normalized_name.ends_with(".jks")
        || normalized_name.ends_with(".keystore")
        || normalized_name.ends_with(".ppk")
        || normalized_name.ends_with(".tfstate")
        || normalized_name.ends_with(".asc")
}

fn refuse_if_sensitive_path(owning_canon_root: &Path, canonical: &Path) -> Result<(), ToolError> {
    let relative = canonical
        .strip_prefix(owning_canon_root)
        .unwrap_or(canonical);
    if is_sensitive_secret_path(relative) {
        return Err(sensitive_error());
    }
    Ok(())
}

struct ResolvedPath {
    canon_root: PathBuf,
    canonical: PathBuf,
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x0400 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn scope_error_with_reason(message: &str, abort_reason: &str) -> ToolError {
    (
        -32603,
        redact_host_paths(message),
        Some(json!({
            "abort_reason": abort_reason,
            "no_files_modified": true
        })),
    )
}

fn symlink_error() -> ToolError {
    scope_error_with_reason(
        "Scope violation: unauthorized symlink rejected",
        "symlink_rejected",
    )
}

fn path_unreadable_error() -> ToolError {
    scope_error_with_reason(
        "Scope violation: path outside allowed root or unreadable",
        "path_outside_allowed_roots",
    )
}

fn destination_outside_error() -> ToolError {
    scope_error_with_reason(
        "Scope violation: destination outside allowed root",
        "path_outside_allowed_roots",
    )
}

fn find_raw_root_index(ctx: &P8aToolContext<'_>, joined: &Path) -> Option<usize> {
    ctx.allowed_roots
        .iter()
        .enumerate()
        .filter(|(_, root)| joined.starts_with(root))
        .max_by_key(|(_, root)| root.components().count())
        .map(|(index, _)| index)
}

fn owning_canon_root<'a>(
    ctx: &'a P8aToolContext<'_>,
    canonical: &Path,
) -> Option<(usize, &'a Path)> {
    ctx.canon_allowed_roots
        .iter()
        .enumerate()
        .filter(|(_, root)| canonical.starts_with(root))
        .max_by_key(|(_, root)| root.components().count())
        .map(|(index, root)| (index, root.as_path()))
}

fn redact_reject_error(error: (i64, String, Option<Value>)) -> ToolError {
    (error.0, redact_host_paths(&error.1), error.2)
}

fn reject_symlinks_for_all_roots(ctx: &P8aToolContext<'_>, path: &Path) -> Result<(), ToolError> {
    for (raw_root, canon_root) in ctx.allowed_roots.iter().zip(ctx.canon_allowed_roots.iter()) {
        reject_symlinks_under_root(raw_root, canon_root, path).map_err(redact_reject_error)?;
    }
    Ok(())
}

fn check_existing_prefixes(start: &Path, stop_at: Option<&Path>) -> Result<(), ToolError> {
    let mut current = Some(start);
    while let Some(prefix) = current {
        if let Ok(meta) = fs::symlink_metadata(prefix) {
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                return Err(symlink_error());
            }
        }
        if let Some(stop) = stop_at {
            if prefix == stop {
                break;
            }
        }
        current = prefix.parent();
    }
    Ok(())
}

fn resolve_existing_path(ctx: &P8aToolContext<'_>, raw: &str) -> Result<ResolvedPath, ToolError> {
    if raw.trim().is_empty() {
        return Err(invalid_params(
            "Invalid params: path must be a non-empty string",
        ));
    }
    let raw_path = Path::new(raw);
    for component in raw_path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(scope_error(
                "Scope violation: path escapes allowed root via `..`",
            ));
        }
    }

    let Some(primary_root) = ctx.allowed_roots.first() else {
        return Err(scope_error("Scope violation: no allowed roots configured"));
    };
    let joined = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        primary_root.join(raw_path)
    };

    let raw_root_index = find_raw_root_index(ctx, &joined);
    let stop_at = raw_root_index
        .and_then(|index| ctx.allowed_roots.get(index))
        .map(PathBuf::as_path);

    match fs::symlink_metadata(&joined) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                return Err(symlink_error());
            }
        }
        Err(_) => return Err(path_unreadable_error()),
    }
    check_existing_prefixes(&joined, stop_at)?;
    reject_symlinks_for_all_roots(ctx, &joined)?;

    let canonical = fs::canonicalize(&joined).map_err(|_| path_unreadable_error())?;
    let Some((root_index, owning_root)) = owning_canon_root(ctx, &canonical) else {
        return Err(scope_error("Scope violation: path outside allowed root"));
    };
    refuse_if_sensitive_path(owning_root, &canonical)?;
    let _ = root_index;

    Ok(ResolvedPath {
        canon_root: owning_root.to_path_buf(),
        canonical,
    })
}

fn resolve_destination_path(ctx: &P8aToolContext<'_>, raw: &str) -> Result<PathBuf, ToolError> {
    if raw.trim().is_empty() {
        return Err(invalid_params(
            "Invalid params: destination path must be a non-empty string",
        ));
    }
    let raw_path = Path::new(raw);
    for component in raw_path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(scope_error(
                "Scope violation: path escapes allowed root via `..`",
            ));
        }
    }

    let Some(primary_root) = ctx.allowed_roots.first() else {
        return Err(scope_error("Scope violation: no allowed roots configured"));
    };
    let joined = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        primary_root.join(raw_path)
    };
    let raw_root_index = find_raw_root_index(ctx, &joined);
    let stop_at = raw_root_index
        .and_then(|index| ctx.allowed_roots.get(index))
        .map(PathBuf::as_path);

    let mut nearest_existing: Option<PathBuf> = None;
    for ancestor in joined.ancestors() {
        if fs::symlink_metadata(ancestor).is_ok() {
            nearest_existing = Some(ancestor.to_path_buf());
            break;
        }
    }
    let Some(existing_ancestor) = nearest_existing else {
        return Err(destination_outside_error());
    };

    if let Ok(meta) = fs::symlink_metadata(&existing_ancestor) {
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            return Err(symlink_error());
        }
    }
    check_existing_prefixes(&existing_ancestor, stop_at)?;
    reject_symlinks_for_all_roots(ctx, &existing_ancestor)?;

    let canonical_ancestor =
        fs::canonicalize(&existing_ancestor).map_err(|_| destination_outside_error())?;
    let Some((_, owning_root)) = owning_canon_root(ctx, &canonical_ancestor) else {
        return Err(destination_outside_error());
    };

    let prefix_component_count = existing_ancestor.components().count();
    let mut final_dest = canonical_ancestor.clone();
    for component in joined.components().skip(prefix_component_count) {
        match component {
            Component::Normal(part) => final_dest.push(part),
            Component::CurDir => {}
            _ => return Err(destination_outside_error()),
        }
    }

    let final_relative = final_dest.strip_prefix(owning_root).unwrap_or(&final_dest);
    if is_sensitive_secret_path(final_relative) {
        return Err(sensitive_error());
    }

    Ok(final_dest)
}

fn relative_from_root(canon_root: &Path, canonical: &Path) -> String {
    let relative = canonical.strip_prefix(canon_root).unwrap_or(canonical);
    let display = relative.to_string_lossy().replace('\\', "/");
    if display.is_empty() {
        ".".to_string()
    } else {
        display
    }
}

#[cfg(feature = "directory")]
fn redact_display_path(path: &str, redact: bool) -> String {
    if redact {
        "<redacted>".to_string()
    } else {
        path.replace('\\', "/")
    }
}

#[cfg(feature = "directory")]
fn has_git_segment(path: &Path) -> bool {
    path.components().any(|component| match component {
        Component::Normal(part) => part.to_string_lossy().eq_ignore_ascii_case(".git"),
        _ => false,
    })
}

#[cfg(feature = "directory")]
fn has_hidden_segment(path: &Path) -> bool {
    path.components().any(|component| match component {
        Component::Normal(part) => part.to_string_lossy().starts_with('.'),
        _ => false,
    })
}

#[cfg(feature = "directory")]
fn now_unix_seconds() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    i64::try_from(seconds).unwrap_or(i64::MAX)
}

#[cfg(feature = "directory")]
fn build_space_config(root: &Path, state_dir: &Path) -> DesktopSpaceConfig {
    let mut config = DesktopSpaceConfig::new(
        root.to_path_buf(),
        state_dir.join("quarantine"),
        now_unix_seconds(),
    );
    config.savings_ledger_path = Some(state_dir.join("savings_ledger.json"));
    config
}

#[cfg(feature = "directory")]
fn redact_all_host_paths_in_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for inner in map.values_mut() {
                redact_all_host_paths_in_value(inner);
            }
        }
        Value::Array(items) => {
            for inner in items.iter_mut() {
                redact_all_host_paths_in_value(inner);
            }
        }
        Value::String(text) => {
            *text = redact_host_paths(text.as_str());
        }
        _ => {}
    }
}

#[cfg(feature = "directory")]
fn redact_ledger_warning(ledger_error: &str, redact_paths: bool) -> String {
    let host_redacted = redact_host_paths(ledger_error);
    let base = fold_absolute_path_spans(&redact_known_ledger_paths(&host_redacted));
    if redact_paths {
        fold_redacted_path_spans(&base)
    } else {
        base
    }
}

#[cfg(feature = "directory")]
fn match_ledger_error_prefix(input: &str) -> Option<usize> {
    const PREFIXES: [&str; 6] = [
        "create savings ledger directory ",
        "create directory ",
        "write ",
        "rename ",
        "read ",
        "decode ",
    ];
    PREFIXES
        .iter()
        .find(|prefix| input.starts_with(**prefix))
        .map(|prefix| prefix.len())
}

#[cfg(feature = "directory")]
fn redact_known_ledger_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if is_ledger_error_boundary(input, i) {
            if let Some(prefix_len) = match_ledger_error_prefix(&input[i..]) {
                let path_start = i + prefix_len;
                if let Some(path_end) =
                    ledger_path_error_separator(input, path_start).filter(|end| *end > path_start)
                {
                    out.push_str(&input[i..path_start]);
                    out.push_str("<redacted>");
                    i = path_end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(feature = "directory")]
fn is_ledger_error_boundary(input: &str, index: usize) -> bool {
    if index == 0 {
        return true;
    }
    let before = &input[..index];
    before.ends_with('\n')
        || before.ends_with('\r')
        || before.ends_with(": ")
        || before.ends_with(":\t")
}

#[cfg(feature = "directory")]
fn ledger_line_end(input: &str, from: usize) -> usize {
    input[from..]
        .find(['\n', '\r'])
        .map_or(input.len(), |offset| from + offset)
}

#[cfg(feature = "directory")]
fn ledger_path_error_separator(input: &str, from: usize) -> Option<usize> {
    let line_end = ledger_line_end(input, from);
    let tail = &input[from..line_end];
    let mut search = 0;
    while let Some(offset) = tail[search..].find(": ") {
        let separator = search + offset;
        let after = separator + 2;
        if match_ledger_error_prefix(&tail[after..]).is_some() {
            return Some(from + separator);
        }
        search = after;
        if search >= tail.len() {
            break;
        }
    }
    tail.rfind(": ").map(|offset| from + offset)
}

#[cfg(feature = "directory")]
fn ledger_path_end(input: &str, from: usize) -> usize {
    ledger_path_error_separator(input, from).unwrap_or_else(|| ledger_line_end(input, from))
}

#[cfg(feature = "directory")]
fn fold_absolute_path_spans(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if starts_absolute_path(input, i) {
            let end = absolute_path_end(input, i);
            if end > i {
                out.push_str("<redacted>");
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(feature = "directory")]
fn starts_absolute_path(input: &str, index: usize) -> bool {
    let bytes = input.as_bytes();
    if index > 0 {
        let prev = input[..index].chars().next_back().unwrap();
        if prev.is_alphanumeric() || matches!(prev, '_' | '>' | '/' | '\\') {
            return false;
        }
    }
    let byte = bytes[index];
    if byte == b'/' || byte == b'\\' {
        return bytes
            .get(index + 1)
            .is_some_and(|next| !next.is_ascii_whitespace() && *next != b':');
    }
    index + 2 < bytes.len()
        && byte.is_ascii_alphabetic()
        && bytes[index + 1] == b':'
        && matches!(bytes[index + 2], b'/' | b'\\')
}

#[cfg(feature = "directory")]
fn absolute_path_end(input: &str, index: usize) -> usize {
    let bytes = input.as_bytes();
    if bytes[index].is_ascii_alphabetic() && bytes.get(index + 1) == Some(&b':') {
        let tail = index + 3;
        if tail >= input.len()
            || input[tail..]
                .chars()
                .next()
                .is_some_and(char::is_whitespace)
        {
            return index + 2;
        }
        return ledger_path_end(input, tail);
    }
    ledger_path_end(input, index)
}

#[cfg(feature = "directory")]
fn fold_redacted_path_spans(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if let Some(token_len) = match_placeholder_token(&input[i..]) {
            let after = i + token_len;
            if matches!(input.as_bytes().get(after), Some(&b'\\') | Some(&b'/')) {
                let end = ledger_path_end(input, after);
                out.push_str("<redacted>");
                i = end;
            } else {
                out.push_str(&input[i..after]);
                i = after;
            }
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(feature = "directory")]
fn match_placeholder_token(input: &str) -> Option<usize> {
    const TOKENS: [&str; 4] = ["<HOME>", "<USER>", "<UNC>", "<PRIVATE_VAR>"];
    for token in TOKENS {
        if input.len() >= token.len()
            && input.as_bytes()[..token.len()].eq_ignore_ascii_case(token.as_bytes())
        {
            return Some(token.len());
        }
    }
    None
}

#[cfg(feature = "directory")]
fn map_flow_error(
    error: DesktopSpaceError,
    context: &str,
    pre_mutation: bool,
    redact_paths: bool,
) -> ToolError {
    let (abort_reason, no_files_modified): (&str, bool) = match &error {
        DesktopSpaceError::LedgerWriteFailed {
            receipt,
            error: ledger_error,
        } => {
            let redacted = redact_ledger_warning(ledger_error, redact_paths);
            let mut receipt_val = serde_json::to_value(receipt).unwrap_or(Value::Null);
            sanitize_payload_paths(&mut receipt_val, redact_paths);
            redact_all_host_paths_in_value(&mut receipt_val);
            if let Some(obj) = receipt_val.as_object_mut() {
                obj.insert("ledger_warning".to_string(), json!(redacted));
            }
            return (
                -32603,
                format!("{context}: files were modified but ledger write failed: {redacted}"),
                Some(json!({
                    "abort_reason": "ledger_write_failed",
                    "no_files_modified": false,
                    "mutated": true,
                    "error": redacted,
                    "ledger_warning": redacted,
                    "receipt": receipt_val
                })),
            );
        }
        DesktopSpaceError::ManifestMismatch => ("token_mismatch", true),
        DesktopSpaceError::RestoreTargetOccupied(_) => ("restore_target_occupied", true),
        DesktopSpaceError::PathEscapesRoot(_) => ("path_escapes_root", true),
        DesktopSpaceError::Blocked { .. } => ("candidate_blocked", true),
        DesktopSpaceError::NotCandidate(_) => ("quarantine_entry_not_found", true),
        DesktopSpaceError::NothingToUndo => ("nothing_to_undo", true),
        DesktopSpaceError::StaleCandidate(_) => ("stale_candidate", true),
        DesktopSpaceError::DestinationOccupied(_) => ("destination_occupied", true),
        DesktopSpaceError::AlreadyQuarantined(_) => ("already_quarantined", true),
        DesktopSpaceError::NoSelection => ("no_selection", true),
        DesktopSpaceError::NoPlanPrepared => ("no_plan_prepared", true),
        DesktopSpaceError::NotAnalyzed => ("not_analyzed", true),
        DesktopSpaceError::Cancelled => ("cancelled", true),
        DesktopSpaceError::Io(_) => ("io_failed", pre_mutation),
        DesktopSpaceError::VerificationFailed(_) => ("verification_failed", pre_mutation),
    };
    let message = redact_host_paths(&error.to_string());
    let data = if no_files_modified {
        json!({
            "abort_reason": abort_reason,
            "no_files_modified": true
        })
    } else {
        json!({
            "abort_reason": abort_reason,
            "no_files_modified": false,
            "mutation_state": "unknown_partial"
        })
    };
    (-32603, format!("{context}: {message}"), Some(data))
}

fn is_path_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("path")
        || matches!(
            lower.as_str(),
            "root"
                | "dest"
                | "location"
                | "quarantine_rel"
                | "rel_path"
                | "targets"
                | "planned_paths"
                | "conflict_paths"
                | "verified_entries"
                | "purged"
                | "skipped"
                | "shareable_redacted_summary"
                | "destination_root"
                | "journal_path"
                | "canonical_keep_path"
                | "reclaimable_copies"
                | "hardlink_aliases"
                | "unverified_or_drifted"
        )
}

fn looks_like_absolute_path(value: &str) -> bool {
    value.starts_with('/')
        || value.starts_with('\\')
        || (value.len() >= 3
            && value.as_bytes()[1] == b':'
            && (value.as_bytes()[2] == b'\\' || value.as_bytes()[2] == b'/'))
}

fn unique_redacted_key(existing: &serde_json::Map<String, Value>) -> String {
    let base = "<redacted>";
    if !existing.contains_key(base) {
        return base.to_string();
    }
    let mut index = 2usize;
    loop {
        let candidate = format!("<redacted:{index}>");
        if !existing.contains_key(&candidate) {
            return candidate;
        }
        index += 1;
    }
}

fn redact_path_field(entry: &mut Value) {
    match entry {
        Value::String(text) => {
            *text = "<redacted>".to_string();
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                if let Value::String(text) = item {
                    *text = "<redacted>".to_string();
                } else {
                    sanitize_payload_value(item);
                }
            }
        }
        other => sanitize_payload_value(other),
    }
}

fn sanitize_payload_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let original = std::mem::take(map);
            let mut rebuilt = serde_json::Map::new();
            for (key, mut entry) in original {
                let key_looks_like_path =
                    key.contains('/') || key.contains('\\') || looks_like_absolute_path(&key);
                if key == "conflict_revisions" {
                    if let Value::Object(child) = &mut entry {
                        let child_original = std::mem::take(child);
                        let mut child_rebuilt = serde_json::Map::new();
                        for (_, mut child_value) in child_original {
                            let child_key = unique_redacted_key(&child_rebuilt);
                            sanitize_payload_value(&mut child_value);
                            child_rebuilt.insert(child_key, child_value);
                        }
                        *child = child_rebuilt;
                    } else {
                        sanitize_payload_value(&mut entry);
                    }
                } else if is_path_key(&key) {
                    redact_path_field(&mut entry);
                } else {
                    sanitize_payload_value(&mut entry);
                }

                let final_key = if key_looks_like_path {
                    unique_redacted_key(&rebuilt)
                } else {
                    key
                };
                rebuilt.insert(final_key, entry);
            }
            *map = rebuilt;
        }
        Value::Array(items) => {
            for item in items {
                sanitize_payload_value(item);
            }
        }
        Value::String(text) => {
            let cleaned = redact_host_paths(text);
            if cleaned != *text {
                *text = cleaned;
            } else {
                let slash_normalized = text.replace('\\', "/");
                if looks_like_absolute_path(text) || slash_normalized.starts_with("//?/") {
                    *text = "<redacted>".to_string();
                }
            }
        }
        _ => {}
    }
}

fn sanitize_payload_paths(value: &mut Value, redact: bool) {
    if !redact {
        return;
    }
    sanitize_payload_value(value);
}

fn enforce_readonly_response_budget(
    ctx: &P8aToolContext<'_>,
    payload: &mut Value,
    list_keys: &[&str],
) -> Result<bool, ToolError> {
    let budget = ctx.max_response_bytes;
    if budget == 0 {
        return Ok(false);
    }
    let serialization_error = |err: &serde_json::Error| {
        (
            -32603,
            format!("Failed to serialize response payload: {err}"),
            Some(json!({
                "abort_reason": "response_serialization_failed",
                "no_files_modified": true
            })),
        )
    };
    let size = serde_json::to_vec(payload)
        .map(|bytes| bytes.len())
        .map_err(|err| serialization_error(&err))?;
    if size <= budget {
        return Ok(false);
    }
    loop {
        let mut largest: Option<(&str, usize)> = None;
        for key in list_keys {
            if let Some(array) = payload.get(*key).and_then(Value::as_array) {
                if array.is_empty() {
                    continue;
                }
                let len = array.len();
                if largest.is_none_or(|(_, best_len)| len > best_len) {
                    largest = Some((*key, len));
                }
            }
        }
        let Some((key, len)) = largest else {
            break;
        };
        if let Some(array) = payload.get_mut(key).and_then(Value::as_array_mut) {
            array.truncate(len / 2);
        }
        if let Some(map) = payload.as_object_mut() {
            map.insert("truncated".to_string(), json!(true));
            map.insert("coverage_partial".to_string(), json!(true));
            if list_keys.contains(&"groups") {
                map.insert("complete".to_string(), json!(false));
            }
        }
        let size = serde_json::to_vec(payload)
            .map(|bytes| bytes.len())
            .map_err(|err| serialization_error(&err))?;
        if size <= budget {
            return Ok(true);
        }
    }
    Err((
        -32603,
        "Response exceeds max_response_bytes budget".to_string(),
        Some(json!({
            "abort_reason": "response_budget_exceeded",
            "no_files_modified": true
        })),
    ))
}

#[cfg(feature = "directory")]
fn build_budgeted_compact_envelope(
    ctx: &P8aToolContext<'_>,
    mut base: Value,
    list_key: &str,
    items: &[String],
    redact_paths: bool,
) -> Value {
    let total_count = items.len();
    let mut kept: Vec<String> = items
        .iter()
        .map(|item| {
            if redact_paths {
                "<redacted>".to_string()
            } else {
                item.clone()
            }
        })
        .collect();
    let payload_limit = if ctx.max_response_bytes == 0 {
        usize::MAX
    } else {
        ctx.max_response_bytes.saturating_sub(240).max(1)
    };
    if let Some(object) = base.as_object_mut() {
        object.insert("read_only".to_string(), json!(false));
        object.insert("mutated".to_string(), json!(true));
        object.insert("no_files_modified".to_string(), json!(false));
        object.insert("mutation_state".to_string(), json!("committed"));
        object.insert("truncated".to_string(), json!(true));
        object.insert("coverage_partial".to_string(), json!(true));
        object.insert("manifest_truncated".to_string(), json!(true));
        object.insert("total_count".to_string(), json!(total_count));
        object.insert(
            "omitted_count".to_string(),
            json!(total_count.saturating_sub(kept.len())),
        );
        object.insert(list_key.to_string(), json!(kept));
    }
    while !kept.is_empty()
        && serde_json::to_vec(&base).map_or(usize::MAX, |bytes| bytes.len()) > payload_limit
    {
        if kept.len() > 1 {
            kept.truncate(kept.len() / 2);
        } else {
            kept.clear();
        }
        if let Some(object) = base.as_object_mut() {
            object.insert(list_key.to_string(), json!(kept));
            object.insert(
                "omitted_count".to_string(),
                json!(total_count.saturating_sub(kept.len())),
            );
        }
    }
    base
}

#[cfg(feature = "directory")]
fn enforce_write_response_budget(
    ctx: &P8aToolContext<'_>,
    payload: &mut Value,
    compact_envelope: Value,
    receipt_summary: Value,
) -> Result<bool, ToolError> {
    let budget = ctx.max_response_bytes;
    if budget == 0 {
        return Ok(false);
    }
    let payload_limit = budget.saturating_sub(240).max(1);
    let serialize_failed = || {
        (
            -32603,
            "Failed to serialize post-mutation response; files were modified".to_string(),
            Some(json!({
                "abort_reason": "response_serialization_failed_after_mutation",
                "read_only": false,
                "truncated": true,
                "coverage_partial": true,
                "no_files_modified": false,
                "mutated": true,
                "mutation_state": "committed",
                "receipt_summary": receipt_summary
            })),
        )
    };
    let size = serde_json::to_vec(payload)
        .map(|bytes| bytes.len())
        .map_err(|_| serialize_failed())?;
    if size <= payload_limit {
        return Ok(false);
    }
    *payload = compact_envelope;
    let size = serde_json::to_vec(payload)
        .map(|bytes| bytes.len())
        .map_err(|_| serialize_failed())?;
    if size <= payload_limit {
        return Ok(true);
    }
    Err((
        -32603,
        "Response exceeds max_response_bytes budget after mutation; files were modified"
            .to_string(),
        Some(json!({
            "abort_reason": "response_budget_exceeded_after_mutation",
            "read_only": false,
            "truncated": true,
            "coverage_partial": true,
            "no_files_modified": false,
            "mutated": true,
            "mutation_state": "committed",
            "receipt_summary": receipt_summary
        })),
    ))
}

fn run_dup(ctx: &P8aToolContext<'_>, params: &Value) -> Result<P8aToolOutput, ToolError> {
    let raw_path = param_optional_string(params, "path")?.unwrap_or(".");
    let min_bytes = param_optional_i64(params, "min_bytes")?.unwrap_or(1);
    if min_bytes < 0 {
        return Err(invalid_params(
            "Invalid params: `min_bytes` must be greater than or equal to 0",
        ));
    }
    let include_hidden = param_optional_bool(params, "include_hidden")?.unwrap_or(false);
    let redact_paths = param_optional_bool(params, "redact_paths")?.unwrap_or(false);
    let _format = validate_format(params)?;

    let resolved = resolve_existing_path(ctx, raw_path)?;
    if !resolved.canonical.is_dir() {
        return Err(invalid_params(
            "Invalid params: `path` must resolve to an existing directory",
        ));
    }

    #[cfg(not(feature = "directory"))]
    {
        let _ = (min_bytes, include_hidden, redact_paths, &resolved);
        Err(feature_disabled_error(false))
    }

    #[cfg(feature = "directory")]
    {
        let _ = (ctx, redact_paths);
        let canon = &resolved.canonical;
        let (records, walk_complete) = scan_real_directory_for_workspace(canon);
        let min_bytes_u64 = u64::try_from(min_bytes).unwrap_or(0);
        let mut filtered = Vec::new();
        let mut skipped_protected = 0usize;
        for record in records {
            let rel_path = Path::new(&record.rel_path);
            if has_git_segment(rel_path) {
                continue;
            }
            if is_sensitive_secret_path(rel_path) {
                skipped_protected += 1;
                continue;
            }
            if !include_hidden && has_hidden_segment(rel_path) {
                continue;
            }
            if record.logical_bytes < min_bytes_u64 {
                continue;
            }
            filtered.push(record);
        }

        let report = discover_exact_duplicates_streaming(
            canon,
            &filtered,
            DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
        );

        let mut groups = Vec::new();
        let mut hardlink_alias_count = 0usize;
        let mut reclaimable_copy_count = 0usize;
        let mut total_reclaimable_min = 0u64;
        let mut total_reclaimable_max = 0u64;

        for group in &report.groups {
            let mut reclaimable_copies = Vec::new();
            let mut hardlink_aliases = Vec::new();
            let mut members = Vec::new();
            for (member_path, disposition) in &group.members {
                let (disposition_name, member_display) = match disposition {
                    DuplicateDisposition::HardlinkAliasNoReclaim => {
                        hardlink_aliases.push(redact_display_path(member_path, redact_paths));
                        (
                            "hardlink_alias_no_reclaim",
                            redact_display_path(member_path, redact_paths),
                        )
                    }
                    DuplicateDisposition::ByteVerifiedDuplicateReclaimable => {
                        reclaimable_copies.push(redact_display_path(member_path, redact_paths));
                        (
                            "byte_verified_duplicate_reclaimable",
                            redact_display_path(member_path, redact_paths),
                        )
                    }
                    DuplicateDisposition::SuspectedFingerprintCollision => (
                        "suspected_fingerprint_collision",
                        redact_display_path(member_path, redact_paths),
                    ),
                    DuplicateDisposition::LastRetainedOriginal => (
                        "last_retained_original",
                        redact_display_path(member_path, redact_paths),
                    ),
                    DuplicateDisposition::UnreadableOrDrifted => (
                        "unreadable_or_drifted",
                        redact_display_path(member_path, redact_paths),
                    ),
                };
                members.push(json!({
                    "path": member_display,
                    "disposition": disposition_name
                }));
            }

            hardlink_alias_count += hardlink_aliases.len();
            reclaimable_copy_count += reclaimable_copies.len();
            total_reclaimable_min =
                total_reclaimable_min.saturating_add(group.reclaimable_min_bytes);
            total_reclaimable_max =
                total_reclaimable_max.saturating_add(group.reclaimable_max_bytes);

            groups.push(json!({
                "size_bytes": group.size_bytes,
                "canonical_keep_path": redact_display_path(&group.retained_original, redact_paths),
                "reclaimable_copies": reclaimable_copies,
                "hardlink_aliases": hardlink_aliases,
                "reclaimable_min_bytes": group.reclaimable_min_bytes,
                "reclaimable_max_bytes": group.reclaimable_max_bytes,
                "members": members
            }));
        }

        let complete = walk_complete && report.complete;
        let group_count = report.groups.len();
        let skipped_files = skipped_protected.saturating_add(report.unverified_or_drifted.len());
        let root_display = if redact_paths {
            "<redacted>".to_string()
        } else {
            strip_verbatim_prefix(&canon.to_string_lossy())
        };
        let unverified: Vec<String> = report
            .unverified_or_drifted
            .iter()
            .map(|path| redact_display_path(path, redact_paths))
            .collect();

        let mut payload = json!({
            "read_only": true,
            "root": root_display,
            "min_bytes": min_bytes,
            "include_hidden": include_hidden,
            "complete": complete,
            "scanned_candidates": filtered.len(),
            "skipped_files": skipped_files,
            "group_count": group_count,
            "hardlink_alias_count": hardlink_alias_count,
            "reclaimable_copy_count": reclaimable_copy_count,
            "reclaimable_min_bytes": total_reclaimable_min,
            "reclaimable_max_bytes": total_reclaimable_max,
            "groups": groups,
            "unverified_or_drifted": unverified
        });
        sanitize_payload_paths(&mut payload, redact_paths);
        let truncated_by_budget = enforce_readonly_response_budget(
            ctx,
            &mut payload,
            &["groups", "unverified_or_drifted"],
        )?;

        let mut markdown = format!(
            "== diffspan_dup: {group_count} groups (reclaimable {total_reclaimable_min}-{total_reclaimable_max} bytes) ==\n"
        );
        markdown.push_str(&format!(
            "root: {root_display} | candidates: {} | skipped: {skipped_files} | complete: {complete}\n",
            filtered.len()
        ));
        for group in report.groups.iter() {
            let keep = redact_display_path(&group.retained_original, redact_paths);
            let reclaimable: Vec<String> = group
                .members
                .iter()
                .filter(|(_, disposition)| {
                    matches!(
                        disposition,
                        DuplicateDisposition::ByteVerifiedDuplicateReclaimable
                    )
                })
                .map(|(path, _)| redact_display_path(path, redact_paths))
                .collect();
            let hardlinks: Vec<String> = group
                .members
                .iter()
                .filter(|(_, disposition)| {
                    matches!(disposition, DuplicateDisposition::HardlinkAliasNoReclaim)
                })
                .map(|(path, _)| redact_display_path(path, redact_paths))
                .collect();
            markdown.push_str(&format!(
                "- size {} bytes | keep: {keep} | reclaimable: {} | hardlinks: {}\n",
                group.size_bytes,
                if reclaimable.is_empty() {
                    "none".to_string()
                } else {
                    reclaimable.join(", ")
                },
                if hardlinks.is_empty() {
                    "none".to_string()
                } else {
                    hardlinks.join(", ")
                }
            ));
        }

        Ok(P8aToolOutput {
            markdown,
            payload,
            scanned_files: filtered.len(),
            skipped_files,
            returned_fragments: group_count,
            coverage_partial: !complete || truncated_by_budget,
        })
    }
}

fn run_search(ctx: &P8aToolContext<'_>, params: &Value) -> Result<P8aToolOutput, ToolError> {
    let query = param_required_string(params, "query")?;
    if query.trim().is_empty() {
        return Err(invalid_params(
            "Invalid params: `query` must be a non-empty string",
        ));
    }
    let project_id = param_optional_string(params, "project_id")?;
    let include_deleted = param_optional_bool(params, "include_deleted")?.unwrap_or(false);
    let limit = param_optional_i64(params, "limit")?.unwrap_or(20);
    if !(1..=100).contains(&limit) {
        return Err(invalid_params(
            "Invalid params: `limit` must be between 1 and 100",
        ));
    }
    let redact_paths = param_optional_bool(params, "redact_paths")?.unwrap_or(false);
    let _format = validate_format(params)?;
    let state_dir = ctx.state_dir.ok_or_else(|| {
        invalid_params("Invalid params: diffspan_search requires a configured state_dir")
    })?;

    #[cfg(not(feature = "directory"))]
    {
        let _ = (
            query,
            project_id,
            include_deleted,
            limit,
            redact_paths,
            state_dir,
        );
        Err(feature_disabled_error(false))
    }

    #[cfg(feature = "directory")]
    {
        let _ = (ctx,);
        let limit_usize = usize::try_from(limit).unwrap_or(20);
        if !state_dir.exists() {
            let payload = json!({
                "read_only": true,
                "query": query,
                "authorized_project_count": 0,
                "hit_count": 0,
                "hits": [],
                "truncated": false
            });
            let markdown =
                "== diffspan_search: 0 hits ==\nNo workspace state directory exists yet.\n"
                    .to_string();
            return Ok(P8aToolOutput {
                markdown,
                payload,
                scanned_files: 0,
                skipped_files: 0,
                returned_fragments: 0,
                coverage_partial: false,
            });
        }

        let registry_path = state_dir.join(WORKSPACE_REGISTRY_FILE_NAME);
        let registry = WorkspaceRegistry::load_or_default(&registry_path).map_err(|error| {
            internal_error(format!(
                "failed to load workspace registry: {}",
                redact_host_paths(&error)
            ))
        })?;

        let pending_path = state_dir.join(PENDING_REMOVALS_FILE_NAME);
        let pending_removals: BTreeMap<String, Value> = if pending_path.exists() {
            let text = fs::read_to_string(&pending_path).map_err(|_| {
                (
                    -32603,
                    "pending_removals.json is unreadable or corrupted; refusing search fail-closed"
                        .to_string(),
                    Some(json!({
                        "abort_reason": "pending_removals_unreadable",
                        "no_files_modified": true
                    })),
                )
            })?;
            serde_json::from_str::<BTreeMap<String, Value>>(&text).map_err(|_| {
                (
                    -32603,
                    "pending_removals.json is unreadable or corrupted; refusing search fail-closed"
                        .to_string(),
                    Some(json!({
                        "abort_reason": "pending_removals_unreadable",
                        "no_files_modified": true
                    })),
                )
            })?
        } else {
            BTreeMap::new()
        };

        let mut allowed_project_ids: BTreeSet<String> = BTreeSet::new();
        for project in &registry.projects {
            if pending_removals.contains_key(&project.id) {
                continue;
            }
            let Ok(canonical_root) = project.root_path.canonicalize() else {
                continue;
            };
            if ctx
                .canon_allowed_roots
                .iter()
                .any(|allowed| canonical_root.starts_with(allowed))
            {
                allowed_project_ids.insert(project.id.clone());
            }
        }

        let hub = WorkspaceSearchHub::open(state_dir.to_path_buf()).map_err(|error| {
            internal_error(format!(
                "failed to open workspace search hub: {}",
                redact_host_paths(&error)
            ))
        })?;
        let result = hub
            .search_authorized(query, project_id, include_deleted, false, limit_usize)
            .map_err(|error| {
                internal_error(format!(
                    "workspace search failed: {}",
                    redact_host_paths(&error)
                ))
            })?;

        let mut hits = Vec::new();
        let mut dropped_hits = 0usize;
        for hit in &result.hits {
            let rel = Path::new(&hit.rel_path);
            let has_parent = rel
                .components()
                .any(|component| matches!(component, Component::ParentDir));
            let keep = allowed_project_ids.contains(&hit.project_id)
                && !is_sensitive_secret_path(rel)
                && !has_parent;
            if !keep {
                dropped_hits += 1;
                continue;
            }
            let rel_display = if redact_paths {
                "<redacted>".to_string()
            } else {
                hit.rel_path.replace('\\', "/")
            };
            hits.push(json!({
                "project_id": hit.project_id,
                "rel_path": rel_display,
                "source": hit.source,
                "snippet": redact_host_paths(&hit.snippet),
                "score_or_rank": hit.score_or_rank,
                "content_digest": hit.content_digest
            }));
        }

        let hit_count = hits.len();
        let authorized_project_count = allowed_project_ids.len();
        let mut payload = json!({
            "read_only": true,
            "query": query,
            "authorized_project_count": authorized_project_count,
            "hit_count": hit_count,
            "truncated": result.truncated,
            "hits": hits
        });
        sanitize_payload_paths(&mut payload, redact_paths);
        let truncated_by_budget = enforce_readonly_response_budget(ctx, &mut payload, &["hits"])?;

        let mut markdown = format!("== diffspan_search: {hit_count} hits ==\n");
        markdown.push_str(&format!(
            "authorized_projects: {authorized_project_count} | truncated: {}\n",
            result.truncated
        ));
        for hit in &payload["hits"].as_array().cloned().unwrap_or_default() {
            let project = hit["project_id"].as_str().unwrap_or("");
            let rel_path = hit["rel_path"].as_str().unwrap_or("");
            let snippet = hit["snippet"].as_str().unwrap_or("");
            markdown.push_str(&format!("- {project}: {rel_path} — {snippet}\n"));
        }

        Ok(P8aToolOutput {
            markdown,
            payload,
            scanned_files: authorized_project_count,
            skipped_files: dropped_hits,
            returned_fragments: hit_count,
            coverage_partial: result.truncated || truncated_by_budget,
        })
    }
}

fn severity_str(severity: &LeakSeverity) -> &'static str {
    match severity {
        LeakSeverity::Critical => "critical",
        LeakSeverity::High => "high",
        LeakSeverity::Medium => "medium",
    }
}

fn clean_location(location: &str, canon_root: &Path, canonical: &Path) -> String {
    let mut cleaned = strip_verbatim_prefix(&redact_host_paths(location));
    for prefix in [canonical, canon_root] {
        let raw = strip_verbatim_prefix(&prefix.to_string_lossy());
        if raw.is_empty() {
            continue;
        }
        cleaned = cleaned.replace(&raw, "");
    }
    cleaned.trim_start_matches(['/', '\\']).to_string()
}

fn resolve_ocr_model_dir(ctx: &P8aToolContext<'_>, raw: &str) -> Result<PathBuf, ToolError> {
    let reject = || -> ToolError {
        (
            -32602,
            "Invalid params: `ocr_model_dir` must be an existing directory inside allowed roots or state_dir"
                .to_string(),
            Some(json!({
                "abort_reason": "path_outside_allowed_roots",
                "no_files_modified": true
            })),
        )
    };

    if raw.trim().is_empty() {
        return Err(reject());
    }
    let raw_path = Path::new(raw);
    if raw_path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(reject());
    }

    let mut allowed_bases: Vec<PathBuf> = ctx.canon_allowed_roots.to_vec();
    if let Some(state_dir) = ctx.state_dir {
        if let Ok(canon_state) = fs::canonicalize(state_dir) {
            allowed_bases.push(canon_state);
        }
    }
    let Some(primary_root) = ctx.canon_allowed_roots.first() else {
        return Err(reject());
    };

    let joined = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        primary_root.join(raw_path)
    };

    let mut probe = joined.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let ancestor = loop {
        if fs::symlink_metadata(&probe).is_ok() {
            break Some(probe.clone());
        }
        match probe.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                if !probe.pop() {
                    break None;
                }
            }
            None => break None,
        }
    };
    let Some(ancestor) = ancestor else {
        return Err(reject());
    };
    let ancestor_meta = fs::symlink_metadata(&ancestor).map_err(|_| reject())?;
    if ancestor_meta.file_type().is_symlink() || is_reparse_point(&ancestor_meta) {
        return Err(reject());
    }
    let mut candidate_path = fs::canonicalize(&ancestor).map_err(|_| reject())?;
    for part in tail.iter().rev() {
        candidate_path.push(part);
    }
    if !allowed_bases
        .iter()
        .any(|base| candidate_path.starts_with(base.as_path()))
    {
        return Err(reject());
    }

    let joined_meta = fs::symlink_metadata(&joined).map_err(|_| reject())?;
    if joined_meta.file_type().is_symlink()
        || is_reparse_point(&joined_meta)
        || !joined_meta.is_dir()
    {
        return Err(reject());
    }

    #[cfg(target_os = "macos")]
    let is_macos_root_link = |ancestor: &Path| -> bool {
        if ancestor == joined.as_path() {
            return false;
        }
        let expected = match ancestor.to_str() {
            Some("/var") => "private/var",
            Some("/tmp") => "private/tmp",
            Some("/etc") => "private/etc",
            _ => return false,
        };
        fs::read_link(ancestor)
            .map(|target| target == Path::new(expected) || target == Path::new("/").join(expected))
            .unwrap_or(false)
    };
    #[cfg(not(target_os = "macos"))]
    let is_macos_root_link = |_ancestor: &Path| -> bool { false };

    for ancestor in joined.ancestors() {
        if let Ok(meta) = fs::symlink_metadata(ancestor) {
            if (meta.file_type().is_symlink() || is_reparse_point(&meta))
                && !is_macos_root_link(ancestor)
            {
                return Err(reject());
            }
        }
    }

    let canonical = fs::canonicalize(&joined).map_err(|_| reject())?;
    let Some(owning_base) = allowed_bases
        .iter()
        .find(|base| canonical.starts_with(base.as_path()))
    else {
        return Err(reject());
    };
    refuse_if_sensitive_path(owning_base.as_path(), &canonical)?;
    Ok(canonical)
}

fn run_outbound_check(
    ctx: &P8aToolContext<'_>,
    params: &Value,
) -> Result<P8aToolOutput, ToolError> {
    let paths = collect_optional_string_array(params, "paths")?.unwrap_or_default();
    if paths.is_empty() {
        return Err(invalid_params(
            "Invalid params: `paths` must be a non-empty array of strings",
        ));
    }
    let ocr_model_dir = param_optional_string(params, "ocr_model_dir")?;
    let resolved_ocr_model_dir = match ocr_model_dir {
        Some(dir) => Some(resolve_ocr_model_dir(ctx, dir)?),
        None => None,
    };
    let redact_paths = param_optional_bool(params, "redact_paths")?.unwrap_or(false);
    let _format = validate_format(params)?;

    let mut resolved_paths = Vec::with_capacity(paths.len());
    for raw in &paths {
        resolved_paths.push(resolve_existing_path(ctx, raw)?);
    }

    let mut gate_options = OutboundGateOptions::default();
    if let Some(dir) = resolved_ocr_model_dir {
        gate_options.ocr_model_dir = Some(dir);
    }

    let mut reports = Vec::with_capacity(resolved_paths.len());
    let mut all_passed = true;
    let mut coverage_incomplete = false;
    let mut total_findings = 0usize;
    let mut markdown_findings = String::new();

    for resolved in &resolved_paths {
        let report = scan_outbound_path(&resolved.canonical, &gate_options).map_err(|error| {
            internal_error(format!(
                "outbound scan failed: {}",
                redact_host_paths(&error)
            ))
        })?;

        if !report.passed {
            all_passed = false;
        }
        if report.coverage_incomplete {
            coverage_incomplete = true;
        }

        let display_path = if redact_paths {
            "<redacted>".to_string()
        } else {
            relative_from_root(&resolved.canon_root, &resolved.canonical)
        };

        let mut findings = Vec::with_capacity(report.findings.len());
        for finding in &report.findings {
            let location = if redact_paths {
                "<redacted>".to_string()
            } else {
                clean_location(&finding.location, &resolved.canon_root, &resolved.canonical)
            };
            findings.push(json!({
                "category": finding.category.name(),
                "severity": severity_str(&finding.severity),
                "location": location,
                "masked_excerpt": redact_host_paths(&finding.masked_excerpt),
                "rule_id": finding.rule_id
            }));
        }
        total_findings = total_findings.saturating_add(findings.len());

        let coverage = if report.coverage_incomplete {
            "partial"
        } else {
            "complete"
        };
        reports.push(json!({
            "path": display_path,
            "passed": report.passed,
            "coverage": coverage,
            "coverage_incomplete": report.coverage_incomplete,
            "scanned_items": report.scanned_items,
            "finding_count": findings.len(),
            "findings": findings
        }));

        let status = if report.passed { "PASS" } else { "BLOCKED" };
        markdown_findings.push_str(&format!(
            "- {display_path}: {status} (coverage={coverage}, items={})\n",
            report.scanned_items
        ));
        for finding in &report.findings {
            let location = if redact_paths {
                "<redacted>".to_string()
            } else {
                clean_location(&finding.location, &resolved.canon_root, &resolved.canonical)
            };
            markdown_findings.push_str(&format!(
                "  - {} [{}] {}: {} ({})\n",
                severity_str(&finding.severity),
                finding.category.name(),
                location,
                redact_host_paths(&finding.masked_excerpt),
                finding.rule_id
            ));
        }
    }

    let passed = all_passed && !coverage_incomplete;
    let coverage = if coverage_incomplete {
        "partial"
    } else {
        "complete"
    };
    let scanned_targets = reports.len();
    let mut payload = json!({
        "read_only": true,
        "ok": passed,
        "passed": passed,
        "gate_passed": passed,
        "coverage": coverage,
        "coverage_incomplete": coverage_incomplete,
        "total_findings": total_findings,
        "scanned_targets": scanned_targets,
        "reports": reports
    });
    sanitize_payload_paths(&mut payload, redact_paths);
    let truncated_by_budget = enforce_readonly_response_budget(ctx, &mut payload, &["reports"])?;

    let status = if passed { "PASS" } else { "BLOCKED" };
    let mut markdown = format!("== diffspan_outbound_check: {status} (coverage={coverage}) ==\n");
    markdown.push_str(&format!(
        "targets: {scanned_targets} | findings: {total_findings}\n"
    ));
    if markdown_findings.is_empty() {
        markdown.push_str("- no findings\n");
    } else {
        markdown.push_str(&markdown_findings);
    }

    Ok(P8aToolOutput {
        markdown,
        payload,
        scanned_files: scanned_targets,
        skipped_files: 0,
        returned_fragments: total_findings,
        coverage_partial: coverage_incomplete || truncated_by_budget,
    })
}

fn run_quarantine(ctx: &P8aToolContext<'_>, params: &Value) -> Result<P8aToolOutput, ToolError> {
    let action = param_required_string(params, "action")?;
    if !matches!(
        action,
        "list" | "preview_stage" | "stage" | "restore" | "preview_purge" | "purge"
    ) {
        return Err(invalid_params(
            "Invalid params: `action` must be one of list, preview_stage, stage, restore, preview_purge, purge",
        ));
    }

    let root_raw = param_optional_string(params, "root")?.unwrap_or(".");
    let resolved_root = resolve_existing_path(ctx, root_raw)?;
    if !resolved_root.canonical.is_dir() {
        return Err(invalid_params(
            "Invalid params: `root` must resolve to an existing directory",
        ));
    }

    let paths = collect_optional_string_array(params, "paths")?.unwrap_or_default();
    for path in &paths {
        validate_relative_subpath(path, "`paths`")?;
    }
    let entry_ids = collect_optional_string_array(params, "entry_ids")?.unwrap_or_default();
    for entry_id in &entry_ids {
        validate_relative_subpath(entry_id, "`entry_ids`")?;
    }
    let expected_revisions = collect_expected_revisions(params)?;

    if matches!(action, "preview_stage" | "stage") && paths.is_empty() {
        return Err(invalid_params(format!(
            "Invalid params: `{action}` requires at least one path"
        )));
    }

    let confirm = param_optional_bool(params, "confirm")?.unwrap_or(false);
    if matches!(action, "stage" | "restore" | "purge") && !confirm {
        return Err((
            -32602,
            format!("Invalid params: `{action}` requires confirm=true"),
            Some(json!({
                "abort_reason": "confirmation_required",
                "no_files_modified": true
            })),
        ));
    }

    let confirmation_token = param_optional_string(params, "confirmation_token")?;
    if action == "purge" && confirmation_token.map(str::trim).unwrap_or("").is_empty() {
        return Err((
            -32602,
            "Invalid params: `purge` requires a non-empty confirmation_token".to_string(),
            Some(json!({
                "abort_reason": "confirmation_token_required",
                "no_files_modified": true
            })),
        ));
    }

    let redact_paths = param_optional_bool(params, "redact_paths")?.unwrap_or(false);
    let _format = validate_format(params)?;

    let state_dir = ctx.state_dir.ok_or_else(|| {
        invalid_params("Invalid params: diffspan_quarantine requires a configured state_dir")
    })?;

    #[cfg(not(feature = "directory"))]
    {
        let _ = (
            action,
            &resolved_root,
            &paths,
            &entry_ids,
            &expected_revisions,
            confirm,
            confirmation_token,
            redact_paths,
            state_dir,
        );
        Err(feature_disabled_error(true))
    }

    #[cfg(feature = "directory")]
    {
        let root = resolved_root.canonical.as_path();
        match action {
            "list" => {
                if !state_dir.exists() {
                    let mut payload = json!({
                        "read_only": true,
                        "preview_only": true,
                        "no_files_modified": true,
                        "action": "list",
                        "active_count": 0,
                        "total_bytes": 0u64,
                        "entries": []
                    });
                    let truncated_by_budget =
                        enforce_readonly_response_budget(ctx, &mut payload, &["entries"])?;
                    return Ok(P8aToolOutput {
                        markdown: "== diffspan_quarantine: list (0 active) ==\n".to_string(),
                        payload,
                        scanned_files: 0,
                        skipped_files: 0,
                        returned_fragments: 0,
                        coverage_partial: truncated_by_budget,
                    });
                }
                let flow = DesktopSpaceFlow::open(build_space_config(root, state_dir)).map_err(
                    |error| {
                        map_flow_error(error, "failed to open quarantine flow", true, redact_paths)
                    },
                )?;
                let mut entries = Vec::new();
                let mut total_bytes = 0u64;
                for record in flow.journal_records() {
                    if record.undone || record.purged {
                        continue;
                    }
                    let id = if record.quarantine_rel.trim().is_empty() {
                        record.rel_path.clone()
                    } else {
                        record.quarantine_rel.clone()
                    };
                    total_bytes = total_bytes.saturating_add(record.bytes);
                    entries.push(json!({
                        "id": if redact_paths { "<redacted>" } else { &id },
                        "rel_path": redact_display_path(&record.rel_path, redact_paths),
                        "quarantine_rel": redact_display_path(&record.quarantine_rel, redact_paths),
                        "bytes": record.bytes,
                        "original_revision": &record.original_revision
                    }));
                }
                let active_count = entries.len();
                let mut payload = json!({
                    "read_only": true,
                    "preview_only": true,
                    "no_files_modified": true,
                    "action": "list",
                    "active_count": active_count,
                    "total_bytes": total_bytes,
                    "entries": entries
                });
                sanitize_payload_paths(&mut payload, redact_paths);
                let truncated_by_budget =
                    enforce_readonly_response_budget(ctx, &mut payload, &["entries"])?;
                let mut markdown = format!(
                    "== diffspan_quarantine: list ({active_count} active, {total_bytes} bytes) ==\n"
                );
                for entry in payload["entries"].as_array().cloned().unwrap_or_default() {
                    markdown.push_str(&format!(
                        "- {} | {} | {} bytes\n",
                        entry["id"].as_str().unwrap_or(""),
                        entry["rel_path"].as_str().unwrap_or(""),
                        entry["bytes"].as_u64().unwrap_or(0)
                    ));
                }
                Ok(P8aToolOutput {
                    markdown,
                    payload,
                    scanned_files: 0,
                    skipped_files: 0,
                    returned_fragments: active_count,
                    coverage_partial: truncated_by_budget,
                })
            }
            "preview_stage" => {
                let mut flow = DesktopSpaceFlow::open(build_space_config(root, state_dir))
                    .map_err(|error| {
                        map_flow_error(error, "failed to open quarantine flow", true, redact_paths)
                    })?;
                let _analysis = flow.analyze(None).map_err(|error| {
                    map_flow_error(error, "quarantine analysis failed", true, redact_paths)
                })?;
                for rel in &paths {
                    let full = validate_relative_subpath_under_root(root, rel, "`paths`")?;
                    let is_dir = match fs::symlink_metadata(&full) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                                return Err(symlink_error());
                            }
                            meta.is_dir()
                        }
                        Err(_) => false,
                    };
                    if is_dir {
                        let _ = flow.select_audited_directory(rel).map_err(|error| {
                            map_flow_error(error, "failed to select directory", true, redact_paths)
                        })?;
                    } else {
                        flow.select(rel).map_err(|error| {
                            map_flow_error(error, "failed to select path", true, redact_paths)
                        })?;
                    }
                }
                let plan = flow.prepare_quarantine().map_err(|error| {
                    map_flow_error(error, "failed to prepare quarantine", true, redact_paths)
                })?;
                let item_count = paths.len();
                let mut payload = json!({
                    "read_only": true,
                    "preview_only": true,
                    "action": "preview_stage",
                    "manifest_digest": &plan.manifest_digest,
                    "total_bytes": plan.total_bytes,
                    "items": &plan.items,
                    "no_files_modified": true
                });
                sanitize_payload_paths(&mut payload, redact_paths);
                let truncated_by_budget =
                    enforce_readonly_response_budget(ctx, &mut payload, &["items"])?;
                let payload_pretty =
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
                let markdown = format!(
                    "== diffspan_quarantine: preview_stage ({item_count} paths, {} bytes) ==\n{payload_pretty}\n",
                    plan.total_bytes
                );
                Ok(P8aToolOutput {
                    markdown,
                    payload,
                    scanned_files: 0,
                    skipped_files: 0,
                    returned_fragments: item_count,
                    coverage_partial: truncated_by_budget,
                })
            }
            "stage" => {
                let mut flow = DesktopSpaceFlow::open(build_space_config(root, state_dir))
                    .map_err(|error| {
                        map_flow_error(error, "failed to open quarantine flow", true, redact_paths)
                    })?;
                let _analysis = flow.analyze(None).map_err(|error| {
                    map_flow_error(error, "quarantine analysis failed", true, redact_paths)
                })?;
                for rel in &paths {
                    let full = validate_relative_subpath_under_root(root, rel, "`paths`")?;
                    let is_dir = match fs::symlink_metadata(&full) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                                return Err(symlink_error());
                            }
                            meta.is_dir()
                        }
                        Err(_) => false,
                    };
                    if is_dir {
                        let _ = flow.select_audited_directory(rel).map_err(|error| {
                            map_flow_error(error, "failed to select directory", true, redact_paths)
                        })?;
                    } else {
                        flow.select(rel).map_err(|error| {
                            map_flow_error(error, "failed to select path", true, redact_paths)
                        })?;
                    }
                }
                let plan = flow.prepare_quarantine().map_err(|error| {
                    map_flow_error(error, "failed to prepare quarantine", true, redact_paths)
                })?;
                let report = flow
                    .confirm_quarantine(plan.manifest_digest.as_str())
                    .map_err(|error| {
                        map_flow_error(error, "failed to confirm quarantine", false, redact_paths)
                    })?;
                let mut payload = json!({
                    "read_only": false,
                    "mutated": true,
                    "action": "stage",
                    "report": &report
                });
                sanitize_payload_paths(&mut payload, redact_paths);
                let receipt_summary = json!({
                    "action": "stage",
                    "manifest_digest": report.manifest_digest.as_str(),
                    "staged_count": report.quarantined.len(),
                    "total_bytes": report.total_bytes
                });
                let compact_items: Vec<String> = report
                    .quarantined
                    .iter()
                    .map(|item| item.rel_path.clone())
                    .collect();
                let compact_envelope = build_budgeted_compact_envelope(
                    ctx,
                    json!({
                        "action": "stage",
                        "manifest_digest": report.manifest_digest.as_str(),
                        "staged_count": report.quarantined.len(),
                        "total_bytes": report.total_bytes
                    }),
                    "quarantined",
                    &compact_items,
                    redact_paths,
                );
                let used_compact = enforce_write_response_budget(
                    ctx,
                    &mut payload,
                    compact_envelope,
                    receipt_summary,
                )?;
                let payload_pretty =
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
                let markdown = if used_compact {
                    "diffspan_quarantine: stage committed (truncated)".to_string()
                } else {
                    format!("== diffspan_quarantine: stage ==\n{payload_pretty}\n")
                };
                Ok(P8aToolOutput {
                    markdown,
                    payload,
                    scanned_files: 0,
                    skipped_files: 0,
                    returned_fragments: paths.len(),
                    coverage_partial: used_compact,
                })
            }
            "restore" => {
                let mut flow = DesktopSpaceFlow::open(build_space_config(root, state_dir))
                    .map_err(|error| {
                        map_flow_error(error, "failed to open quarantine flow", true, redact_paths)
                    })?;
                let mut requested = Vec::with_capacity(entry_ids.len() + paths.len());
                requested.extend(entry_ids.iter().cloned());
                requested.extend(paths.iter().cloned());
                let expected_map: Option<BTreeMap<String, String>> =
                    if expected_revisions.is_empty() {
                        None
                    } else {
                        Some(expected_revisions.iter().cloned().collect())
                    };
                let report = if requested.is_empty() {
                    flow.undo_last_quarantine_with_authorization(expected_map.as_ref())
                        .map_err(|error| {
                            map_flow_error(
                                error,
                                "failed to undo last quarantine",
                                false,
                                redact_paths,
                            )
                        })?
                } else {
                    let mut resolved = Vec::new();
                    for candidate in &requested {
                        let mut matched = false;
                        for record in flow.journal_records() {
                            if record.undone || record.purged {
                                continue;
                            }
                            let id = if record.quarantine_rel.trim().is_empty() {
                                record.rel_path.clone()
                            } else {
                                record.quarantine_rel.clone()
                            };
                            if candidate == &record.rel_path
                                || candidate == &record.quarantine_rel
                                || candidate == &id
                            {
                                matched = true;
                                if !resolved.iter().any(|item| item == &record.rel_path) {
                                    resolved.push(record.rel_path.clone());
                                }
                            }
                        }
                        if !matched {
                            return Err((
                                -32603,
                                "no matching active quarantine entries".to_string(),
                                Some(json!({
                                    "abort_reason": "quarantine_entry_not_found",
                                    "no_files_modified": true
                                })),
                            ));
                        }
                    }
                    flow.undo_quarantine_items_with_authorization(
                        &resolved,
                        None,
                        expected_map.as_ref(),
                    )
                    .map_err(|error| {
                        map_flow_error(
                            error,
                            "failed to restore quarantine items",
                            false,
                            redact_paths,
                        )
                    })?
                };
                let mut payload = json!({
                    "read_only": false,
                    "mutated": true,
                    "action": "restore",
                    "report": &report
                });
                sanitize_payload_paths(&mut payload, redact_paths);
                let receipt_summary = json!({
                    "action": "restore",
                    "restored_count": report.restored.len(),
                    "total_bytes": report.total_bytes,
                    "all_verified": report.all_verified
                });
                let compact_items: Vec<String> = report
                    .restored
                    .iter()
                    .map(|item| item.rel_path.clone())
                    .collect();
                let compact_envelope = build_budgeted_compact_envelope(
                    ctx,
                    json!({
                        "action": "restore",
                        "restored_count": report.restored.len(),
                        "total_bytes": report.total_bytes,
                        "all_verified": report.all_verified
                    }),
                    "restored",
                    &compact_items,
                    redact_paths,
                );
                let used_compact = enforce_write_response_budget(
                    ctx,
                    &mut payload,
                    compact_envelope,
                    receipt_summary,
                )?;
                let payload_pretty =
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
                let markdown = if used_compact {
                    "diffspan_quarantine: restore committed (truncated)".to_string()
                } else {
                    format!("== diffspan_quarantine: restore ==\n{payload_pretty}\n")
                };
                Ok(P8aToolOutput {
                    markdown,
                    payload,
                    scanned_files: 0,
                    skipped_files: 0,
                    returned_fragments: requested.len().max(1),
                    coverage_partial: used_compact,
                })
            }
            "preview_purge" => {
                let flow = DesktopSpaceFlow::open(build_space_config(root, state_dir)).map_err(
                    |error| {
                        map_flow_error(error, "failed to open quarantine flow", true, redact_paths)
                    },
                )?;
                let targets = resolve_purge_targets(&flow, &entry_ids, &paths)?;
                let plan = flow
                    .prepare_purge_quarantine(targets.as_deref())
                    .map_err(|error| {
                        map_flow_error(error, "failed to prepare purge", true, redact_paths)
                    })?;
                let mut payload = json!({
                    "read_only": true,
                    "preview_only": true,
                    "action": "preview_purge",
                    "confirmation_token": &plan.confirmation_token,
                    "total_bytes": plan.total_bytes,
                    "plan": &plan,
                    "no_files_modified": true
                });
                sanitize_payload_paths(&mut payload, redact_paths);
                let truncated_by_budget = enforce_readonly_response_budget(ctx, &mut payload, &[])?;
                let payload_pretty =
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
                let markdown = format!(
                    "== diffspan_quarantine: preview_purge ({} bytes) ==\ntoken: {}\n{payload_pretty}\n",
                    plan.total_bytes, plan.confirmation_token
                );
                Ok(P8aToolOutput {
                    markdown,
                    payload,
                    scanned_files: 0,
                    skipped_files: 0,
                    returned_fragments: targets.as_ref().map_or(0, Vec::len),
                    coverage_partial: truncated_by_budget,
                })
            }
            "purge" => {
                let mut flow = DesktopSpaceFlow::open(build_space_config(root, state_dir))
                    .map_err(|error| {
                        map_flow_error(error, "failed to open quarantine flow", true, redact_paths)
                    })?;
                let targets = resolve_purge_targets(&flow, &entry_ids, &paths)?;
                let plan = flow
                    .prepare_purge_quarantine(targets.as_deref())
                    .map_err(|error| {
                        map_flow_error(error, "failed to prepare purge", true, redact_paths)
                    })?;
                let token = confirmation_token.unwrap_or("");
                let receipt = match flow.confirm_purge_quarantine(&plan, token, true) {
                    Ok(receipt) => receipt,
                    Err(error) => {
                        let is_io_error = matches!(&error, DesktopSpaceError::Io(_));
                        let (code, msg, mut data_opt) =
                            map_flow_error(error, "quarantine purge failed", false, redact_paths);
                        if is_io_error {
                            let staged_root = state_dir.join("quarantine").join("quarantine");
                            let mut partial_purged = Vec::new();
                            let mut remaining_items = Vec::new();
                            for item in &plan.items {
                                let label = if redact_paths {
                                    "<redacted>".to_string()
                                } else {
                                    item.rel_path.clone()
                                };
                                if staged_root.join(&item.staging_rel).exists() {
                                    remaining_items.push(label);
                                } else {
                                    partial_purged.push(label);
                                }
                            }
                            if partial_purged.is_empty() {
                                return Err((code, msg, data_opt));
                            }
                            if let Some(data) = data_opt.as_mut().and_then(Value::as_object_mut) {
                                let purged_count = partial_purged.len();
                                let remaining_count = remaining_items.len();
                                data.insert("read_only".to_string(), json!(false));
                                data.insert("no_files_modified".to_string(), json!(false));
                                data.insert("mutated".to_string(), json!(true));
                                data.insert("mutation_state".to_string(), json!("partial"));
                                data.insert("partial_purged".to_string(), json!(partial_purged));
                                data.insert("remaining_items".to_string(), json!(remaining_items));
                                data.insert("purged_count".to_string(), json!(purged_count));
                                data.insert("remaining_count".to_string(), json!(remaining_count));
                            }
                        }
                        return Err((code, msg, data_opt));
                    }
                };
                let ledger_warning = receipt
                    .ledger_warning
                    .as_deref()
                    .map(|warning| redact_ledger_warning(warning, redact_paths));
                let mut payload = json!({
                    "read_only": false,
                    "mutated": true,
                    "action": "purge",
                    "receipt": &receipt
                });
                sanitize_payload_paths(&mut payload, redact_paths);
                if let (Some(warning), Some(receipt_obj)) = (
                    ledger_warning.as_deref(),
                    payload.get_mut("receipt").and_then(Value::as_object_mut),
                ) {
                    receipt_obj.insert("ledger_warning".to_string(), json!(warning));
                }
                let receipt_summary = json!({
                    "action": "purge",
                    "event_id": receipt.ledger_event_id,
                    "deleted_count": receipt.purged.len(),
                    "total_bytes": receipt.total_bytes,
                    "deleted_logical_bytes": receipt.space_release_metrics.deleted_logical_bytes,
                    "freed_allocated_bytes": receipt.space_release_metrics.freed_allocated_bytes,
                    "volume_free_delta_bytes": receipt.space_release_metrics.volume_free_delta_bytes,
                    "ledger_warning": ledger_warning
                });
                let compact_envelope = build_budgeted_compact_envelope(
                    ctx,
                    json!({
                        "action": "purge",
                        "event_id": receipt.ledger_event_id,
                        "deleted_count": receipt.purged.len(),
                        "total_bytes": receipt.total_bytes,
                        "deleted_logical_bytes": receipt
                            .space_release_metrics
                            .deleted_logical_bytes,
                        "freed_allocated_bytes": receipt
                            .space_release_metrics
                            .freed_allocated_bytes,
                        "volume_free_delta_bytes": receipt
                            .space_release_metrics
                            .volume_free_delta_bytes,
                        "ledger_warning": ledger_warning
                    }),
                    "purged",
                    &receipt.purged,
                    redact_paths,
                );
                let used_compact = enforce_write_response_budget(
                    ctx,
                    &mut payload,
                    compact_envelope,
                    receipt_summary,
                )?;
                let payload_pretty =
                    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
                let markdown = if used_compact {
                    "diffspan_quarantine: purge committed (truncated)".to_string()
                } else {
                    format!("== diffspan_quarantine: purge ==\n{payload_pretty}\n")
                };
                Ok(P8aToolOutput {
                    markdown,
                    payload,
                    scanned_files: 0,
                    skipped_files: 0,
                    returned_fragments: 1,
                    coverage_partial: used_compact,
                })
            }
            _ => Err(invalid_params(
                "Invalid params: unsupported quarantine action",
            )),
        }
    }
}

#[cfg(feature = "directory")]
fn resolve_purge_targets(
    flow: &DesktopSpaceFlow,
    entry_ids: &[String],
    paths: &[String],
) -> Result<Option<Vec<String>>, ToolError> {
    let mut requested = Vec::with_capacity(entry_ids.len() + paths.len());
    requested.extend(entry_ids.iter().cloned());
    requested.extend(paths.iter().cloned());
    if requested.is_empty() {
        return Ok(None);
    }
    let mut targets = Vec::new();
    for candidate in requested {
        let mut matched = false;
        for record in flow.journal_records() {
            if record.undone || record.purged {
                continue;
            }
            let id = if record.quarantine_rel.trim().is_empty() {
                record.rel_path.clone()
            } else {
                record.quarantine_rel.clone()
            };
            if candidate == record.rel_path || candidate == record.quarantine_rel || candidate == id
            {
                targets.push(id);
                matched = true;
                break;
            }
        }
        if !matched {
            return Err((
                -32603,
                "no matching active quarantine entry for purge target".to_string(),
                Some(json!({
                    "abort_reason": "quarantine_entry_not_found",
                    "no_files_modified": true
                })),
            ));
        }
    }
    Ok(Some(targets))
}

#[cfg(feature = "directory")]
fn load_time_machine_checked(state_dir: &Path) -> Result<UnifiedTimeMachine, ToolError> {
    let tm_path = state_dir.join("time_machine.json");
    if tm_path.exists() {
        let parsed = fs::read_to_string(&tm_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
        if parsed.is_none() {
            return Err((
                -32603,
                "time_machine.json is unreadable or corrupted".to_string(),
                Some(json!({
                    "abort_reason": "time_machine_corrupt",
                    "no_files_modified": true
                })),
            ));
        }
    }
    Ok(UnifiedTimeMachine::load_or_default(state_dir))
}

#[cfg(feature = "directory")]
fn anchor_belongs_to_allowed_roots(
    entry: &UnifiedTimelineEntry,
    effective_allowed_roots: &[PathBuf],
    state_dir: &Path,
    registry: Option<&WorkspaceRegistry>,
) -> bool {
    fn root_contains(allowed: &Path, candidate: &Path) -> bool {
        if candidate.starts_with(allowed) {
            return true;
        }
        let stripped_allowed = PathBuf::from(strip_verbatim_prefix(&allowed.to_string_lossy()));
        let stripped_candidate = PathBuf::from(strip_verbatim_prefix(&candidate.to_string_lossy()));
        stripped_candidate.starts_with(stripped_allowed)
    }

    let anchor_meta_path = state_dir.join("anchors").join(format!("{}.json", entry.id));
    if let Ok(raw) = fs::read_to_string(&anchor_meta_path) {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
            let declared_root = map
                .get("root_path")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .or_else(|| {
                    map.get("project_root")
                        .and_then(Value::as_str)
                        .filter(|value| !value.is_empty())
                });
            if let Some(value) = declared_root {
                let declared_path = Path::new(value);
                if !declared_path.is_absolute() {
                    return false;
                }
                let src_path = match fs::canonicalize(declared_path) {
                    Ok(path) => path,
                    Err(_) => {
                        if declared_path
                            .components()
                            .any(|component| matches!(component, std::path::Component::ParentDir))
                        {
                            return false;
                        }
                        PathBuf::from(value)
                    }
                };
                return effective_allowed_roots
                    .iter()
                    .any(|allowed| root_contains(allowed, &src_path));
            }
        }
    }

    if let Some(registry) = registry {
        for project in registry.projects.iter() {
            if project.id == entry.project_id {
                let canon_proj = match fs::canonicalize(&project.root_path) {
                    Ok(path) => path,
                    Err(_) => return false,
                };
                return effective_allowed_roots
                    .iter()
                    .any(|allowed| root_contains(allowed, &canon_proj));
            }
        }
    }

    for allowed in effective_allowed_roots {
        let raw_display = allowed.to_string_lossy().to_string();
        let stripped_display = strip_verbatim_prefix(&raw_display);
        let forward_display = raw_display.replace('\\', "/");
        let stripped_forward = stripped_display.replace('\\', "/");
        let backslash_stripped = raw_display
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw_display)
            .to_string();
        let unc_stripped = raw_display
            .strip_prefix(r"\\?\UNC\")
            .map(|tail| format!(r"\\{tail}"));
        let mut path_variants = vec![
            raw_display,
            stripped_display,
            forward_display,
            stripped_forward,
            backslash_stripped,
        ];
        if let Some(unc) = unc_stripped {
            path_variants.push(unc);
        }
        path_variants.sort();
        path_variants.dedup();
        let dir_name = allowed
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_else(|| "workspace".to_string());
        let mcp_sanitized = sanitize_project_name(&dir_name);
        let cli_sanitized = sanitize_cli_project_segment(&dir_name);
        for variant in &path_variants {
            let hash = fnv1a_64_hex(variant.as_bytes());
            let bare_id = format!("proj-{hash}");
            let mcp_named_id = format!("proj-{mcp_sanitized}-{hash}");
            let cli_named_id = format!("proj-{cli_sanitized}-{hash}");
            if entry.project_id.eq_ignore_ascii_case(&bare_id)
                || entry.project_id.eq_ignore_ascii_case(&mcp_named_id)
                || entry.project_id.eq_ignore_ascii_case(&cli_named_id)
            {
                return true;
            }
        }
    }

    false
}

fn run_restore(ctx: &P8aToolContext<'_>, params: &Value) -> Result<P8aToolOutput, ToolError> {
    let action = param_required_string(params, "action")?;
    if !matches!(action, "list_anchors" | "preview" | "apply") {
        return Err(invalid_params(
            "Invalid params: `action` must be one of list_anchors, preview, apply",
        ));
    }

    let root_resolved = match param_optional_string(params, "root")? {
        Some(raw_root) => {
            let resolved = resolve_existing_path(ctx, raw_root)?;
            if !resolved.canonical.is_dir() {
                return Err(invalid_params(
                    "Invalid params: `root` must resolve to an existing directory",
                ));
            }
            Some(resolved)
        }
        None => None,
    };

    let anchor_id = param_optional_string(params, "anchor_id")?;
    let dest_raw = param_optional_string(params, "dest")?;
    let scope = param_optional_string(params, "scope")?.unwrap_or("full");
    if !matches!(scope, "full" | "subtree" | "selected") {
        return Err(invalid_params(
            "Invalid params: `scope` must be one of full, subtree, selected",
        ));
    }
    let prefix = param_optional_string(params, "prefix")?;
    let paths = collect_optional_string_array(params, "paths")?.unwrap_or_default();
    for path in &paths {
        validate_relative_subpath(path, "`paths`")?;
    }
    let expected_revisions = collect_expected_revisions(params)?;

    let mut resolved_dest: Option<PathBuf> = None;
    if matches!(action, "preview" | "apply") {
        let Some(anchor) = anchor_id else {
            return Err(invalid_params(
                "Invalid params: `anchor_id` is required for preview and apply",
            ));
        };
        if anchor.trim().is_empty() {
            return Err(invalid_params(
                "Invalid params: `anchor_id` must be a non-empty string",
            ));
        }
        let Some(dest) = dest_raw else {
            return Err(invalid_params(
                "Invalid params: `dest` is required for preview and apply",
            ));
        };
        resolved_dest = Some(resolve_destination_path(ctx, dest)?);
        if scope == "subtree" {
            let Some(prefix_value) = prefix else {
                return Err(invalid_params(
                    "Invalid params: `prefix` is required when scope is subtree",
                ));
            };
            validate_relative_subpath(prefix_value, "`prefix`")?;
        }
        if scope == "selected" && paths.is_empty() {
            return Err(invalid_params(
                "Invalid params: `paths` must be non-empty when scope is selected",
            ));
        }
    } else if let Some(prefix_value) = prefix {
        if !prefix_value.trim().is_empty() {
            validate_relative_subpath(prefix_value, "`prefix`")?;
        }
    }

    let confirm = param_optional_bool(params, "confirm")?.unwrap_or(false);
    if action == "apply" && !confirm {
        return Err((
            -32602,
            "Invalid params: `apply` requires confirm=true".to_string(),
            Some(json!({
                "abort_reason": "confirmation_required",
                "no_files_modified": true
            })),
        ));
    }

    let redact_paths = param_optional_bool(params, "redact_paths")?.unwrap_or(false);
    let _format = validate_format(params)?;

    let state_dir = ctx.state_dir.ok_or_else(|| {
        invalid_params("Invalid params: diffspan_restore requires a configured state_dir")
    })?;

    #[cfg(not(feature = "directory"))]
    {
        let _ = (
            action,
            &root_resolved,
            anchor_id,
            dest_raw,
            &scope,
            prefix,
            &paths,
            &expected_revisions,
            &resolved_dest,
            confirm,
            redact_paths,
            state_dir,
        );
        Err(feature_disabled_error(true))
    }

    #[cfg(feature = "directory")]
    {
        let _ = dest_raw;
        let effective_allowed_roots: Vec<PathBuf> = match &root_resolved {
            Some(resolved) => vec![resolved.canonical.clone()],
            None => ctx.canon_allowed_roots.to_vec(),
        };
        let registry_path = state_dir.join(WORKSPACE_REGISTRY_FILE_NAME);
        let registry = match WorkspaceRegistry::load_or_default(&registry_path) {
            Ok(registry) => Some(registry),
            Err(_) if registry_path.exists() => {
                return Err((
                    -32603,
                    "workspace_registry.json is unreadable or corrupted".to_string(),
                    Some(json!({
                        "abort_reason": "workspace_registry_corrupt",
                        "no_files_modified": true
                    })),
                ));
            }
            Err(_) => None,
        };
        match action {
            "list_anchors" => {
                if !state_dir.exists() {
                    let mut payload = json!({
                        "read_only": true,
                        "preview_only": true,
                        "no_files_modified": true,
                        "degraded": false,
                        "action": "list_anchors",
                        "count": 0,
                        "anchors": []
                    });
                    let _ = enforce_readonly_response_budget(ctx, &mut payload, &["anchors"])?;
                    let markdown = "== diffspan_restore: list_anchors (0) ==\n".to_string();
                    return Ok(P8aToolOutput {
                        markdown,
                        payload,
                        scanned_files: 0,
                        skipped_files: 0,
                        returned_fragments: 0,
                        coverage_partial: false,
                    });
                }
                let time_machine = load_time_machine_checked(state_dir)?;
                let (vault, degraded, degraded_reason) = if state_dir.join("history_vault").exists()
                {
                    match HistoryVault::open(state_dir.join("history_vault"), CHUNK_SIZE_DEFAULT) {
                        Ok(vault) => (Some(vault), false, None),
                        Err(err) => (None, true, Some(redact_host_paths(&err))),
                    }
                } else {
                    (None, false, None)
                };

                let mut anchors = Vec::new();
                for entry in time_machine.entries() {
                    if matches!(&entry.kind, TimelineKind::QuarantineReceipt) {
                        continue;
                    }
                    if !anchor_belongs_to_allowed_roots(
                        entry,
                        &effective_allowed_roots,
                        state_dir,
                        registry.as_ref(),
                    ) {
                        continue;
                    }
                    let restorable = match &vault {
                        Some(vault) => vault.is_restorable(&entry.id).unwrap_or(false),
                        None => false,
                    };
                    anchors.push(json!({
                        "anchor_id": entry.id,
                        "project_id": entry.project_id,
                        "project_name": entry.project_name,
                        "label": entry.label,
                        "created_unix_ms": entry.created_unix_ms,
                        "file_count": entry.verified_object_count,
                        "total_bytes": entry.total_bytes,
                        "restorable": restorable
                    }));
                }
                let count = anchors.len();
                let mut payload = json!({
                    "read_only": true,
                    "preview_only": true,
                    "no_files_modified": true,
                    "degraded": degraded,
                    "action": "list_anchors",
                    "count": count,
                    "anchors": anchors
                });
                if let Some(reason) = degraded_reason {
                    if let Some(map) = payload.as_object_mut() {
                        map.insert("degraded_reason".to_string(), Value::String(reason));
                    }
                }
                sanitize_payload_paths(&mut payload, redact_paths);
                let truncated_by_budget =
                    enforce_readonly_response_budget(ctx, &mut payload, &["anchors"])?;
                let mut markdown = format!("== diffspan_restore: list_anchors ({count}) ==\n");
                for anchor in payload["anchors"].as_array().cloned().unwrap_or_default() {
                    markdown.push_str(&format!(
                        "- {} | {} | {} | restorable={}\n",
                        anchor["anchor_id"].as_str().unwrap_or(""),
                        anchor["project_name"].as_str().unwrap_or(""),
                        anchor["label"].as_str().unwrap_or(""),
                        anchor["restorable"].as_bool().unwrap_or(false)
                    ));
                }
                Ok(P8aToolOutput {
                    markdown,
                    payload,
                    scanned_files: count,
                    skipped_files: 0,
                    returned_fragments: count,
                    coverage_partial: truncated_by_budget,
                })
            }
            "preview" | "apply" => {
                let anchor = anchor_id.unwrap_or("");
                let dest = resolved_dest
                    .ok_or_else(|| internal_error("restore destination was not resolved"))?;
                let restore_scope = build_restore_scope(scope, prefix, &paths)?;
                let authorization = build_restore_authorization(&expected_revisions)?;
                let time_machine = load_time_machine_checked(state_dir)?;
                let entry = time_machine.entries().iter().find(|e| {
                    e.id.as_str() == anchor && !matches!(&e.kind, TimelineKind::QuarantineReceipt)
                });
                let anchor_allowed = entry
                    .map(|entry| {
                        anchor_belongs_to_allowed_roots(
                            entry,
                            &effective_allowed_roots,
                            state_dir,
                            registry.as_ref(),
                        )
                    })
                    .unwrap_or(false);
                if !anchor_allowed {
                    return Err((
                        -32603,
                        "Scope violation: anchor does not belong to allowed roots".to_string(),
                        Some(json!({
                            "abort_reason": "anchor_outside_allowed_roots",
                            "no_files_modified": true
                        })),
                    ));
                }
                if action == "preview" {
                    let preview = time_machine
                        .preview_checkpoint_restore_with_scope(
                            anchor,
                            &dest,
                            &restore_scope,
                            authorization.as_ref(),
                            None,
                        )
                        .map_err(|error| {
                            let redacted = redact_host_paths(&error);
                            (
                                -32603,
                                format!("restore preview failed: {redacted}"),
                                Some(json!({
                                    "abort_reason": "preview_failed",
                                    "no_files_modified": true
                                })),
                            )
                        })?;
                    let mut conflict_revisions: BTreeMap<String, String> = BTreeMap::new();
                    for rel in &preview.conflict_paths {
                        let candidate = dest.join(rel);
                        if let Ok(meta) = fs::symlink_metadata(&candidate) {
                            if meta.is_file()
                                && !meta.file_type().is_symlink()
                                && !is_reparse_point(&meta)
                                && meta.len() <= 32 * 1024 * 1024
                            {
                                if let Ok(bytes) = fs::read(&candidate) {
                                    conflict_revisions.insert(
                                        rel.clone(),
                                        ContentRevision::of_bytes(&bytes).as_str().to_string(),
                                    );
                                }
                            }
                        }
                    }
                    let mut payload = json!({
                        "read_only": true,
                        "preview_only": true,
                        "action": "preview",
                        "anchor_id": anchor,
                        "blocked": preview.blocked,
                        "conflict_revisions": conflict_revisions,
                        "preview": &preview,
                        "no_files_modified": true
                    });
                    sanitize_payload_paths(&mut payload, redact_paths);
                    let truncated_by_budget =
                        enforce_readonly_response_budget(ctx, &mut payload, &[])?;
                    let status = if preview.blocked { "BLOCKED" } else { "READY" };
                    let payload_pretty =
                        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
                    let markdown =
                        format!("== diffspan_restore: preview ({status}) ==\n{payload_pretty}\n");
                    Ok(P8aToolOutput {
                        markdown,
                        payload,
                        scanned_files: 0,
                        skipped_files: 0,
                        returned_fragments: 1,
                        coverage_partial: truncated_by_budget,
                    })
                } else {
                    let preflight = time_machine
                        .preview_checkpoint_restore_with_scope(
                            anchor,
                            &dest,
                            &restore_scope,
                            authorization.as_ref(),
                            None,
                        )
                        .map_err(|error| {
                            let redacted = redact_host_paths(&error);
                            (
                                -32603,
                                redacted,
                                Some(json!({
                                    "abort_reason": "restore_blocked_or_failed",
                                    "no_files_modified": true
                                })),
                            )
                        })?;
                    if preflight.blocked {
                        let reason = if preflight.blocking_reasons.is_empty() {
                            "restore blocked by preflight check".to_string()
                        } else {
                            redact_host_paths(&preflight.blocking_reasons.join("; "))
                        };
                        return Err((
                            -32603,
                            reason,
                            Some(json!({
                                "abort_reason": "restore_blocked_or_failed",
                                "no_files_modified": true
                            })),
                        ));
                    }
                    match time_machine.restore_checkpoint_with_scope(
                        anchor,
                        &dest,
                        &restore_scope,
                        authorization.as_ref(),
                    ) {
                        Ok(outcome) => {
                            let mut payload = json!({
                                "read_only": false,
                                "mutated": true,
                                "action": "apply",
                                "anchor_id": anchor,
                                "outcome": &outcome
                            });
                            sanitize_payload_paths(&mut payload, redact_paths);
                            let receipt_summary = json!({
                                "action": "apply",
                                "anchor_id": anchor,
                                "verified_complete": outcome.verified_complete,
                                "restored_count": outcome.verified_entries.len(),
                                "skipped_count": outcome.skipped_already_present.len(),
                                "missing_count": outcome.missing_originals.len()
                            });
                            let compact_envelope = build_budgeted_compact_envelope(
                                ctx,
                                json!({
                                    "action": "apply",
                                    "anchor_id": anchor,
                                    "verified_complete": outcome.verified_complete,
                                    "restored_count": outcome.verified_entries.len(),
                                    "skipped_count": outcome.skipped_already_present.len(),
                                    "missing_count": outcome.missing_originals.len()
                                }),
                                "verified_entries",
                                &outcome.verified_entries,
                                redact_paths,
                            );
                            let used_compact = enforce_write_response_budget(
                                ctx,
                                &mut payload,
                                compact_envelope,
                                receipt_summary,
                            )?;
                            let payload_pretty = serde_json::to_string_pretty(&payload)
                                .unwrap_or_else(|_| "{}".to_string());
                            let markdown = if used_compact {
                                "diffspan_restore: apply committed (truncated)".to_string()
                            } else {
                                format!("== diffspan_restore: apply ==\n{payload_pretty}\n")
                            };
                            Ok(P8aToolOutput {
                                markdown,
                                payload,
                                scanned_files: 0,
                                skipped_files: 0,
                                returned_fragments: 1,
                                coverage_partial: used_compact,
                            })
                        }
                        Err(error) => Err((
                            -32603,
                            redact_host_paths(&error),
                            Some(json!({
                                "abort_reason": "restore_blocked_or_failed",
                                "no_files_modified": false,
                                "mutation_state": "unknown_partial"
                            })),
                        )),
                    }
                }
            }
            _ => Err(invalid_params("Invalid params: unsupported restore action")),
        }
    }
}

fn collect_expected_revisions(params: &Value) -> Result<Vec<(String, String)>, ToolError> {
    match params.get("expected_revisions") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(map)) => {
            let mut entries = Vec::with_capacity(map.len());
            for (path, value) in map {
                validate_relative_subpath(path, "`expected_revisions`")?;
                match value {
                    Value::String(revision) => entries.push((path.clone(), revision.clone())),
                    _ => {
                        return Err(invalid_params(
                            "Invalid params: `expected_revisions` must map strings to strings",
                        ));
                    }
                }
            }
            Ok(entries)
        }
        Some(_) => Err(invalid_params(
            "Invalid params: `expected_revisions` must be an object",
        )),
    }
}

#[cfg(feature = "directory")]
fn build_restore_scope(
    scope: &str,
    prefix: Option<&str>,
    paths: &[String],
) -> Result<RestoreScope, ToolError> {
    match scope {
        "full" => Ok(RestoreScope::FullTree),
        "subtree" => {
            let Some(prefix_value) = prefix else {
                return Err(invalid_params(
                    "Invalid params: `prefix` is required when scope is subtree",
                ));
            };
            Ok(RestoreScope::Subtree {
                prefix: prefix_value.to_string(),
            })
        }
        "selected" => {
            if paths.is_empty() {
                return Err(invalid_params(
                    "Invalid params: `paths` must be non-empty when scope is selected",
                ));
            }
            Ok(RestoreScope::SelectedPaths {
                paths: paths.to_vec(),
            })
        }
        _ => Err(invalid_params(
            "Invalid params: `scope` must be one of full, subtree, selected",
        )),
    }
}

#[cfg(feature = "directory")]
fn build_restore_authorization(
    expected_revisions: &[(String, String)],
) -> Result<Option<RestoreAuthorization>, ToolError> {
    if expected_revisions.is_empty() {
        return Ok(None);
    }
    let mut authorized_overwrites: BTreeMap<String, ContentRevision> = BTreeMap::new();
    for (path, revision_id) in expected_revisions {
        let parsed: ContentRevision =
            serde_json::from_value(Value::String(revision_id.clone())).map_err(|error| {
                invalid_params(format!(
                    "Invalid params: expected_revisions[{path}] is not a valid content revision: {}",
                    redact_host_paths(&error.to_string())
                ))
            })?;
        authorized_overwrites.insert(path.clone(), parsed);
    }
    Ok(Some(RestoreAuthorization {
        overwrite_newer_edits: false,
        authorized_overwrites,
    }))
}

#[cfg(feature = "directory")]
fn sanitize_project_name(name: &str) -> String {
    let mut output = String::new();
    let mut previous_separator = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            output.push(ch.to_ascii_lowercase());
            previous_separator = false;
        } else if !previous_separator && !output.is_empty() {
            output.push('-');
            previous_separator = true;
        }
    }
    let trimmed = output.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "workspace".to_string()
    } else {
        trimmed
    }
}

#[cfg(feature = "directory")]
fn sanitize_cli_project_segment(name: &str) -> String {
    let mapped: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = mapped.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "root".to_string()
    } else {
        trimmed
    }
}

#[cfg(feature = "directory")]
fn fnv1a_64_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

#[cfg(feature = "directory")]
#[allow(dead_code)]
fn derive_project_id(canonical_root: &Path) -> String {
    let name = canonical_root
        .file_name()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_else(|| "workspace".to_string());
    let sanitized = sanitize_project_name(&name);
    let display = canonical_root.to_string_lossy();
    let hash = fnv1a_64_hex(display.as_bytes());
    format!("proj-{sanitized}-{hash}")
}

#[cfg(feature = "directory")]
#[allow(dead_code)]
fn candidate_project_ids(root_dir_name: &str, canonical_root: &Path) -> Vec<String> {
    let mut names = vec![
        sanitize_project_name(root_dir_name),
        sanitize_project_name(&root_dir_name.to_ascii_lowercase()),
    ];
    names.sort();
    names.dedup();

    let raw_display = canonical_root.to_string_lossy().to_string();
    let forward_display = raw_display.replace('\\', "/");
    let stripped = raw_display
        .strip_prefix(r"\\?\")
        .unwrap_or(&raw_display)
        .to_string();
    let stripped_forward = stripped.replace('\\', "/");
    let mut path_variants = vec![
        raw_display.clone(),
        forward_display.clone(),
        stripped,
        stripped_forward,
        format!("{raw_display}{}", std::path::MAIN_SEPARATOR),
    ];
    path_variants.sort();
    path_variants.dedup();

    let mut ids = Vec::new();
    for name in &names {
        for variant in &path_variants {
            let hash = fnv1a_64_hex(variant.as_bytes());
            ids.push(format!("proj-{name}-{hash}"));
        }
        // Case-preserving fallback name variant.
        let raw_name = root_dir_name
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        for variant in &path_variants {
            let hash = fnv1a_64_hex(variant.as_bytes());
            ids.push(format!("proj-{raw_name}-{hash}"));
        }
    }
    ids.push(derive_project_id(canonical_root));
    ids.sort();
    ids.dedup();
    ids
}

#[cfg(all(test, feature = "directory"))]
mod p8a_ledger_redaction_tests {
    use super::redact_ledger_warning;

    #[test]
    fn redact_paths_false_redacts_host_paths() {
        let out = redact_ledger_warning(
            r"write failed at C:\Users\alice\AppData\Local\Temp\savings_ledger.json",
            false,
        );
        assert!(out.contains("<HOME>"), "expected <HOME> in: {out}");
        assert!(!out.contains("alice"), "host user leaked in: {out}");
    }

    #[test]
    fn generic_absolute_paths_are_redacted_in_both_modes() {
        let input =
            "read /tmp/secret-ledger-host/state/savings_ledger.json: Is a directory (os error 21)";
        for redact_paths in [false, true] {
            let out = redact_ledger_warning(input, redact_paths);
            assert!(!out.contains("/tmp"), "path leaked: {out}");
            assert!(out.contains("<redacted>"), "path not marked: {out}");
            assert!(
                out.contains("Is a directory (os error 21)"),
                "OS error message lost: {out}"
            );
        }
    }

    #[test]
    fn ledger_paths_with_delimiters_nested_and_relative_redact_in_both_modes() {
        let cases = [
            (
                "read /tmp/private (team), data/state/savings_ledger.json: Is a directory (os error 21)",
                "Is a directory (os error 21)",
                &["/tmp", "private", "team", "data/state", "savings_ledger.json"][..],
            ),
            (
                r"read C:\Program Files (x86)\private\savings_ledger.json: Access is denied (os error 5)",
                "Access is denied (os error 5)",
                &["Program Files", "x86", "private", "savings_ledger.json"][..],
            ),
            (
                "write state[1]/team's files,archive:cache/savings_ledger.json: Permission denied (os error 13)",
                "Permission denied (os error 13)",
                &["state[1]", "team's", "archive", "cache", "savings_ledger.json"][..],
            ),
            (
                "create savings ledger directory /tmp/outer (a): read /tmp/inner [b]/savings_ledger.json: Is a directory (os error 21)",
                "Is a directory (os error 21)",
                &["/tmp/outer", "outer (a)", "/tmp/inner", "inner [b]", "savings_ledger.json"][..],
            ),
        ];
        for (input, error, leaks) in cases {
            for redact_paths in [false, true] {
                let out = redact_ledger_warning(input, redact_paths);
                assert!(
                    out.contains("<redacted>"),
                    "path not redacted (redact_paths={redact_paths}): {out}"
                );
                assert!(
                    out.contains(error),
                    "underlying error lost (redact_paths={redact_paths}): {out}"
                );
                for leak in leaks {
                    assert!(
                        !out.contains(leak),
                        "{leak} leaked (redact_paths={redact_paths}): {out}"
                    );
                }
            }
        }
    }

    #[test]
    fn redact_paths_true_folds_residual_placeholder_spans() {
        let input = concat!(
            "write failed at <HOME>\\AppData\\Local\\Temp\\",
            "secret-client-acme-9911\\My Games Style\\",
            "savings_ledger.json: access denied\n",
            "second line: <USER>/My Docs/ledger.json",
        );
        let out = redact_ledger_warning(input, true);
        assert_eq!(
            out.matches("<redacted>").count(),
            2,
            "both spans folded: {out}"
        );
        assert!(out.contains('\n'), "newline preserved: {out}");
        for needle in [
            "secret-client-acme-9911",
            "My Games",
            "savings_ledger.json",
            "My Docs",
            "ledger.json",
        ] {
            assert!(!out.contains(needle), "{needle} leaked into: {out}");
        }
    }
}
