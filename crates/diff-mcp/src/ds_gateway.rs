//! `@ds` gateway tool descriptors and dispatch for redacted context,
//! approved rehydration writes, and selective or full hunk undo.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub use crate::ds_gateway_redact::*;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ca_diff::lines::{diff_lines, split_lines, HunkKind};
use ca_diff::merge3::{merge3_text, MergeOptions};
use ca_diff::patch::{apply_patch, parse_patch};
use diff_core::ContentRevision;
use diff_plan::approval::{
    build_change_plan, issue_host_approval, ChangePlan, PlanApproval, PlanTargetEntry,
};
use diff_plan::commit::{commit_single_file, CommitConstraints};
use diff_plan::preflight::verify_preflight;
use diff_plan::reconcile::{compute_inverse_plan, InversePlanRequest};
use diff_plan::undo::execute_single_file_undo;
use serde_json::{json, Value};

/// Rule version label bound into every gateway change plan.
const RULE_VERSION: &str = "ds-gateway-v1";
/// Fixed plan/approval validity horizon (seconds since Unix epoch).
const PLAN_EXPIRES_AT_EPOCH_SECS: u64 = 4_000_000_000;
/// Monotonic sequence for default approval identifiers.
static APPROVAL_SEQ: AtomicU64 = AtomicU64::new(1);
/// Fail-closed error message when a caller attempts a self-signed approval.
const HOST_APPROVAL_REQUIRED_MESSAGE: &str =
    "Host-signed approval token required; self-signed 'approved: true' is rejected";
/// Fail-closed error message when a host approval token is invalid or already consumed.
const HOST_APPROVAL_INVALID_MESSAGE: &str =
    "Host approval token is invalid, mismatched, or already consumed";

/// The three tool names exposed by the `@ds` gateway profile.
pub const DS_GATEWAY_TOOL_NAMES: [&str; 3] = [
    "ds_redact_context",
    "write_rehydrated",
    "undo_rehydrated_hunks",
];

/// Build clean MCP tool descriptors for the three `@ds` gateway tools.
#[must_use]
pub fn ds_gateway_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "ds_redact_context",
            "description": "Build a redacted @ds context pack and bounded impact report from files inside allowed_root; raw secrets are replaced by session anchors.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "seed_path": {"type": "string"}, "changed_path": {"type": "string"}, "query": {"type": "string"},
                    "candidate_roots": {"type": "array", "items": {"type": "string"}},
                    "sensitive_secrets": {"type": "array", "items": {"type": "string"}},
                    "sensitive_entities": {"type": "array", "items": {"type": "string"}},
                    "before_text": {"type": "string"}, "after_text": {"type": "string"},
                    "max_bytes": {"type": "integer", "minimum": 0}, "budget_fragments": {"type": "integer", "minimum": 0},
                    "max_hops": {"type": "integer", "minimum": 0}, "max_fanout": {"type": "integer", "minimum": 0},
                    "max_reads": {"type": "integer", "minimum": 0}, "time_budget_ms": {"type": "integer", "minimum": 0}
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "write_rehydrated",
            "description": "Rehydrate session anchors in memory and preview or atomically commit one single-file edit under allowed_root behind explicit host approval, persisting a hunk receipt.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"}, "patch": {"type": "string"}, "content": {"type": "string"},
                    "base_content": {"type": "string"}, "approved": {"type": "boolean", "default": false},
                    "dry_run": {"type": "boolean", "default": false}, "approval_id": {"type": "string"},
                    "host_signer": {"type": "string"}, "host_approval_token": {"type": "string"}
                },
                "required": ["path"],
                "anyOf": [{"required": ["patch"]}, {"required": ["content"]}],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "undo_rehydrated_hunks",
            "description": "Preview or apply selective or full undo of committed rehydration hunks recorded in a durable receipt while preserving remaining accepted hunks.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "receipt_id": {"type": "string"},
                    "hunk_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                    "approved": {"type": "boolean", "default": false},
                    "host_approval_token": {"type": "string"}
                },
                "required": ["receipt_id", "hunk_ids"],
                "additionalProperties": false
            }
        }),
    ]
}

/// Route one `@ds` gateway tool invocation and enforce zero raw-secret leakage on the serialized output.
///
/// # Errors
///
/// Returns a JSON-RPC failure tuple when the tool name is unknown, validation fails closed,
/// the approval/preflight/commit pipeline rejects the change, or output scrubbing finds raw leaks.
pub fn dispatch_ds_tool(
    state: &mut DsGatewayState,
    canon_root: &Path,
    max_response_bytes: usize,
    name: &str,
    params: &Value,
) -> Result<Value, RpcErr> {
    let mut value = match name {
        "ds_redact_context" => {
            handle_ds_redact_context(state, canon_root, max_response_bytes, params)?
        }
        "write_rehydrated" => handle_write_rehydrated(state, canon_root, params)?,
        "undo_rehydrated_hunks" => handle_undo_rehydrated_hunks(state, canon_root, params)?,
        _ => return Err(rpc_err(-32601, format!("Method not found: `{name}`"))),
    };
    state.ensure_zero_raw_leak_value(&mut value)?;
    let serialized = serde_json::to_string(&value)
        .map_err(|error| rpc_err(-32603, format!("serialize gateway output failed: {error}")))?;
    if state
        .anchor_to_secret
        .values()
        .any(|secret| !secret.is_empty() && serialized.contains(secret.as_str()))
    {
        return Err(rpc_err(-32603, "Raw secret leak blocked by @ds gateway"));
    }
    Ok(value)
}

fn rpc_err(code: i64, message: impl Into<String>) -> RpcErr {
    (code, message.into(), None)
}

fn opt_string(params: &Value, key: &str) -> Result<Option<String>, RpcErr> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(rpc_err(
            -32602,
            format!("invalid params: `{key}` must be a string"),
        )),
    }
}

fn required_string(params: &Value, key: &str) -> Result<String, RpcErr> {
    opt_string(params, key)?
        .ok_or_else(|| rpc_err(-32602, format!("invalid params: `{key}` string required")))
}

fn bool_param(params: &Value, key: &str, default: bool) -> Result<bool, RpcErr> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(rpc_err(
            -32602,
            format!("invalid params: `{key}` must be a boolean"),
        )),
    }
}

fn string_array_required(params: &Value, key: &str) -> Result<Vec<String>, RpcErr> {
    let Some(items) = params.get(key).and_then(Value::as_array) else {
        return Err(rpc_err(
            -32602,
            format!("invalid params: `{key}` non-empty string array required"),
        ));
    };
    if items.is_empty() {
        return Err(rpc_err(
            -32602,
            format!("invalid params: `{key}` must be non-empty"),
        ));
    }
    items
        .iter()
        .map(|item| {
            item.as_str().map(str::to_string).ok_or_else(|| {
                rpc_err(
                    -32602,
                    format!("invalid params: `{key}` must contain only strings"),
                )
            })
        })
        .collect()
}

struct LiveFile {
    canon_path: PathBuf,
    rel_path: String,
    text: String,
}

fn read_live_utf8(canon_root: &Path, raw_path: &str) -> Result<LiveFile, RpcErr> {
    let canon_path = resolve_within_root(canon_root, raw_path)?;
    let meta = fs::symlink_metadata(&canon_path)
        .map_err(|error| rpc_err(-32602, format!("invalid path `{raw_path}`: {error}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(rpc_err(
            -32602,
            format!("invalid path `{raw_path}`: not a regular symlink-free file"),
        ));
    }
    let rel = canon_path
        .strip_prefix(canon_root)
        .map_err(|_| rpc_err(-32602, format!("invalid path `{raw_path}`: escapes root")))?;
    let parts: Vec<String> = rel
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return Err(rpc_err(
            -32602,
            format!("invalid path `{raw_path}`: must name a file"),
        ));
    }
    let rel_path = parts.join("/");
    let bytes = fs::read(&canon_path)
        .map_err(|error| rpc_err(-32603, format!("failed to read `{rel_path}`: {error}")))?;
    let text = String::from_utf8(bytes).map_err(|error| {
        rpc_err(
            -32602,
            format!("invalid params: `{rel_path}` is not UTF-8: {error}"),
        )
    })?;
    Ok(LiveFile {
        canon_path,
        rel_path,
        text,
    })
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn approval_params(params: &Value, label: &str) -> Result<(String, u64), RpcErr> {
    let now = now_epoch_secs();
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    let approval_id = opt_string(params, "approval_id")?
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| {
            let seq = APPROVAL_SEQ.fetch_add(1, Ordering::Relaxed);
            format!("ds_appr_{label}_{millis}_{}_{seq}", std::process::id())
        });
    Ok((approval_id, now))
}

fn rule_digest() -> ContentRevision {
    ContentRevision::of_bytes(b"ds-gateway-rehydrate-rule-v1")
}

fn scope_of(canon_root: &Path) -> String {
    let text = canon_root.to_string_lossy().into_owned();
    if text.is_empty() {
        ".".to_string()
    } else {
        text
    }
}

fn short_tag(seed: &str) -> String {
    let revision = ContentRevision::of_bytes(seed.as_bytes());
    let text = revision.0.as_str();
    text.strip_prefix("blake3:")
        .unwrap_or(text)
        .chars()
        .take(16)
        .collect()
}

fn issue_approval(
    approval_id: &str,
    plan: &ChangePlan,
    host_signer: &str,
    now: u64,
) -> Result<PlanApproval, RpcErr> {
    issue_host_approval(approval_id, plan, host_signer, now)
        .map_err(|error| rpc_err(-32603, format!("approval rejected: {error:?}")))
}

fn commit_constraints() -> CommitConstraints {
    CommitConstraints {
        cancelled: false,
        simulated_locked: false,
        available_bytes: None,
        read_only_target_check: true,
    }
}

fn committed_hunks(before_text: &str, after_text: &str) -> Vec<CommittedHunkRecord> {
    let before_lines = split_lines(before_text);
    let after_lines = split_lines(after_text);
    let mut records: Vec<CommittedHunkRecord> = Vec::new();
    for hunk in diff_lines(before_text, after_text) {
        if hunk.kind == HunkKind::Same {
            continue;
        }
        let (old_start, old_end) = (hunk.left.start as usize, hunk.left.end as usize);
        let (new_start, new_end) = (hunk.right.start as usize, hunk.right.end as usize);
        let before_slice = before_lines.get(old_start..old_end).unwrap_or(&[]);
        let after_slice = after_lines.get(new_start..new_end).unwrap_or(&[]);
        let hunk_id = format!("hunk_{:03}", records.len() + 1);
        records.push(CommittedHunkRecord {
            hunk_id,
            old_start,
            old_end,
            new_start,
            new_end,
            before_lines: before_slice
                .iter()
                .map(|line| (*line).to_string())
                .collect(),
            after_lines: after_slice.iter().map(|line| (*line).to_string()).collect(),
            reverted: false,
        });
    }
    records
}

fn build_plan(
    plan_id: &str,
    rel_path: &str,
    scope: &str,
    source_text: &str,
    target_text: &str,
) -> ChangePlan {
    let source_revision = ContentRevision::of_bytes(source_text.as_bytes());
    let target_revision = ContentRevision::of_bytes(target_text.as_bytes());
    let source_len = i64::try_from(source_text.len()).unwrap_or(i64::MAX);
    let target_len = i64::try_from(target_text.len()).unwrap_or(i64::MAX);
    let target = PlanTargetEntry {
        rel_path: rel_path.to_string(),
        expected_source_revision: source_revision,
        expected_target_revision: target_revision.clone(),
        patch_bytes_digest: target_revision,
        net_byte_delta: target_len - source_len,
    };
    build_change_plan(
        plan_id,
        scope,
        RULE_VERSION,
        rule_digest(),
        vec![target],
        Vec::new(),
        PLAN_EXPIRES_AT_EPOCH_SECS,
    )
}

#[cfg(feature = "directory")]
fn history_vault_root(state_dir: Option<&Path>, canon_root: &Path) -> PathBuf {
    state_dir
        .map(|dir| dir.join("history_vault"))
        .unwrap_or_else(|| canon_root.join(".diffspan").join("history_vault"))
}

#[cfg(feature = "directory")]
fn capture_precommit_snapshot(
    state: &DsGatewayState,
    canon_root: &Path,
    rel_path: &str,
    before_text: &str,
    plan_digest: &str,
    now: u64,
) -> Result<Option<String>, RpcErr> {
    use diff_sdk::history_store::{HistoryVault, CHUNK_SIZE_DEFAULT};
    let vault_root = history_vault_root(state.state_dir.as_deref(), canon_root);
    let vault = HistoryVault::open(&vault_root, CHUNK_SIZE_DEFAULT)
        .map_err(|e| rpc_err(-32603, format!("history vault open failed: {e}")))?;
    let random = diff_sdk::dsvault_container::generate_random_token_hex();
    let snapshot_id = format!("ds_gw_{}_{}", short_tag(plan_digest), &random[..16]);
    let point = vault
        .store_bytes_snapshot_single(&snapshot_id, now, rel_path, before_text.as_bytes(), false)
        .map_err(|e| rpc_err(-32603, format!("history snapshot failed: {e}")))?;
    let manifest_path = vault_root
        .join("manifests")
        .join(format!("{}.manifest", point.snapshot_id));
    diff_sdk::dsvault_container::restrict_owner_only_permissions(&manifest_path).map_err(|e| {
        rpc_err(
            -32603,
            format!("restrict history manifest permissions failed: {e}"),
        )
    })?;
    let mut chunk_paths = BTreeSet::new();
    for entry in &point.entries {
        for revision in &entry.chunk_ids {
            let hex = revision
                .0
                .strip_prefix("blake3:")
                .unwrap_or(revision.0.as_str());
            chunk_paths.insert(vault_root.join("chunks").join(hex));
        }
    }
    for chunk_path in chunk_paths {
        diff_sdk::dsvault_container::restrict_owner_only_permissions(&chunk_path).map_err(|e| {
            rpc_err(
                -32603,
                format!("restrict history chunk permissions failed: {e}"),
            )
        })?;
    }
    Ok(Some(snapshot_id))
}

#[cfg(not(feature = "directory"))]
fn capture_precommit_snapshot(
    state: &DsGatewayState,
    canon_root: &Path,
    rel_path: &str,
    before_text: &str,
    plan_digest: &str,
    now: u64,
) -> Result<Option<String>, RpcErr> {
    let _ = (state, canon_root, rel_path, before_text, plan_digest, now);
    Ok(None)
}

#[cfg(feature = "directory")]
fn load_history_snapshot_before_text(
    state_dir: Option<&Path>,
    canon_root: &Path,
    snapshot_id: &str,
    rel_path: &str,
    expected_before_digest: &str,
) -> Result<String, RpcErr> {
    use diff_sdk::history_store::{HistoryVault, StoredEntryKind, CHUNK_SIZE_DEFAULT};
    let vault_root = history_vault_root(state_dir, canon_root);
    let vault = HistoryVault::open(&vault_root, CHUNK_SIZE_DEFAULT)
        .map_err(|e| rpc_err(-32603, format!("history vault open failed: {e}")))?;
    let point = vault
        .load_restore_point(snapshot_id)
        .map_err(|e| rpc_err(-32603, format!("history snapshot load failed: {e}")))?;
    let entry = point
        .entries
        .iter()
        .find(|entry| {
            entry.rel_path.as_str() == rel_path && entry.kind == StoredEntryKind::RegularFile
        })
        .or_else(|| {
            point
                .entries
                .iter()
                .find(|entry| entry.kind == StoredEntryKind::RegularFile)
        })
        .ok_or_else(|| rpc_err(-32603, "history snapshot has no regular file entry"))?;
    let mut bytes = Vec::new();
    vault
        .stream_entry_chunks_to_writer(entry, &mut bytes)
        .map_err(|e| rpc_err(-32603, format!("history snapshot verify failed: {e}")))?;
    let revision = ContentRevision::of_bytes(&bytes);
    if !expected_before_digest.is_empty() && revision.0 != expected_before_digest {
        return Err(rpc_err(
            -32603,
            format!(
                "history snapshot digest {} does not match receipt before_digest {}",
                revision.0, expected_before_digest
            ),
        ));
    }
    String::from_utf8(bytes)
        .map_err(|e| rpc_err(-32603, format!("history snapshot is not UTF-8: {e}")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AnchorTemplatePart {
    Literal(String),
    Anchor(String),
}

fn parse_anchor_template(line: &str) -> Vec<AnchorTemplatePart> {
    let mut parts = Vec::new();
    let mut rest = line;
    let mut literal = String::new();
    while let Some(start) = rest.find("<<DS:") {
        literal.push_str(&rest[..start]);
        let after = &rest[start..];
        let Some(end) = after.find(">>") else {
            literal.push_str(after);
            rest = "";
            break;
        };
        let token = &after[..end + 2];
        if crate::ds_gateway_redact::is_ds_anchor_token(token) {
            if !literal.is_empty() {
                parts.push(AnchorTemplatePart::Literal(std::mem::take(&mut literal)));
            }
            parts.push(AnchorTemplatePart::Anchor(token.to_string()));
            rest = &after[end + 2..];
        } else {
            literal.push_str(token);
            rest = &after[end + 2..];
        }
    }
    literal.push_str(rest);
    if !literal.is_empty() {
        parts.push(AnchorTemplatePart::Literal(literal));
    }
    parts
}

fn match_template_parts(
    parts: &[AnchorTemplatePart],
    part_index: usize,
    raw: &str,
    pos: usize,
    captures: &mut BTreeMap<String, String>,
    matches: &mut BTreeSet<BTreeMap<String, String>>,
) {
    if matches.len() > 1 {
        return;
    }
    if part_index >= parts.len() {
        if pos == raw.len() {
            matches.insert(captures.clone());
        }
        return;
    }
    if pos > raw.len() || !raw.is_char_boundary(pos) {
        return;
    }
    match &parts[part_index] {
        AnchorTemplatePart::Literal(literal) => {
            if raw[pos..].starts_with(literal.as_str()) {
                match_template_parts(
                    parts,
                    part_index + 1,
                    raw,
                    pos + literal.len(),
                    captures,
                    matches,
                );
            }
        }
        AnchorTemplatePart::Anchor(anchor) => {
            let body_end = raw[pos..]
                .find(['\n', '\r'])
                .map(|offset| pos + offset)
                .unwrap_or(raw.len());
            if pos >= body_end {
                return;
            }
            for end in (pos + 1..=body_end).filter(|&index| raw.is_char_boundary(index)) {
                let captured = &raw[pos..end];
                if let Some(existing) = captures.get(anchor) {
                    if existing != captured {
                        continue;
                    }
                    match_template_parts(parts, part_index + 1, raw, end, captures, matches);
                } else {
                    captures.insert(anchor.clone(), captured.to_string());
                    match_template_parts(parts, part_index + 1, raw, end, captures, matches);
                    captures.remove(anchor);
                }
                if matches.len() > 1 {
                    return;
                }
            }
        }
    }
}

fn match_anchor_line_unique(template: &str, raw_line: &str) -> Option<BTreeMap<String, String>> {
    let parts = parse_anchor_template(template);
    if !parts
        .iter()
        .any(|part| matches!(part, AnchorTemplatePart::Anchor(_)))
    {
        return None;
    }
    let mut matches = BTreeSet::new();
    let mut captures = BTreeMap::new();
    match_template_parts(&parts, 0, raw_line, 0, &mut captures, &mut matches);
    if matches.len() == 1 {
        matches.into_iter().next()
    } else {
        None
    }
}

fn recover_anchors_from_templates(
    state: &mut DsGatewayState,
    anchored_text: &str,
    raw_text: &str,
    require_line_alignment: bool,
    label: &str,
) -> Result<(), RpcErr> {
    let anchored_lines = split_lines(anchored_text);
    let raw_lines = split_lines(raw_text);
    let aligned = anchored_lines.len() == raw_lines.len();
    if require_line_alignment && !aligned {
        return Err(rpc_err(
            -32603,
            format!("cannot align redacted {label} with verified snapshot: line count mismatch"),
        ));
    }
    for (index, anchored_line) in anchored_lines.iter().enumerate() {
        if !parse_anchor_template(anchored_line)
            .iter()
            .any(|part| matches!(part, AnchorTemplatePart::Anchor(_)))
        {
            continue;
        }
        if aligned {
            if let Some(map) = match_anchor_line_unique(anchored_line, raw_lines[index]) {
                for (anchor, raw) in map {
                    state.learn_anchor(&anchor, &raw)?;
                }
                continue;
            }
            if require_line_alignment {
                return Err(rpc_err(
                    -32603,
                    format!(
                        "cannot recover anchors from redacted {label} line {}",
                        index + 1
                    ),
                ));
            }
        }
        let mut candidates = BTreeSet::new();
        for raw_line in &raw_lines {
            if let Some(map) = match_anchor_line_unique(anchored_line, raw_line) {
                if !map.is_empty() {
                    candidates.insert(map);
                }
            }
        }
        if candidates.len() == 1 {
            if let Some(map) = candidates.into_iter().next() {
                for (anchor, raw) in map {
                    state.learn_anchor(&anchor, &raw)?;
                }
            }
        }
    }
    Ok(())
}

fn handle_write_rehydrated(
    state: &mut DsGatewayState,
    canon_root: &Path,
    params: &Value,
) -> Result<Value, RpcErr> {
    let raw_path = required_string(params, "path")?;
    let live = read_live_utf8(canon_root, &raw_path)?;
    let before_text = live.text;
    let patch = opt_string(params, "patch")?;
    let content = opt_string(params, "content")?;
    let base_content = opt_string(params, "base_content")?;
    if base_content.is_some() && content.is_none() {
        return Err(rpc_err(
            -32602,
            "invalid params: `base_content` requires `content`",
        ));
    }
    let after_text = match (patch, content) {
        (Some(patch_text), None) => {
            let rehydrated_patch = state.rehydrate_text(&patch_text)?;
            let parsed = parse_patch(&rehydrated_patch)
                .map_err(|error| rpc_err(-32602, format!("invalid patch: {error}")))?;
            if parsed.files.len() != 1 {
                return Err(rpc_err(
                    -32602,
                    format!(
                        "invalid patch: expected 1 file section, got {}",
                        parsed.files.len()
                    ),
                ));
            }
            let applied = apply_patch(&before_text, &parsed.files[0]);
            if !applied.rejected.is_empty() {
                return Err(rpc_err(
                    -32602,
                    format!("patch rejected hunk(s): {:?}", applied.rejected),
                ));
            }
            applied.text
        }
        (None, Some(content_text)) => {
            let rehydrated_content = state.rehydrate_text(&content_text)?;
            match base_content {
                Some(base_text) => {
                    let rehydrated_base = state.rehydrate_text(&base_text)?;
                    let merged = merge3_text(
                        &rehydrated_content,
                        &rehydrated_base,
                        &before_text,
                        &MergeOptions::default(),
                    );
                    if merged.conflicts > 0 {
                        return Err(rpc_err(
                            -32602,
                            format!("content merge conflicts: {}", merged.conflicts),
                        ));
                    }
                    merged.output.concat()
                }
                None => rehydrated_content,
            }
        }
        (Some(_), Some(_)) => {
            return Err(rpc_err(
                -32602,
                "invalid params: provide either `patch` or `content`, not both",
            ))
        }
        (None, None) => {
            return Err(rpc_err(
                -32602,
                "invalid params: either `patch` or `content` is required",
            ))
        }
    };
    let approved = bool_param(params, "approved", false)?;
    let dry_run = bool_param(params, "dry_run", false)?;
    let host_approval_token =
        opt_string(params, "host_approval_token")?.filter(|token| !token.is_empty());
    let hunks = committed_hunks(&before_text, &after_text);
    let hunk_ids: Vec<String> = hunks.iter().map(|hunk| hunk.hunk_id.clone()).collect();
    let scope = scope_of(canon_root);
    let before_revision = ContentRevision::of_bytes(before_text.as_bytes());
    let after_revision = ContentRevision::of_bytes(after_text.as_bytes());
    let plan_id = format!(
        "ds_plan_{}",
        short_tag(&format!(
            "{}\n{}\n{}",
            live.rel_path.as_str(),
            before_revision.0,
            after_revision.0
        ))
    );
    let plan = build_plan(
        &plan_id,
        live.rel_path.as_str(),
        &scope,
        &before_text,
        &after_text,
    );
    if dry_run || (!approved && host_approval_token.is_none()) {
        return Ok(json!({
            "committed": false, "requires_approval": true, "plan_id": plan.plan_id,
            "plan_digest": plan.plan_digest.0, "hunks_count": hunks.len(), "hunk_ids": hunk_ids,
        }));
    }
    let token =
        host_approval_token.ok_or_else(|| rpc_err(-32603, HOST_APPROVAL_REQUIRED_MESSAGE))?;
    let host_signer = state
        .consume_host_approval(&token, &plan.plan_digest.0)
        .ok_or_else(|| rpc_err(-32603, HOST_APPROVAL_INVALID_MESSAGE))?;
    let (approval_id, now) = approval_params(params, "write")?;
    let approval = issue_approval(&approval_id, &plan, &host_signer, now)?;
    let preflight = verify_preflight(canon_root, &plan, &approval, &scope, &rule_digest(), now);
    if !preflight.ready_to_commit {
        return Err(rpc_err(
            -32603,
            format!("preflight rejected: {:?}", preflight.rejection),
        ));
    }
    let history_snapshot_id = capture_precommit_snapshot(
        state,
        canon_root,
        &live.rel_path,
        &before_text,
        &plan.plan_digest.0,
        now,
    )?;
    let report = commit_single_file(
        canon_root,
        &plan,
        &approval,
        &scope,
        &rule_digest(),
        now,
        after_text.as_bytes(),
        &commit_constraints(),
    );
    if !(report.committed && report.verified) {
        return Err(rpc_err(
            -32603,
            format!("commit failed: {:?}", report.rejection),
        ));
    }
    let receipt_id = state.next_receipt_id();
    let redacted_before = state.redact_text(&before_text, &[], &[]);
    let redacted_after = state.redact_text(&after_text, &[], &[]);
    let mut redacted_hunks: Vec<CommittedHunkRecord> = Vec::with_capacity(hunks.len());
    for hunk in &hunks {
        let mut before_lines = Vec::with_capacity(hunk.before_lines.len());
        for line in &hunk.before_lines {
            before_lines.push(state.redact_text(line, &[], &[]));
        }
        let mut after_lines = Vec::with_capacity(hunk.after_lines.len());
        for line in &hunk.after_lines {
            after_lines.push(state.redact_text(line, &[], &[]));
        }
        redacted_hunks.push(CommittedHunkRecord {
            hunk_id: hunk.hunk_id.clone(),
            old_start: hunk.old_start,
            old_end: hunk.old_end,
            new_start: hunk.new_start,
            new_end: hunk.new_end,
            before_lines,
            after_lines,
            reverted: hunk.reverted,
        });
    }
    let before_digest = ContentRevision::of_bytes(before_text.as_bytes()).0;
    let after_digest = ContentRevision::of_bytes(after_text.as_bytes()).0;
    state.receipts.insert(
        receipt_id.clone(),
        WriteRehydratedReceipt {
            receipt_id: receipt_id.clone(),
            rel_path: live.rel_path.clone(),
            plan_id: plan.plan_id.clone(),
            plan_digest: plan.plan_digest.0.clone(),
            before_text: redacted_before,
            after_text: redacted_after.clone(),
            current_text: redacted_after,
            hunks: redacted_hunks,
            committed: true,
            before_digest: before_digest.clone(),
            after_digest: after_digest.clone(),
            current_digest: after_digest,
            history_snapshot_id: history_snapshot_id.clone(),
        },
    );
    state.persist_receipts_in_place()?;
    Ok(json!({
        "receipt_id": receipt_id, "approval_id": approval_id,
        "path": live.rel_path, "committed": true,
        "plan_digest": plan.plan_digest.0, "hunk_ids": hunk_ids,
        "history_snapshot_id": history_snapshot_id,
    }))
}

fn handle_undo_rehydrated_hunks(
    state: &mut DsGatewayState,
    canon_root: &Path,
    params: &Value,
) -> Result<Value, RpcErr> {
    let receipt_id = required_string(params, "receipt_id")?;
    let raw_hunk_ids = string_array_required(params, "hunk_ids")?;
    let approved = bool_param(params, "approved", false)?;
    let host_approval_token =
        opt_string(params, "host_approval_token")?.filter(|token| !token.is_empty());
    let mut selected = BTreeSet::new();
    let mut requested = Vec::new();
    for hunk_id in raw_hunk_ids {
        if selected.insert(hunk_id.clone()) {
            requested.push(hunk_id);
        }
    }
    let (
        rel_path,
        before_text_anchored,
        current_text_anchored,
        before_digest,
        current_digest,
        history_snapshot_id,
        desired_from_base_anchored,
        preserved_hunk_ids,
        all_hunks_reverted,
    ) = {
        let receipt = state
            .receipts
            .get(&receipt_id)
            .ok_or_else(|| rpc_err(-32602, format!("unknown receipt_id `{receipt_id}`")))?;
        for hunk_id in &requested {
            match receipt.hunks.iter().find(|hunk| &hunk.hunk_id == hunk_id) {
                Some(hunk) if !hunk.reverted => {}
                Some(_) => {
                    return Err(rpc_err(
                        -32602,
                        format!("hunk `{hunk_id}` is already reverted"),
                    ))
                }
                None => return Err(rpc_err(-32602, format!("unknown hunk_id `{hunk_id}`"))),
            }
        }
        let before_lines = split_lines(&receipt.before_text);
        let mut previous_end = 0usize;
        for hunk in &receipt.hunks {
            if hunk.old_start > hunk.old_end
                || hunk.old_end > before_lines.len()
                || hunk.old_start < previous_end
            {
                return Err(rpc_err(-32603, "corrupt receipt: invalid hunk line ranges"));
            }
            previous_end = hunk.old_end;
        }
        let mut desired = String::new();
        let mut cursor = 0usize;
        for hunk in &receipt.hunks {
            if hunk.reverted || selected.contains(&hunk.hunk_id) {
                continue;
            }
            for line in &before_lines[cursor..hunk.old_start] {
                desired.push_str(line);
            }
            for line in &hunk.after_lines {
                desired.push_str(line);
            }
            cursor = hunk.old_end;
        }
        for line in &before_lines[cursor..] {
            desired.push_str(line);
        }
        let preserved = receipt
            .hunks
            .iter()
            .filter(|hunk| !hunk.reverted && !selected.contains(&hunk.hunk_id))
            .map(|hunk| hunk.hunk_id.clone())
            .collect::<Vec<_>>();
        let all_reverted = receipt
            .hunks
            .iter()
            .all(|hunk| hunk.reverted || selected.contains(&hunk.hunk_id));
        (
            receipt.rel_path.clone(),
            receipt.before_text.clone(),
            receipt.current_text.clone(),
            receipt.before_digest.clone(),
            receipt.current_digest.clone(),
            receipt.history_snapshot_id.clone(),
            desired,
            preserved,
            all_reverted,
        )
    };
    let live = read_live_utf8(canon_root, &rel_path)?;
    #[cfg(feature = "directory")]
    {
        if let Some(snapshot_id) = history_snapshot_id.as_deref() {
            let snapshot_before = load_history_snapshot_before_text(
                state.state_dir.as_deref(),
                canon_root,
                snapshot_id,
                &rel_path,
                &before_digest,
            )?;
            recover_anchors_from_templates(
                state,
                &before_text_anchored,
                &snapshot_before,
                true,
                "before_text",
            )?;
        }
    }
    #[cfg(not(feature = "directory"))]
    {
        let _ = &history_snapshot_id;
    }
    recover_anchors_from_templates(
        state,
        &current_text_anchored,
        &live.text,
        false,
        "current_text",
    )?;
    let before_text = state.rehydrate_text(&before_text_anchored)?;
    if !before_digest.is_empty()
        && ContentRevision::of_bytes(before_text.as_bytes()).0 != before_digest
    {
        return Err(rpc_err(
            -32603,
            "reconstructed before_text does not match receipt before_digest",
        ));
    }
    let current_text = state.rehydrate_text(&current_text_anchored)?;
    if !current_digest.is_empty()
        && ContentRevision::of_bytes(current_text.as_bytes()).0 != current_digest
    {
        return Err(rpc_err(
            -32603,
            "reconstructed current_text does not match receipt current_digest",
        ));
    }
    let desired_from_base = state.rehydrate_text(&desired_from_base_anchored)?;
    let merge = merge3_text(
        &desired_from_base,
        &current_text,
        &live.text,
        &MergeOptions::default(),
    );
    if merge.conflicts > 0 {
        return Err(rpc_err(
            -32602,
            format!("undo merge conflicts: {}", merge.conflicts),
        ));
    }
    let merged_text = merge.output.concat();
    let scope = scope_of(canon_root);
    let live_revision = ContentRevision::of_bytes(live.text.as_bytes());
    let before_revision = ContentRevision::of_bytes(before_text.as_bytes());
    let use_inverse = all_hunks_reverted && merged_text == before_text;
    let undo_plan: ChangePlan = if use_inverse {
        let inverse_id = format!(
            "ds_undo_{}_{}",
            receipt_id,
            short_tag(&format!("{}\n{}", live_revision.0, before_revision.0))
        );
        let request = InversePlanRequest {
            inverse_plan_id: inverse_id,
            original_plan_id: format!("{receipt_id}_original"),
            original_approval_id: format!("{receipt_id}_original_approval"),
            attempted_reuse_prior_approval: false,
            target_scope: scope.clone(),
            rel_path: rel_path.clone(),
            expected_committed_after_rev: live_revision.clone(),
            live_target_path: live.canon_path.clone(),
            target_locked: false,
            before_image_bytes: Some(before_text.as_bytes().to_vec()),
            expected_before_rev: before_revision.clone(),
            rule_version: RULE_VERSION.to_string(),
            rule_digest: rule_digest(),
            expires_at_epoch_secs: PLAN_EXPIRES_AT_EPOCH_SECS,
        };
        let outcome = compute_inverse_plan(&request);
        if !outcome.reversible {
            return Err(rpc_err(
                -32603,
                format!("inverse undo plan rejected: {:?}", outcome.rejection),
            ));
        }
        outcome.inverse_plan.ok_or_else(|| {
            rpc_err(
                -32603,
                "inverse undo plan missing despite reversible outcome",
            )
        })?
    } else {
        let plan_id = format!(
            "ds_undo_plan_{}_{}",
            receipt_id,
            short_tag(&format!("{}\n{}", live.text.as_str(), merged_text.as_str()))
        );
        build_plan(&plan_id, &rel_path, &scope, &live.text, &merged_text)
    };
    let plan_digest = undo_plan.plan_digest.0.clone();
    if !approved && host_approval_token.is_none() {
        return Ok(json!({
            "receipt_id": receipt_id, "path": rel_path, "committed": false,
            "requires_approval": true, "plan_digest": plan_digest,
            "would_revert": requested, "would_preserve": preserved_hunk_ids,
        }));
    }
    let token =
        host_approval_token.ok_or_else(|| rpc_err(-32603, HOST_APPROVAL_REQUIRED_MESSAGE))?;
    let host_signer = state
        .consume_host_approval(&token, &plan_digest)
        .ok_or_else(|| rpc_err(-32603, HOST_APPROVAL_INVALID_MESSAGE))?;
    let (approval_id, now) = approval_params(params, &receipt_id)?;
    let constraints = commit_constraints();
    if use_inverse {
        let approval = issue_approval(&approval_id, &undo_plan, &host_signer, now)?;
        let undo_report = execute_single_file_undo(
            canon_root,
            &undo_plan,
            &approval,
            &scope,
            &rule_digest(),
            now,
            before_text.as_bytes(),
            &constraints,
            false,
        );
        if !undo_report.restored {
            return Err(rpc_err(
                -32603,
                format!(
                    "undo failed: {}",
                    undo_report
                        .rejection
                        .unwrap_or_else(|| "not restored".to_string())
                ),
            ));
        }
    } else {
        let approval = issue_approval(&approval_id, &undo_plan, &host_signer, now)?;
        let preflight = verify_preflight(
            canon_root,
            &undo_plan,
            &approval,
            &scope,
            &rule_digest(),
            now,
        );
        if !preflight.ready_to_commit {
            return Err(rpc_err(
                -32603,
                format!("preflight rejected: {:?}", preflight.rejection),
            ));
        }
        let report = commit_single_file(
            canon_root,
            &undo_plan,
            &approval,
            &scope,
            &rule_digest(),
            now,
            merged_text.as_bytes(),
            &constraints,
        );
        if !(report.committed && report.verified) {
            return Err(rpc_err(
                -32603,
                format!("undo commit failed: {:?}", report.rejection),
            ));
        }
    }
    let redacted_current = state.redact_text(&merged_text, &[], &[]);
    {
        let receipt = state.receipts.get_mut(&receipt_id).ok_or_else(|| {
            rpc_err(
                -32603,
                format!("receipt `{receipt_id}` vanished during undo"),
            )
        })?;
        for hunk in &mut receipt.hunks {
            if selected.contains(&hunk.hunk_id) {
                hunk.reverted = true;
            }
        }
        receipt.current_text = redacted_current;
        receipt.current_digest = ContentRevision::of_bytes(merged_text.as_bytes()).0;
    }
    state.persist_receipts_in_place()?;
    Ok(json!({
        "receipt_id": receipt_id, "path": rel_path, "committed": true,
        "plan_digest": plan_digest,
        "approval_id": approval_id,
        "reverted_hunk_ids": requested, "preserved_hunk_ids": preserved_hunk_ids,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_approval_token_is_single_use_and_plan_bound() {
        let mut state = DsGatewayState::default();
        let token = state.issue_host_approval("plan-a", "host-1");
        assert_eq!(token.len(), 64);
        assert_eq!(state.consume_host_approval(&token, "plan-b"), None);
        assert_eq!(
            state.consume_host_approval(&token, "plan-a"),
            None,
            "a mismatched plan still consumes the token exactly once"
        );
        let token = state.issue_host_approval("plan-a", "host-1");
        assert_eq!(
            state.consume_host_approval(&token, "plan-a"),
            Some("host-1".to_string())
        );
        assert_eq!(state.consume_host_approval(&token, "plan-a"), None);
    }

    #[test]
    fn anchor_template_alignment_recovers_raw_values_after_reload() {
        let mut state = DsGatewayState::default();
        let anchored = "API_KEY=\"<<DS:SECRET_001>>\"\nowner=<<DS:ENTITY_001>>\n";
        let raw = "API_KEY=\"sk_live_alpha_998877\"\nowner=AcmeInternalProject\n";
        recover_anchors_from_templates(&mut state, anchored, raw, true, "before_text").unwrap();
        assert_eq!(
            state
                .anchor_to_secret
                .get("<<DS:SECRET_001>>")
                .map(String::as_str),
            Some("sk_live_alpha_998877")
        );
        assert_eq!(
            state
                .anchor_to_secret
                .get("<<DS:ENTITY_001>>")
                .map(String::as_str),
            Some("AcmeInternalProject")
        );
        assert_eq!(state.next_secret_seq, 1);
        assert_eq!(state.next_entity_seq, 1);
        assert_eq!(state.rehydrate_text(anchored).unwrap(), raw);
    }
}
