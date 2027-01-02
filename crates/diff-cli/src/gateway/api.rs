//! Localhost gateway HTTP API routing and handlers for DiffSpan.
//!
//! Every request is subject to host validation. Authenticated API routes
//! additionally enforce origin checks and token authentication before any
//! workspace state is touched. All error bodies are redacted through the
//! security context so host paths never leak to clients.

use std::fs;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use diff_mcp::canvas_session::{
    commit_annotations_up_to, load_annotations, load_scene, load_session, validate_session_id,
    write_annotations, CanvasAnnotationV1, ANNOTATION_SCHEMA_VERSION,
};
use diff_sdk::agent_context_guard::{LiveFileGuardOptions, StaleRevisionPolicy};
use diff_sdk::outbound_leak_gate::{
    export_sanitized_ooxml_file_guarded_checked, is_sanitized_export_path, scan_outbound_path,
    OoxmlSanitizeOptions, OutboundGateOptions,
};
use diff_sdk::{
    compare, BytesVerdict, ChangeKind, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    CompareResponse, ContentRevision, CoverageState, ResponseStatus, SdkRequest, SemanticVerdict,
    SourceInput,
};
use serde_json::{json, Value};

use super::http::{HttpRequest, HttpResponse};
use super::security::{
    is_symlink_or_reparse, now_unix_ms, now_unix_secs, strip_verbatim_prefix,
    validate_safe_rel_path, ConfirmError, PathGuardError, SecurityContext, SESSION_COOKIE_NAME,
};
use super::writeback::{self, WritebackEditSpec};

#[cfg(feature = "directory")]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "directory")]
use std::path::PathBuf;

#[cfg(feature = "directory")]
use super::security::is_sensitive_rel_path;
#[cfg(feature = "directory")]
use diff_sdk::desktop_organizer_flows::{
    DesktopSpaceConfig, DesktopSpaceError, DesktopSpaceFlow, QuarantinePlan,
};
#[cfg(feature = "directory")]
use diff_sdk::space_dups::{
    discover_exact_duplicates_streaming, scan_real_directory_for_workspace,
    DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
};
#[cfg(feature = "directory")]
use diff_sdk::storage_scan::{scan_storage_readonly, StorageScanConfig};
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

macro_rules! tri {
    ($expr:expr) => {
        match $expr {
            Ok(value) => value,
            Err(response) => return response,
        }
    };
}

macro_rules! tri_path {
    ($expr:expr, $sec:expr) => {
        match $expr {
            Ok(value) => value,
            Err(err) => return path_error($sec, &err),
        }
    };
}

macro_rules! tri_confirm {
    ($expr:expr, $sec:expr) => {
        match $expr {
            Ok(value) => value,
            Err(err) => return confirm_error($sec, &err),
        }
    };
}

macro_rules! tri_wb {
    ($expr:expr, $sec:expr) => {
        tri_wb!($expr, $sec, true)
    };
    ($expr:expr, $sec:expr, $no_files_modified:expr) => {
        match $expr {
            Ok(value) => value,
            Err((status, code, message)) => {
                return redacted_error(
                    $sec,
                    status,
                    code,
                    &friendly_writeback_message(code, &message),
                    $no_files_modified,
                );
            }
        }
    };
}

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Handles a single localhost gateway HTTP request.
///
/// Host validation runs first for every request. Public/bootstrap routes are
/// served without API authentication; every other `/api/*` route requires a
/// valid origin/fetch-site combination and a valid API token before routing.
pub fn handle_request(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    if let Err((status, code, message)) = sec.validate_host_header(&req.headers) {
        return HttpResponse::error_json(status, code, message, Some(true));
    }

    match req.path.as_str() {
        "/review" => return handle_review_entry(sec, req),
        "/api/health" => return handle_health(sec, req),
        _ => {}
    }

    if !req.path.starts_with("/api/") {
        return not_found(sec);
    }

    if let Err((status, code, message)) = sec.validate_origin_and_fetch_site(&req.headers) {
        return HttpResponse::error_json(status, code, message, Some(true));
    }
    if let Err((status, code, message)) = sec.validate_api_auth(&req.method, &req.headers) {
        return HttpResponse::error_json(status, code, message, Some(true));
    }

    handle_api(sec, req)
}

fn handle_health(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    if req.method != "GET" {
        return method_not_allowed(sec);
    }
    HttpResponse::ok_json(&json!({"ok": true, "service": "diffspan-gateway"}))
}

fn session_expired(sec: &SecurityContext) -> bool {
    sec.session_expires_at_unix_secs != 0 && sec.session_expires_at_unix_secs <= now_unix_secs()
}

fn handle_review_entry(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    if req.method != "GET" {
        return method_not_allowed(sec);
    }
    if let Err((status, code, message)) = sec.validate_origin_and_fetch_site(&req.headers) {
        return HttpResponse::error_json(status, code, message, Some(true));
    }
    let ticket = match req.query.get("ticket") {
        Some(value) if !value.is_empty() => value.as_str(),
        _ => {
            return redacted_error(
                sec,
                403,
                "invalid_or_used_ticket",
                "审阅链接凭证无效、已过期或已被使用，请重新签发审阅链接。",
                true,
            )
        }
    };
    let session_id = match sec.review_tickets.consume(ticket) {
        Some(id) => id,
        None => {
            return redacted_error(
                sec,
                403,
                "invalid_or_used_ticket",
                "审阅链接凭证无效、已过期或已被使用，请重新签发审阅链接。",
                true,
            )
        }
    };
    if session_expired(sec) {
        return redacted_error(
            sec,
            401,
            "session_expired",
            "当前审阅会话已过期，请重新发起审阅。",
            true,
        );
    }
    if validate_session_id(&session_id).is_err() {
        return redacted_error(
            sec,
            403,
            "invalid_or_used_ticket",
            "审阅链接凭证无效、已过期或已被使用，请重新签发审阅链接。",
            true,
        );
    }
    let token = sec.session_token.as_str();
    let cookie = format!("{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/");
    let location = format!("/#/review/{session_id}");
    HttpResponse::redirect_303(&location, Some(cookie))
}

fn handle_api(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let method = req.method.as_str();
    match req.path.as_str() {
        "/api/session/bootstrap" => {
            if method != "GET" {
                return method_not_allowed(sec);
            }
            handle_bootstrap(sec)
        }
        "/api/session/shutdown" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            HttpResponse::ok_json(&json!({
                "ok": true,
                "shutting_down": true,
                "no_files_modified": true,
            }))
        }
        "/api/workspace/summary" => {
            if method != "GET" {
                return method_not_allowed(sec);
            }
            handle_workspace_summary(sec)
        }
        "/api/review/compare" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_review_compare(sec, req)
        }
        "/api/review/sessions" => {
            if method != "GET" {
                return method_not_allowed(sec);
            }
            handle_review_sessions(sec)
        }
        "/api/review/session" => {
            if method != "GET" {
                return method_not_allowed(sec);
            }
            handle_review_session(sec, req)
        }
        "/api/review/annotations" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_review_annotations(sec, req)
        }
        "/api/review/writeback/preview" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_writeback_preview(sec, req)
        }
        "/api/review/writeback/apply" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_writeback_apply(sec, req)
        }
        "/api/review/ticket" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_review_ticket(sec, req)
        }
        "/api/outbound/scan" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_outbound_scan(sec, req)
        }
        "/api/outbound/sanitize/preview" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_sanitize_preview(sec, req)
        }
        "/api/outbound/sanitize/apply" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_sanitize_apply(sec, req)
        }
        "/api/search/query" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_search_query(sec, req)
        }
        "/api/timemachine/anchors" => {
            if method != "GET" {
                return method_not_allowed(sec);
            }
            handle_timemachine_anchors(sec, req)
        }
        "/api/timemachine/preview" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_timemachine_preview(sec, req)
        }
        "/api/timemachine/restore" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_timemachine_restore(sec, req)
        }
        "/api/storage/scan" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_storage_scan(sec, req)
        }
        "/api/storage/dup" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_storage_dup(sec, req)
        }
        "/api/quarantine/list" => {
            if method != "GET" {
                return method_not_allowed(sec);
            }
            handle_quarantine_list(sec, req)
        }
        "/api/quarantine/preview" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_quarantine_preview(sec, req)
        }
        "/api/quarantine/stage" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_quarantine_stage(sec, req)
        }
        "/api/quarantine/restore" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_quarantine_restore(sec, req)
        }
        "/api/quarantine/purge" => {
            if method != "POST" {
                return method_not_allowed(sec);
            }
            handle_quarantine_purge(sec, req)
        }
        _ => not_found(sec),
    }
}

fn workspace_list(sec: &SecurityContext) -> Vec<Value> {
    sec.root_labels
        .iter()
        .enumerate()
        .map(|(index, label)| json!({"index": index, "label": sec.redact_error(label)}))
        .collect()
}

fn handle_bootstrap(sec: &SecurityContext) -> HttpResponse {
    let workspaces = workspace_list(sec);
    let views: &[&str] = if cfg!(feature = "directory") {
        &[
            "review",
            "outbound",
            "search_timemachine",
            "storage_quarantine",
        ]
    } else {
        &["review", "outbound"]
    };
    HttpResponse::ok_json(&json!({
        "ok": true,
        "session_token": sec.session_token,
        "views": views,
        "workspaces": workspaces,
        "directory_enabled": cfg!(feature = "directory"),
        "has_state_dir": sec.state_dir.is_some(),
    }))
}

fn handle_workspace_summary(sec: &SecurityContext) -> HttpResponse {
    let workspaces = workspace_list(sec);
    HttpResponse::ok_json(&json!({
        "ok": true,
        "workspaces": workspaces,
        "directory_enabled": cfg!(feature = "directory"),
        "has_state_dir": sec.state_dir.is_some(),
        "views": {
            "review": true,
            "outbound": true,
            "search_timemachine": cfg!(feature = "directory"),
            "storage_quarantine": cfg!(feature = "directory"),
        },
    }))
}

fn handle_review_compare(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let left_rel = tri!(parse_req_str(sec, &body, "left_rel"));
    let right_rel = tri!(parse_req_str(sec, &body, "right_rel"));
    let mode_raw = tri!(parse_opt_str(sec, &body, "mode"));
    let format = tri!(parse_opt_str(sec, &body, "format"));
    let mode = tri!(parse_compare_mode(sec, mode_raw.as_deref()));
    let requested_semantic = matches!(&mode, CompareMode::Semantic);
    let include_raw_compare =
        tri!(parse_opt_bool(sec, &body, "include_raw_compare")).unwrap_or(false);

    let (_, left_canon, left_clean) =
        tri_path!(sec.confine_existing_file(root_index, &left_rel), sec);
    let (_, right_canon, right_clean) =
        tri_path!(sec.confine_existing_file(root_index, &right_rel), sec);

    let (left_revision, _) = tri!(hash_file_bounded(
        sec,
        &left_canon,
        MAX_HASH_FILE_BYTES,
        "256 MiB"
    ));
    let (right_revision, _) = tri!(hash_file_bounded(
        sec,
        &right_canon,
        MAX_HASH_FILE_BYTES,
        "256 MiB"
    ));

    let sdk_request = SdkRequest {
        format,
        request: CompareRequest::new(
            next_request_id(),
            right_clean.clone(),
            mode,
            SourceInput::new(left_clean.clone()),
            SourceInput::new(right_clean.clone()),
        ),
        input: CompareInput::Files {
            left_path: left_canon.to_string_lossy().into_owned(),
            right_path: right_canon.to_string_lossy().into_owned(),
        },
    };
    let response = compare(&sdk_request);
    let compare_val = if include_raw_compare {
        let mut value = match serde_json::to_value(&response) {
            Ok(value) => value,
            Err(_) => {
                return redacted_error(
                    sec,
                    500,
                    "serialize_failed",
                    "对比结果序列化失败，请稍后重试。",
                    true,
                );
            }
        };
        sec.redact_json_value(&mut value);
        Some(value)
    } else {
        None
    };

    let (mut readable_changes, truncated) =
        build_readable_changes(&left_canon, &right_canon, &response);
    for item in &mut readable_changes {
        sec.redact_json_value(item);
    }

    let (verdict, verdict_label) = match &response.outcome {
        CompareOutcome::Error { .. } => ("error", "对比失败"),
        CompareOutcome::Pair { result } => {
            let bytes_different = matches!(&result.bytes.verdict, BytesVerdict::Different);
            let semantic_different = matches!(&result.semantic.verdict, SemanticVerdict::Different);
            if bytes_different || semantic_different || !readable_changes.is_empty() {
                ("different", "发现差异")
            } else if !matches!(&result.coverage.state, CoverageState::Complete)
                || !matches!(&response.status, ResponseStatus::Completed)
            {
                ("incomplete", "覆盖不完整")
            } else if matches!(&result.bytes.verdict, BytesVerdict::Same)
                || matches!(&result.semantic.verdict, SemanticVerdict::Equivalent)
            {
                ("same", "内容一致")
            } else {
                ("incomplete", "覆盖不完整")
            }
        }
        _ => ("incomplete", "覆盖不完整"),
    };

    let semantic_applicable = requested_semantic
        && (match &response.outcome {
            CompareOutcome::Pair { result } => {
                result.semantic_adapter_invoked
                    && matches!(&result.semantic.coverage, CoverageState::Complete)
                    && result.fallback_reason.is_none()
            }
            _ => false,
        });

    let coverage_incomplete = match &response.outcome {
        CompareOutcome::Pair { result } => {
            !matches!(&result.coverage.state, CoverageState::Complete)
                || !matches!(&response.status, ResponseStatus::Completed)
        }
        _ => true,
    };

    let degraded_notice = if verdict == "incomplete"
        || (requested_semantic && !semantic_applicable && coverage_incomplete)
    {
        Some("当前对比覆盖不完整，未将其判定为完全一致，请检查文件大小或格式。".to_owned())
    } else if requested_semantic && !semantic_applicable {
        Some("当前文件格式不支持完整语义解析，已按内容差异展示，请以实际变更明细为准。".to_owned())
    } else {
        None
    };

    let summary_text = match verdict {
        "same" => "两份文件内容一致，未发现差异。".to_owned(),
        "different" => {
            if readable_changes.is_empty() {
                "两份文件内容存在差异。".to_owned()
            } else {
                format!(
                    "发现 {}{} 处内容差异",
                    readable_changes.len(),
                    if truncated { "+" } else { "" }
                )
            }
        }
        "incomplete" => "对比覆盖不完整，请查看详细说明。".to_owned(),
        _ => "文件对比未能完成，请检查目标文件状态。".to_owned(),
    };

    let mut payload = json!({
        "ok": true,
        "left_rel": left_clean,
        "right_rel": right_clean,
        "left_revision": left_revision.as_str(),
        "right_revision": right_revision.as_str(),
        "verdict": verdict,
        "verdict_label": verdict_label,
        "semantic_applicable": semantic_applicable,
        "degraded_notice": degraded_notice,
        "readable_changes": readable_changes,
        "truncated": truncated,
        "summary_text": summary_text,
    });
    if let (Some(compare_val), Some(object)) = (compare_val, payload.as_object_mut()) {
        object.insert("compare".to_owned(), compare_val);
    }
    HttpResponse::ok_json(&payload)
}

fn root_label_for(sec: &SecurityContext, path: &Path) -> String {
    for (index, root) in sec.allowed_roots.iter().enumerate() {
        if path.starts_with(root) {
            if let Some(label) = sec.root_labels.get(index) {
                return sec.redact_error(label);
            }
            return format!("workspace-{index}");
        }
    }
    "workspace".to_owned()
}

fn handle_review_sessions(sec: &SecurityContext) -> HttpResponse {
    let mut sessions: Vec<Value> = Vec::new();
    if let Some(state_dir) = sec.state_dir.as_deref() {
        let sessions_dir = state_dir.join("sessions");
        if sessions_dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&sessions_dir) {
                let mut names: Vec<String> = Vec::new();
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let id = name.strip_suffix(".json").unwrap_or(&name).to_owned();
                    names.push(id);
                }
                names.sort();
                for session_id in names {
                    if validate_session_id(&session_id).is_err() {
                        continue;
                    }
                    let session = match load_session(&sessions_dir, &session_id) {
                        Ok(session) => session,
                        _ => continue,
                    };
                    let workspace_root = Path::new(&session.workspace_root);
                    if !sec.is_path_under_allowed_roots(workspace_root) {
                        continue;
                    }
                    let mut value = match serde_json::to_value(&session) {
                        Ok(value) => value,
                        Err(_) => continue,
                    };
                    if let Some(object) = value.as_object_mut() {
                        object.remove("workspace_root");
                        object.insert(
                            "workspace_label".to_owned(),
                            Value::String(root_label_for(sec, workspace_root)),
                        );
                    }
                    sec.redact_json_value(&mut value);
                    sessions.push(value);
                }
            }
        }
    }
    HttpResponse::ok_json(&json!({"ok": true, "sessions": sessions}))
}

fn handle_review_session(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let session_id = match req.query.get("id").or_else(|| req.query.get("session_id")) {
        Some(value) if !value.is_empty() => value.clone(),
        _ => {
            return redacted_error(
                sec,
                400,
                "missing_session_id",
                "缺少必填查询参数 `id`，请提供审阅会话标识。",
                true,
            )
        }
    };
    if validate_session_id(&session_id).is_err() {
        return redacted_error(
            sec,
            400,
            "invalid_session_id",
            "审阅会话标识格式无效，请核对后重试。",
            true,
        );
    }
    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) => dir,
        None => {
            return redacted_error(
                sec,
                404,
                "session_not_found",
                "未找到对应的审阅会话，请确认链接是否有效或重新发起审阅。",
                true,
            )
        }
    };
    let sessions_root = state_dir.join("sessions");
    let session = match load_session(&sessions_root, &session_id) {
        Ok(session) => session,
        Err(_) => {
            if !sessions_root
                .join(&session_id)
                .join("session.json")
                .is_file()
            {
                return redacted_error(
                    sec,
                    404,
                    "session_not_found",
                    "未找到对应的审阅会话，请确认链接是否有效或重新发起审阅。",
                    true,
                );
            }
            return redacted_error(
                sec,
                500,
                "session_load_failed",
                "审阅会话读取失败，请检查会话文件是否完整。",
                true,
            );
        }
    };
    let workspace_root = Path::new(&session.workspace_root);
    if !sec.is_path_under_allowed_roots(workspace_root) {
        return redacted_error(
            sec,
            403,
            "session_forbidden",
            "该审阅会话不在当前授权工作区范围内。",
            true,
        );
    }
    let mut session_val = match serde_json::to_value(&session) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "审阅会话数据序列化失败，请稍后重试。",
                true,
            )
        }
    };
    if let Some(object) = session_val.as_object_mut() {
        object.remove("workspace_root");
        object.insert(
            "workspace_label".to_owned(),
            Value::String(root_label_for(sec, workspace_root)),
        );
    }
    let scene_val = match load_scene(&sessions_root, &session_id) {
        Ok(Some(scene)) => serde_json::to_value(&scene).unwrap_or(Value::Null),
        Ok(None) => Value::Null,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "scene_load_failed",
                "审阅场景数据读取失败，请稍后重试。",
                true,
            )
        }
    };
    let annotations_val = match load_annotations(&sessions_root, &session_id) {
        Ok(file) => serde_json::to_value(&file).unwrap_or(Value::Null),
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "annotations_load_failed",
                "批注数据读取失败，请稍后重试。",
                true,
            )
        }
    };
    let mut value = json!({
        "ok": true,
        "session": session_val,
        "scene": scene_val,
        "annotations": annotations_val,
    });
    sec.redact_json_value(&mut value);
    HttpResponse::ok_json(&value)
}

fn handle_review_annotations(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let session_id = tri!(parse_req_str(sec, &body, "session_id"));
    let tool = tri!(parse_opt_str(sec, &body, "tool"));
    let anchor = match body.get("anchor") {
        Some(value) if !value.is_null() => value.clone(),
        _ => {
            return redacted_error(
                sec,
                400,
                "invalid_request",
                "缺少必填字段 `anchor`，请提供批注锚点信息。",
                true,
            )
        }
    };
    let decision = tri!(parse_opt_str(sec, &body, "decision"));
    let edited_value = body.get("edited_value").filter(|v| !v.is_null()).cloned();
    let note = tri!(parse_opt_str(sec, &body, "note"));
    let commit = tri!(parse_opt_bool(sec, &body, "commit")).unwrap_or(false);

    if validate_session_id(&session_id).is_err() {
        return redacted_error(
            sec,
            400,
            "invalid_session_id",
            "审阅会话标识格式无效，请核对后重试。",
            true,
        );
    }
    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir,
        _ => {
            return redacted_error(
                sec,
                503,
                "state_dir_unavailable",
                "状态目录当前不可用，请确认应用状态目录可访问后重试。",
                true,
            )
        }
    };
    let sessions_root = state_dir.join("sessions");
    let session = match load_session(&sessions_root, &session_id) {
        Ok(session) => session,
        Err(_) => {
            if !sessions_root
                .join(&session_id)
                .join("session.json")
                .is_file()
            {
                return redacted_error(
                    sec,
                    404,
                    "session_not_found",
                    "未找到对应的审阅会话，请确认链接是否有效或重新发起审阅。",
                    true,
                );
            }
            return redacted_error(
                sec,
                500,
                "session_load_failed",
                "审阅会话读取失败，请检查会话文件是否完整。",
                true,
            );
        }
    };
    if !sec.is_path_under_allowed_roots(Path::new(&session.workspace_root)) {
        return redacted_error(
            sec,
            403,
            "session_forbidden",
            "该审阅会话不在当前授权工作区范围内。",
            true,
        );
    }

    let mut file = match load_annotations(&sessions_root, &session_id) {
        Ok(file) => file,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "annotations_load_failed",
                "批注数据读取失败，请稍后重试。",
                true,
            )
        }
    };
    let next_seq = file
        .annotations
        .iter()
        .map(|annotation| annotation.seq)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let annotation = CanvasAnnotationV1 {
        schema_version: ANNOTATION_SCHEMA_VERSION.to_string(),
        annotation_id: format!("ann-{next_seq}"),
        seq: next_seq,
        committed: false,
        session_id: session_id.clone(),
        tool: tool.unwrap_or_else(|| "select".to_owned()),
        anchor,
        decision,
        edited_value,
        note,
        ink_svg_path: None,
        norm_bbox: None,
        created_at_ms: now_unix_ms(),
    };
    file.annotations.push(annotation);
    file.draft_seq = next_seq;
    if write_annotations(&sessions_root, &file, None).is_err() {
        return redacted_error(
            sec,
            500,
            "annotations_write_failed",
            "批注草稿写入失败，请检查状态目录权限后重试。",
            true,
        );
    }
    if commit {
        match commit_annotations_up_to(&sessions_root, &session_id, next_seq, None) {
            Ok(updated) => file = updated,
            Err(err) => {
                let raw = err.to_string();
                return redacted_error(
                    sec,
                    500,
                    "annotations_commit_failed",
                    &map_friendly_error("annotations_commit_failed", &raw),
                    false,
                );
            }
        }
    }
    let mut summary = json!({
        "ok": true,
        "session_id": session_id,
        "schema_version": file.schema_version,
        "annotation_count": file.annotations.len(),
        "last_seq": next_seq,
        "committed": commit,
        "draft_seq": file.draft_seq,
        "committed_seq": file.committed_seq,
        "annotations": &file.annotations,
    });
    sec.redact_json_value(&mut summary);
    HttpResponse::ok_json(&summary)
}

fn handle_writeback_preview(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let rel_path = tri!(parse_req_str(sec, &body, "rel_path"));
    let edits = tri!(parse_edits(sec, &body));
    let expected_revision = tri!(parse_opt_str(sec, &body, "expected_revision"));
    let clean_export_rel_raw = tri!(parse_opt_str(sec, &body, "clean_export_rel"));
    let clean_export_rel = match clean_export_rel_raw {
        Some(raw) => Some(tri_path!(validate_safe_rel_path(&raw), sec)),
        None => None,
    };

    let (_, _, clean_rel) = tri_path!(sec.confine_existing_file(root_index, &rel_path), sec);
    let preview = tri_wb!(
        writeback::preview_writeback(
            sec,
            root_index,
            &clean_rel,
            &edits,
            expected_revision.as_deref(),
            clean_export_rel.as_deref(),
        ),
        sec,
        true
    );
    let mut preview_val = match serde_json::to_value(&preview) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "写回预演结果序列化失败，请稍后重试。",
                true,
            )
        }
    };
    let current_revision = match preview_val
        .get("current_revision")
        .and_then(revision_string)
    {
        Some(revision) => revision,
        None => {
            let (_, canon, _) = tri_path!(sec.confine_existing_file(root_index, &clean_rel), sec);
            let (revision, _) = tri!(hash_file_bounded(
                sec,
                &canon,
                MAX_SANITIZE_FILE_BYTES,
                "32 MiB"
            ));
            revision.as_str().to_owned()
        }
    };
    sec.redact_json_value(&mut preview_val);
    let canonical = writeback_canonical(
        root_index,
        &clean_rel,
        &current_revision,
        &edits,
        clean_export_rel.as_deref(),
    );
    let confirm_token = sec
        .confirm_tokens
        .issue("review.writeback.apply", &canonical);
    HttpResponse::ok_json(&json!({
        "ok": true,
        "preview": preview_val,
        "confirm_token": confirm_token,
    }))
}

fn handle_writeback_apply(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let rel_path = tri!(parse_req_str(sec, &body, "rel_path"));
    let edits = tri!(parse_edits(sec, &body));
    let expected_revision = tri!(parse_req_str(sec, &body, "expected_revision"));
    let clean_export_rel_raw = tri!(parse_opt_str(sec, &body, "clean_export_rel"));
    let confirm_token = tri!(parse_opt_str(sec, &body, "confirm_token"));
    let clean_export_rel = match clean_export_rel_raw {
        Some(raw) => Some(tri_path!(validate_safe_rel_path(&raw), sec)),
        None => None,
    };

    let (_, _, clean_rel) = tri_path!(sec.confine_existing_file(root_index, &rel_path), sec);
    let canonical = writeback_canonical(
        root_index,
        &clean_rel,
        &expected_revision,
        &edits,
        clean_export_rel.as_deref(),
    );
    tri_confirm!(
        sec.confirm_tokens.consume(
            confirm_token.as_deref(),
            "review.writeback.apply",
            &canonical
        ),
        sec
    );

    let result = tri_wb!(
        writeback::execute_writeback(
            sec,
            root_index,
            &clean_rel,
            &edits,
            expected_revision.as_str(),
            clean_export_rel.as_deref(),
        ),
        sec,
        false
    );
    let applied_count = result.applied_count;
    let backup_created = result.backup_created;
    let backup_rel = result.backup_rel.clone();
    let journal_rel = result.journal_rel.clone();
    let (status, status_label) = if result.no_files_modified {
        ("no_change", "未写入")
    } else {
        ("applied", "已写回")
    };
    let mut result_val = match serde_json::to_value(&result) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "写回结果序列化异常，请刷新并核对磁盘实际文件状态。",
                false,
            )
        }
    };
    sec.redact_json_value(&mut result_val);
    HttpResponse::ok_json(&json!({
        "ok": true,
        "result": result_val,
        "applied_count": applied_count,
        "backup_created": backup_created,
        "backup_rel": backup_rel,
        "journal_rel": journal_rel,
        "status": status,
        "status_label": status_label,
        "no_files_modified": result.no_files_modified,
    }))
}

fn handle_review_ticket(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let session_id = tri!(parse_req_str(sec, &body, "session_id"));
    if validate_session_id(&session_id).is_err() {
        return redacted_error(
            sec,
            400,
            "invalid_session_id",
            "会话标识格式无效，请核对后重试。",
            true,
        );
    }
    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir,
        _ => {
            return redacted_error(
                sec,
                404,
                "session_not_found",
                "未找到对应的审阅会话，无法签发审阅链接。",
                true,
            )
        }
    };
    let sessions_root = state_dir.join("sessions");
    let session = match load_session(&sessions_root, &session_id) {
        Ok(session) => session,
        Err(_) => {
            let session_file = sessions_root.join(&session_id).join("session.json");
            let missing = match fs::symlink_metadata(&session_file) {
                Ok(metadata) => !metadata.is_file(),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
            };
            if missing {
                return redacted_error(
                    sec,
                    404,
                    "session_not_found",
                    "未找到对应的审阅会话，无法签发审阅链接。",
                    true,
                );
            }
            return redacted_error(
                sec,
                500,
                "session_load_failed",
                "审阅会话文件读取失败，请检查会话状态。",
                true,
            );
        }
    };
    if !sec.is_path_under_allowed_roots(Path::new(&session.workspace_root)) {
        return redacted_error(
            sec,
            403,
            "session_forbidden",
            "该审阅会话不在当前授权工作区范围内。",
            true,
        );
    }
    let ticket = sec.review_tickets.issue(&session_id);
    let review_url = format!("http://127.0.0.1:{}/review?ticket={ticket}", sec.bound_port);
    HttpResponse::ok_json(&json!({
        "ok": true,
        "session_id": session_id,
        "ticket": ticket,
        "review_url": review_url,
    }))
}

fn handle_outbound_scan(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let rel_path = tri!(parse_req_str(sec, &body, "rel_path"));
    let (_, canon, clean_rel) = tri_path!(sec.confine_existing_file(root_index, &rel_path), sec);
    let report = match scan_outbound_path(&canon, &OutboundGateOptions::default()) {
        Ok(report) => report,
        Err(err) => {
            let raw = err.to_string();
            return redacted_error(
                sec,
                500,
                "outbound_scan_failed",
                &map_friendly_error("outbound_scan_failed", &raw),
                true,
            );
        }
    };
    let coverage_incomplete = report.coverage_incomplete;
    let gate_passed = report.passed && !coverage_incomplete;
    let total_findings = report.findings.len();
    let mut report_val = match serde_json::to_value(&report) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "外发风险扫描结果序列化失败，请稍后重试。",
                true,
            )
        }
    };
    sec.redact_json_value(&mut report_val);
    HttpResponse::ok_json(&json!({
        "ok": true,
        "rel_path": clean_rel,
        "passed": gate_passed,
        "gate_passed": gate_passed,
        "coverage_incomplete": coverage_incomplete,
        "total_findings": total_findings,
        "report": report_val,
    }))
}

fn default_clean_sibling_rel(canon_root: &Path, clean_in: &str) -> String {
    let (dir_opt, file_name) = match clean_in.rsplit_once('/') {
        Some((dir, name)) => (Some(dir), name),
        None => (None, clean_in),
    };
    let (stem, ext_opt) = match file_name.rfind('.') {
        Some(dot) if dot > 0 => (&file_name[..dot], Some(&file_name[dot + 1..])),
        _ => (file_name, None),
    };
    let build = |suffix: &str| -> String {
        let name = match ext_opt {
            Some(ext) => format!("{stem}{suffix}.{ext}"),
            None => format!("{stem}{suffix}"),
        };
        match dir_opt {
            Some(dir) => format!("{dir}/{name}"),
            None => name,
        }
    };
    let first = build("_clean");
    if fs::symlink_metadata(canon_root.join(&first)).is_err() {
        return first;
    }
    for number in 2..=10_000u32 {
        let candidate = build(&format!("_clean_{number}"));
        if fs::symlink_metadata(canon_root.join(&candidate)).is_err() {
            return candidate;
        }
    }
    first
}

fn ensure_confined_parent_dir(canon_root: &Path, clean_out: &str) -> Result<(), PathGuardError> {
    let segments: Vec<&str> = clean_out.split(['/', '\\']).collect();
    let Some((_file_name, parent_segments)) = segments.split_last() else {
        return Ok(());
    };
    let mut current = canon_root.to_path_buf();
    for segment in parent_segments {
        if segment.is_empty() || *segment == "." {
            continue;
        }
        if *segment == ".." {
            return Err(PathGuardError::EscapesRoot(clean_out.to_owned()));
        }
        current.push(*segment);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if is_symlink_or_reparse(&metadata) {
                    return Err(PathGuardError::SymlinkBlocked(format!(
                        "segment '{segment}' is a symlink or reparse point"
                    )));
                }
                if !metadata.is_dir() {
                    return Err(PathGuardError::InvalidPath(
                        "output parent path is not a real directory".to_owned(),
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|_| {
                    PathGuardError::InvalidPath("unable to create output directory".to_owned())
                })?;
                let metadata = fs::symlink_metadata(&current).map_err(|_| {
                    PathGuardError::InvalidPath("unable to verify output directory".to_owned())
                })?;
                if is_symlink_or_reparse(&metadata) {
                    return Err(PathGuardError::SymlinkBlocked(format!(
                        "segment '{segment}' is a symlink or reparse point"
                    )));
                }
                if !metadata.is_dir() {
                    return Err(PathGuardError::InvalidPath(
                        "output parent path is not a real directory".to_owned(),
                    ));
                }
            }
            Err(_) => {
                return Err(PathGuardError::InvalidPath(
                    "unable to inspect output parent path".to_owned(),
                ));
            }
        }
    }
    let canonical_parent = fs::canonicalize(&current).map_err(|_| {
        PathGuardError::InvalidPath("unable to resolve output parent path".to_owned())
    })?;
    if !canonical_parent.starts_with(canon_root) {
        return Err(PathGuardError::EscapesRoot(clean_out.to_owned()));
    }
    Ok(())
}

fn handle_sanitize_preview(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let input_rel = tri!(parse_req_str(sec, &body, "input_rel"));
    let output_rel = tri!(parse_opt_str(sec, &body, "output_rel"));
    let overwrite = tri!(parse_opt_bool(sec, &body, "overwrite")).unwrap_or(false);

    let (canon_root, canon_in, clean_in) =
        tri_path!(sec.confine_existing_file(root_index, &input_rel), sec);
    if is_sanitized_export_path(&canon_in) {
        return redacted_error(
            sec,
            400,
            "already_sanitized_export",
            "该文件已是外发纯净副本，无需重复净化。",
            true,
        );
    }
    let raw_out = match output_rel.as_deref().map(str::trim) {
        Some(value) if !value.is_empty() => value.to_string(),
        _ => default_clean_sibling_rel(&canon_root, &clean_in),
    };
    let (_, canon_out, clean_out) =
        tri_path!(sec.confine_new_or_existing_path(root_index, &raw_out), sec);
    if is_sanitized_export_path(&canon_out) {
        return redacted_error(
            sec,
            400,
            "invalid_output_path",
            "输出路径已被用作外发纯净副本，请更换输出路径。",
            true,
        );
    }
    if clean_in == clean_out || same_path(&canon_in, &canon_out) {
        return redacted_error(
            sec,
            400,
            "same_input_output",
            "输出路径不能与输入路径相同，请选择其他位置。",
            true,
        );
    }
    let (source_revision, _) = tri!(hash_file_bounded(
        sec,
        &canon_in,
        MAX_SANITIZE_FILE_BYTES,
        "32 MiB"
    ));
    let canonical = sanitize_canonical(
        root_index,
        &clean_in,
        &clean_out,
        overwrite,
        source_revision.as_str(),
    );
    let confirm_token = sec
        .confirm_tokens
        .issue("outbound.sanitize.apply", &canonical);
    HttpResponse::ok_json(&json!({
        "ok": true,
        "input_rel": clean_in,
        "output_rel": clean_out,
        "source_revision": source_revision.as_str(),
        "confirm_token": confirm_token,
    }))
}

fn handle_sanitize_apply(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let input_rel = tri!(parse_req_str(sec, &body, "input_rel"));
    let output_rel = tri!(parse_req_str(sec, &body, "output_rel"));
    let overwrite = tri!(parse_opt_bool(sec, &body, "overwrite")).unwrap_or(false);
    let expected_revision = tri!(parse_req_str(sec, &body, "expected_revision"));
    let confirm_token = tri!(parse_opt_str(sec, &body, "confirm_token"));

    let (canon_root, canon_in, clean_in) =
        tri_path!(sec.confine_existing_file(root_index, &input_rel), sec);
    if is_sanitized_export_path(&canon_in) {
        return redacted_error(
            sec,
            400,
            "already_sanitized_export",
            "该文件已是外发纯净副本，无需重复净化。",
            true,
        );
    }
    let (_, canon_out, clean_out) = tri_path!(
        sec.confine_new_or_existing_path(root_index, &output_rel),
        sec
    );
    if is_sanitized_export_path(&canon_out) {
        return redacted_error(
            sec,
            400,
            "invalid_output_path",
            "输出路径已被用作外发纯净副本，请更换输出路径。",
            true,
        );
    }
    if clean_in == clean_out || same_path(&canon_in, &canon_out) {
        return redacted_error(
            sec,
            400,
            "same_input_output",
            "输出路径不能与输入路径相同，请选择其他位置。",
            true,
        );
    }
    let expected_rev = tri!(parse_content_revision(sec, &expected_revision));
    let canonical = sanitize_canonical(
        root_index,
        &clean_in,
        &clean_out,
        overwrite,
        expected_rev.as_str(),
    );
    tri_confirm!(
        sec.confirm_tokens.consume(
            confirm_token.as_deref(),
            "outbound.sanitize.apply",
            &canonical
        ),
        sec
    );
    tri_path!(ensure_confined_parent_dir(&canon_root, &clean_out), sec);

    let guard_opts = LiveFileGuardOptions {
        state_dir: sec.state_dir.as_deref(),
        expected_revision: Some(&expected_rev),
        stale_policy: StaleRevisionPolicy::Reject,
        require_registered: false,
        max_bytes: MAX_SANITIZE_FILE_BYTES,
    };
    let outcome = export_sanitized_ooxml_file_guarded_checked(
        &canon_in,
        &canon_out,
        &OoxmlSanitizeOptions::default(),
        &guard_opts,
        overwrite,
        None,
    );
    let (receipt, verified) = match outcome {
        Ok(pair) => pair,
        Err(err) => {
            let raw = err.to_string();
            let lower = raw.to_ascii_lowercase();
            let stale =
                lower.contains("stale") || lower.contains("revision") || lower.contains("mismatch");
            if stale {
                return redacted_error(
                    sec,
                    409,
                    "revision_mismatch",
                    &map_friendly_error("revision_mismatch", &raw),
                    false,
                );
            }
            return redacted_error(
                sec,
                400,
                "sanitize_failed",
                &map_friendly_error("sanitize_failed", &raw),
                false,
            );
        }
    };
    if !receipt.is_clean_export() {
        return redacted_error(
            sec,
            422,
            "sanitize_incomplete",
            "生成的导出副本未通过外发纯净复检，请勿直接对外发送。",
            false,
        );
    }
    let mut receipt_val = match serde_json::to_value(&receipt) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "外发纯净导出回执序列化异常，请检查目标目录实际文件状态。",
                false,
            )
        }
    };
    sec.redact_json_value(&mut receipt_val);
    HttpResponse::ok_json(&json!({
        "ok": true,
        "input_rel": clean_in,
        "output_rel": clean_out,
        "is_clean_export": receipt.is_clean_export(),
        "source_revision": verified.revision.as_str(),
        "receipt": receipt_val,
        "no_files_modified": false,
    }))
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn redacted_error(
    sec: &SecurityContext,
    status: u16,
    code: &str,
    raw_message: &str,
    no_files_modified: bool,
) -> HttpResponse {
    let message = sec.redact_error(raw_message);
    HttpResponse::error_json(status, code, &message, Some(no_files_modified))
}

fn path_error(sec: &SecurityContext, err: &PathGuardError) -> HttpResponse {
    redacted_error(
        sec,
        err.status_code(),
        err.code(),
        &map_friendly_error(err.code(), ""),
        true,
    )
}

fn confirm_error(sec: &SecurityContext, err: &ConfirmError) -> HttpResponse {
    redacted_error(
        sec,
        err.status_code(),
        err.code(),
        &map_friendly_error(err.code(), ""),
        true,
    )
}

fn not_found(sec: &SecurityContext) -> HttpResponse {
    redacted_error(
        sec,
        404,
        "not_found",
        "请求的接口不存在，请确认访问地址是否正确。",
        true,
    )
}

fn method_not_allowed(sec: &SecurityContext) -> HttpResponse {
    redacted_error(
        sec,
        405,
        "method_not_allowed",
        "当前请求方式不被支持，请使用正确的请求方式。",
        true,
    )
}

#[cfg(not(feature = "directory"))]
fn feature_disabled(sec: &SecurityContext) -> HttpResponse {
    redacted_error(
        sec,
        501,
        "feature_disabled",
        "当前版本未启用目录管理功能，无法使用该接口。",
        true,
    )
}

fn parse_json_body(sec: &SecurityContext, req: &HttpRequest) -> Result<Value, HttpResponse> {
    if req.body.is_empty() {
        return Err(redacted_error(
            sec,
            400,
            "invalid_json",
            "请求体不能为空，请提供有效的 JSON 内容。",
            true,
        ));
    }
    let value: Value = serde_json::from_slice(&req.body).map_err(|_| {
        redacted_error(
            sec,
            400,
            "invalid_json",
            "请求体不是有效的 JSON 格式，请检查后重试。",
            true,
        )
    })?;
    if !value.is_object() {
        return Err(redacted_error(
            sec,
            400,
            "invalid_request",
            "请求体必须为 JSON 对象格式，请检查后重试。",
            true,
        ));
    }
    Ok(value)
}

fn parse_req_str(sec: &SecurityContext, body: &Value, key: &str) -> Result<String, HttpResponse> {
    body.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            redacted_error(
                sec,
                400,
                "invalid_request",
                &format!("缺少必填字段 `{key}`，或其类型不是字符串，请核对后重试。"),
                true,
            )
        })
}

fn parse_opt_str(
    sec: &SecurityContext,
    body: &Value,
    key: &str,
) -> Result<Option<String>, HttpResponse> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(redacted_error(
            sec,
            400,
            "invalid_request",
            &format!("字段 `{key}` 必须为字符串类型，请核对后重试。"),
            true,
        )),
    }
}

fn parse_opt_bool(
    sec: &SecurityContext,
    body: &Value,
    key: &str,
) -> Result<Option<bool>, HttpResponse> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(redacted_error(
            sec,
            400,
            "invalid_request",
            &format!("字段 `{key}` 必须为布尔值，请核对后重试。"),
            true,
        )),
    }
}

fn parse_opt_usize(
    sec: &SecurityContext,
    body: &Value,
    key: &str,
) -> Result<Option<usize>, HttpResponse> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|number| usize::try_from(number).ok())
            .map(Some)
            .ok_or_else(|| {
                redacted_error(
                    sec,
                    400,
                    "invalid_request",
                    &format!("字段 `{key}` 必须为非负整数，请核对后重试。"),
                    true,
                )
            }),
    }
}

#[cfg(feature = "directory")]
fn parse_opt_u64(
    sec: &SecurityContext,
    body: &Value,
    key: &str,
) -> Result<Option<u64>, HttpResponse> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            redacted_error(
                sec,
                400,
                "invalid_request",
                &format!("字段 `{key}` 必须为非负整数，请核对后重试。"),
                true,
            )
        }),
    }
}

#[cfg(feature = "directory")]
fn parse_string_vec(
    sec: &SecurityContext,
    body: &Value,
    key: &str,
) -> Result<Option<Vec<String>>, HttpResponse> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                let text = item.as_str().ok_or_else(|| {
                    redacted_error(
                        sec,
                        400,
                        "invalid_request",
                        &format!("字段 `{key}` 必须为字符串数组，请核对后重试。"),
                        true,
                    )
                })?;
                values.push(text.to_owned());
            }
            Ok(Some(values))
        }
        Some(_) => Err(redacted_error(
            sec,
            400,
            "invalid_request",
            &format!("字段 `{key}` 必须为字符串数组，请核对后重试。"),
            true,
        )),
    }
}

#[cfg(feature = "directory")]
fn parse_string_map(
    sec: &SecurityContext,
    body: &Value,
    key: &str,
) -> Result<Option<BTreeMap<String, String>>, HttpResponse> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => {
            let mut values = BTreeMap::new();
            for (name, item) in map {
                let text = item.as_str().ok_or_else(|| {
                    redacted_error(
                        sec,
                        400,
                        "invalid_request",
                        &format!("字段 `{key}` 必须为字符串到字符串的映射，请核对后重试。"),
                        true,
                    )
                })?;
                values.insert(name.clone(), text.to_owned());
            }
            Ok(Some(values))
        }
        Some(_) => Err(redacted_error(
            sec,
            400,
            "invalid_request",
            &format!("字段 `{key}` 必须为字符串到字符串的映射，请核对后重试。"),
            true,
        )),
    }
}

fn parse_compare_mode(
    sec: &SecurityContext,
    raw: Option<&str>,
) -> Result<CompareMode, HttpResponse> {
    let value = raw.unwrap_or("exact").to_ascii_lowercase();
    match value.as_str() {
        "quick" => Ok(CompareMode::Quick),
        "exact" => Ok(CompareMode::Exact),
        "semantic" => Ok(CompareMode::Semantic),
        _ => Err(redacted_error(
            sec,
            400,
            "invalid_request",
            "字段 `mode` 只能为 quick、exact 或 semantic 之一。",
            true,
        )),
    }
}

fn parse_edits(
    sec: &SecurityContext,
    body: &Value,
) -> Result<Vec<WritebackEditSpec>, HttpResponse> {
    let items = match body.get("edits") {
        Some(Value::Array(items)) => items,
        _ => {
            return Err(redacted_error(
                sec,
                400,
                "invalid_request",
                "缺少必填字段 `edits`，或其类型不是数组。",
                true,
            ))
        }
    };
    let mut edits = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(redacted_error(
                sec,
                400,
                "invalid_request",
                "edits 中每一项都必须为对象格式。",
                true,
            ));
        }
        let sheet_name = parse_opt_str(sec, item, "sheet_name")?;
        let cell_ref = parse_opt_str(sec, item, "cell_ref")?;
        let row = parse_opt_usize(sec, item, "row")?;
        let column = parse_opt_usize(sec, item, "column")?;
        let new_value = parse_req_str(sec, item, "new_value")?;
        let force_formula = parse_opt_bool(sec, item, "force_formula")?.unwrap_or(false);
        edits.push(WritebackEditSpec {
            sheet_name,
            cell_ref,
            row,
            column,
            new_value,
            force_formula,
        });
    }
    Ok(edits)
}

fn edits_to_json(edits: &[WritebackEditSpec]) -> Value {
    Value::Array(
        edits
            .iter()
            .map(|edit| {
                json!({
                    "sheet_name": &edit.sheet_name,
                    "cell_ref": &edit.cell_ref,
                    "row": edit.row,
                    "column": edit.column,
                    "new_value": &edit.new_value,
                    "force_formula": edit.force_formula,
                })
            })
            .collect(),
    )
}

fn writeback_canonical(
    root_index: Option<usize>,
    clean_rel: &str,
    current_revision: &str,
    edits: &[WritebackEditSpec],
    clean_export_rel: Option<&str>,
) -> Value {
    json!({
        "root_index": root_index.unwrap_or(0),
        "clean_rel": clean_rel,
        "current_revision": current_revision,
        "edits": edits_to_json(edits),
        "clean_export_rel": clean_export_rel,
    })
}

fn sanitize_canonical(
    root_index: Option<usize>,
    clean_in: &str,
    clean_out: &str,
    overwrite: bool,
    expected_revision: &str,
) -> Value {
    json!({
        "root_index": root_index.unwrap_or(0),
        "input_rel": clean_in,
        "output_rel": clean_out,
        "overwrite": overwrite,
        "expected_revision": expected_revision,
    })
}

fn parse_content_revision(
    sec: &SecurityContext,
    raw: &str,
) -> Result<ContentRevision, HttpResponse> {
    serde_json::from_value::<ContentRevision>(Value::String(raw.to_owned())).map_err(|_| {
        redacted_error(
            sec,
            400,
            "invalid_revision",
            "修订号格式无效，请重新预演获取最新修订号。",
            true,
        )
    })
}

fn revision_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

const MAX_HASH_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SANITIZE_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_COMPARE_TEXT_DIFF_BYTES: u64 = 2 * 1024 * 1024;
const MAX_READABLE_CHANGES: usize = 200;
const MAX_READABLE_LINE_CHARS: usize = 500;

struct BoundedReader<R> {
    inner: R,
    remaining: u64,
    total_read: u64,
    exceeded: bool,
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.exceeded {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "file_too_large",
            ));
        }
        let allowed = self.remaining.saturating_add(1);
        let max_len = usize::try_from(allowed)
            .map(|value| value.min(buf.len()))
            .unwrap_or(buf.len());
        if max_len == 0 {
            return Ok(0);
        }
        let n = self.inner.read(&mut buf[..max_len])?;
        if n == 0 {
            return Ok(0);
        }
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        self.total_read = self.total_read.saturating_add(n_u64);
        if n_u64 > self.remaining {
            self.remaining = 0;
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "file_too_large",
            ));
        }
        self.remaining -= n_u64;
        Ok(n)
    }
}

fn hash_file_bounded(
    sec: &SecurityContext,
    path: &Path,
    max_bytes: u64,
    limit_label: &str,
) -> Result<(ContentRevision, u64), HttpResponse> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => {
            return Err(redacted_error(
                sec,
                400,
                "file_unreadable",
                "目标文件无法读取，请确认文件存在且可访问。",
                true,
            ))
        }
    };
    if is_symlink_or_reparse(&metadata) {
        return Err(redacted_error(
            sec,
            400,
            "symlink_not_allowed",
            "检测到符号链接或重解析点，已拒绝读取。",
            true,
        ));
    }
    if !metadata.is_file() {
        return Err(redacted_error(
            sec,
            400,
            "unsupported_path",
            "目标路径不是普通文件，无法读取。",
            true,
        ));
    }
    let too_large_message =
        format!("文件体积超过当前操作上限（{limit_label}），已拒绝读取以防止内存溢出。");
    if metadata.len() > max_bytes {
        return Err(redacted_error(
            sec,
            413,
            "file_too_large",
            &too_large_message,
            true,
        ));
    }
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(_) => {
            return Err(redacted_error(
                sec,
                400,
                "file_unreadable",
                "目标文件无法打开，请确认文件存在且可读。",
                true,
            ))
        }
    };
    let mut bounded = BoundedReader {
        inner: BufReader::new(file),
        remaining: max_bytes,
        total_read: 0,
        exceeded: false,
    };
    let revision = match ContentRevision::of_reader(&mut bounded) {
        Ok(revision) => revision,
        Err(_) => {
            if bounded.exceeded {
                return Err(redacted_error(
                    sec,
                    413,
                    "file_too_large",
                    &too_large_message,
                    true,
                ));
            }
            return Err(redacted_error(
                sec,
                500,
                "file_unreadable",
                "读取文件内容时发生错误，请稍后重试。",
                true,
            ));
        }
    };
    if bounded.exceeded {
        return Err(redacted_error(
            sec,
            413,
            "file_too_large",
            &too_large_message,
            true,
        ));
    }
    Ok((revision, bounded.total_read))
}

fn read_text_bounded_for_diff(path: &Path, max_bytes: u64) -> Option<String> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&metadata) || !metadata.is_file() || metadata.len() > max_bytes {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut buffer = Vec::new();
    limited.read_to_end(&mut buffer).ok()?;
    if u64::try_from(buffer.len()).unwrap_or(u64::MAX) > max_bytes {
        return None;
    }
    if buffer.contains(&0u8) {
        return None;
    }
    String::from_utf8(buffer).ok()
}

fn truncate_chars(text: &str, max_chars: usize) -> (String, bool) {
    if text.chars().count() <= max_chars {
        return (text.to_owned(), false);
    }
    let mut truncated: String = text.chars().take(max_chars).collect();
    truncated.push('…');
    (truncated, true)
}

fn line_location(line_left: Option<u64>, line_right: Option<u64>) -> String {
    match (line_left, line_right) {
        (Some(left), Some(right)) if left == right => format!("第 {left} 行"),
        (Some(left), Some(right)) => format!("左侧第 {left} 行 / 右侧第 {right} 行"),
        (Some(left), None) => format!("左侧第 {left} 行"),
        (None, Some(right)) => format!("右侧第 {right} 行"),
        (None, None) => "文件内容".to_owned(),
    }
}

fn make_readable_change(
    kind: &'static str,
    kind_label: &'static str,
    location: String,
    line_left: Option<u64>,
    line_right: Option<u64>,
    left_text: Option<String>,
    right_text: Option<String>,
) -> Value {
    let non_text = left_text.is_none() && right_text.is_none();
    let mut value = json!({
        "kind": kind,
        "kind_label": kind_label,
        "location": location,
        "line_left": line_left,
        "line_right": line_right,
        "left_text": left_text,
        "right_text": right_text,
    });
    if let (true, Some(object)) = (non_text, value.as_object_mut()) {
        object.insert(
            "note".to_owned(),
            Value::String("该项为非文本变更，无法逐行展示内容".to_owned()),
        );
    }
    value
}

fn sdk_change_location(
    change: &diff_sdk::Change,
    line_left: Option<u64>,
    line_right: Option<u64>,
) -> String {
    if let Some(pointer) = change.pointer.as_deref().filter(|value| !value.is_empty()) {
        return format!("字段 {pointer}");
    }
    if let Some(column) = change.column.as_deref().filter(|value| !value.is_empty()) {
        if let Some(row_key) = change.row_key.as_deref().filter(|value| !value.is_empty()) {
            return format!("行 {row_key} / 列 {column}");
        }
        if let Some(record) = change.left_record.or(change.right_record) {
            return format!("第 {record} 条记录 / 列 {column}");
        }
        return format!("列 {column}");
    }
    if let Some(row_key) = change.row_key.as_deref().filter(|value| !value.is_empty()) {
        return format!("行 {row_key}");
    }
    line_location(line_left, line_right)
}

#[allow(unreachable_patterns)]
fn readable_change_from_sdk(change: &diff_sdk::Change) -> (Value, bool) {
    let (kind, kind_label) = match &change.kind {
        ChangeKind::Changed => ("modified", "修改"),
        ChangeKind::LeftOnly => ("removed", "删除"),
        ChangeKind::RightOnly => ("added", "新增"),
        _ => ("modified", "修改"),
    };
    let line_left = change.left.as_ref().and_then(|location| location.line);
    let line_right = change.right.as_ref().and_then(|location| location.line);
    let mut char_truncated = false;
    let left_text = change.left_value.as_deref().map(|value| {
        let (text, truncated) = truncate_chars(value, MAX_READABLE_LINE_CHARS);
        char_truncated |= truncated;
        text
    });
    let right_text = change.right_value.as_deref().map(|value| {
        let (text, truncated) = truncate_chars(value, MAX_READABLE_LINE_CHARS);
        char_truncated |= truncated;
        text
    });
    let value = make_readable_change(
        kind,
        kind_label,
        sdk_change_location(change, line_left, line_right),
        line_left,
        line_right,
        left_text,
        right_text,
    );
    (value, char_truncated)
}

fn build_readable_changes(
    left_path: &Path,
    right_path: &Path,
    response: &CompareResponse,
) -> (Vec<Value>, bool) {
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            let has_structured = result.changes.iter().any(|change| {
                change.left_value.is_some()
                    || change.right_value.is_some()
                    || change.column.is_some()
                    || change.pointer.is_some()
                    || change.row_key.is_some()
            });
            if has_structured {
                let mut truncated =
                    result.changes.len() > MAX_READABLE_CHANGES || result.changes_truncated;
                let mut changes: Vec<Value> = Vec::new();
                for change in result.changes.iter().take(MAX_READABLE_CHANGES) {
                    let (value, char_truncated) = readable_change_from_sdk(change);
                    truncated |= char_truncated;
                    changes.push(value);
                }
                return (changes, truncated);
            }
            if let (Some(left_text), Some(right_text)) = (
                read_text_bounded_for_diff(left_path, MAX_COMPARE_TEXT_DIFF_BYTES),
                read_text_bounded_for_diff(right_path, MAX_COMPARE_TEXT_DIFF_BYTES),
            ) {
                return diff_text_lines(&left_text, &right_text);
            }
            let mut truncated =
                result.changes.len() > MAX_READABLE_CHANGES || result.changes_truncated;
            let mut changes: Vec<Value> = Vec::new();
            for change in result.changes.iter().take(MAX_READABLE_CHANGES) {
                let (value, char_truncated) = readable_change_from_sdk(change);
                truncated |= char_truncated;
                changes.push(value);
            }
            (changes, truncated)
        }
        _ => (Vec::new(), false),
    }
}

fn diff_text_lines(left: &str, right: &str) -> (Vec<Value>, bool) {
    let left_lines: Vec<&str> = left.lines().collect();
    let right_lines: Vec<&str> = right.lines().collect();
    let mut changes: Vec<Value> = Vec::new();
    let mut any_truncated = false;
    let mut i = 0usize;
    let mut j = 0usize;
    while i < left_lines.len() && j < right_lines.len() {
        if left_lines[i] == right_lines[j] {
            i += 1;
            j += 1;
            continue;
        }
        let mut advanced = false;
        for d in 1..=16usize {
            let left_match = i + d < left_lines.len() && left_lines[i + d] == right_lines[j];
            let right_match = j + d < right_lines.len() && left_lines[i] == right_lines[j + d];
            if left_match {
                for k in 0..d {
                    if changes.len() >= MAX_READABLE_CHANGES {
                        return (changes, true);
                    }
                    let line_no = u64::try_from(i + k + 1).unwrap_or(u64::MAX);
                    let (text, trunc) = truncate_chars(left_lines[i + k], MAX_READABLE_LINE_CHARS);
                    any_truncated |= trunc;
                    changes.push(make_readable_change(
                        "removed",
                        "删除",
                        format!("左侧第 {line_no} 行"),
                        Some(line_no),
                        None,
                        Some(text),
                        None,
                    ));
                }
                i += d;
                advanced = true;
                break;
            }
            if right_match {
                for k in 0..d {
                    if changes.len() >= MAX_READABLE_CHANGES {
                        return (changes, true);
                    }
                    let line_no = u64::try_from(j + k + 1).unwrap_or(u64::MAX);
                    let (text, trunc) = truncate_chars(right_lines[j + k], MAX_READABLE_LINE_CHARS);
                    any_truncated |= trunc;
                    changes.push(make_readable_change(
                        "added",
                        "新增",
                        format!("右侧第 {line_no} 行"),
                        None,
                        Some(line_no),
                        None,
                        Some(text),
                    ));
                }
                j += d;
                advanced = true;
                break;
            }
        }
        if advanced {
            continue;
        }
        if changes.len() >= MAX_READABLE_CHANGES {
            return (changes, true);
        }
        let line_left = u64::try_from(i + 1).unwrap_or(u64::MAX);
        let line_right = u64::try_from(j + 1).unwrap_or(u64::MAX);
        let (left_text, left_trunc) = truncate_chars(left_lines[i], MAX_READABLE_LINE_CHARS);
        let (right_text, right_trunc) = truncate_chars(right_lines[j], MAX_READABLE_LINE_CHARS);
        any_truncated |= left_trunc || right_trunc;
        changes.push(make_readable_change(
            "modified",
            "修改",
            line_location(Some(line_left), Some(line_right)),
            Some(line_left),
            Some(line_right),
            Some(left_text),
            Some(right_text),
        ));
        i += 1;
        j += 1;
    }
    while i < left_lines.len() {
        if changes.len() >= MAX_READABLE_CHANGES {
            return (changes, true);
        }
        let line_no = u64::try_from(i + 1).unwrap_or(u64::MAX);
        let (text, trunc) = truncate_chars(left_lines[i], MAX_READABLE_LINE_CHARS);
        any_truncated |= trunc;
        changes.push(make_readable_change(
            "removed",
            "删除",
            format!("左侧第 {line_no} 行"),
            Some(line_no),
            None,
            Some(text),
            None,
        ));
        i += 1;
    }
    while j < right_lines.len() {
        if changes.len() >= MAX_READABLE_CHANGES {
            return (changes, true);
        }
        let line_no = u64::try_from(j + 1).unwrap_or(u64::MAX);
        let (text, trunc) = truncate_chars(right_lines[j], MAX_READABLE_LINE_CHARS);
        any_truncated |= trunc;
        changes.push(make_readable_change(
            "added",
            "新增",
            format!("右侧第 {line_no} 行"),
            None,
            Some(line_no),
            None,
            Some(text),
        ));
        j += 1;
    }
    (changes, any_truncated)
}

fn map_friendly_error(code: &str, raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    match code {
        "annotations_commit_failed" => "批注已写入草稿，但提交失败，请重试提交。".to_owned(),
        "outbound_scan_failed" => "外发风险扫描未能完成，请确认文件可读后重试。".to_owned(),
        "sanitize_failed" => {
            if lower.contains("stale") || lower.contains("revision") || lower.contains("mismatch") {
                "源文件自预演后已发生变化，请重新预演后再生成纯净副本。".to_owned()
            } else if lower.contains("limit")
                || lower.contains("too large")
                || lower.contains("too_large")
                || lower.contains("max_bytes")
            {
                "目标文件体积超过净化上限（32 MiB），已拒绝处理。".to_owned()
            } else if lower.contains("exist") || lower.contains("overwrite") {
                "目标输出文件已存在，请更换输出路径或勾选允许覆盖。".to_owned()
            } else if lower.contains("unsupported")
                || lower.contains("zip")
                || lower.contains("ooxml")
                || lower.contains("format")
            {
                "当前文件格式不支持外发净化，仅支持常见办公文档（如 docx、xlsx、pptx）。".to_owned()
            } else {
                "外发纯净副本生成失败，请检查文件格式与目标路径后重试。".to_owned()
            }
        }
        "sanitize_incomplete" => "生成的导出副本未通过外发纯净复检，请勿直接对外发送。".to_owned(),
        "revision_mismatch" => "源文件自预演后已发生变化，请重新预演后再操作。".to_owned(),
        "file_too_large" => "目标文件体积超过当前操作上限，已拒绝处理。".to_owned(),
        "file_unreadable" => "目标文件无法读取，请确认文件存在且可访问。".to_owned(),
        "invalid_edit" => "写回内容格式无效，请检查后重试。".to_owned(),
        "search_unavailable" => "搜索索引当前不可用，请确认工作区已完成初始化。".to_owned(),
        "search_failed" => "全文检索执行失败，请简化检索关键词后重试。".to_owned(),
        "restore_preview_failed" => {
            if lower.contains("revoked") {
                "该备份锚点已撤销，无法用于恢复。".to_owned()
            } else if lower.contains("incomplete") {
                "该备份锚点记录不完整，无法安全恢复。".to_owned()
            } else if lower.contains("empty") || lower.contains("no entries") {
                "所选恢复范围内没有可恢复的文件。".to_owned()
            } else {
                "恢复预演失败，请确认备份锚点与目标目录状态后重试。".to_owned()
            }
        }
        "restore_failed" => {
            if lower.contains("block")
                || lower.contains("conflict")
                || lower.contains("newer")
                || lower.contains("authoriz")
            {
                "目标目录存在较新修改且未获覆盖授权，恢复已中止且未覆盖冲突文件。".to_owned()
            } else if lower.contains("revoked") {
                "该备份锚点已撤销，无法执行恢复。".to_owned()
            } else {
                "恢复执行失败，请重新预演并检查目标目录权限后重试。".to_owned()
            }
        }
        "storage_scan_failed" => "空间扫描未能完成，请确认目标目录可读后重试。".to_owned(),
        "quarantine_unavailable" => "隔离区状态当前不可用，请确认状态目录可访问后重试。".to_owned(),
        "quarantine_analyze_failed" => {
            "清理候选分析未能完成，请确认工作区目录可访问后重试。".to_owned()
        }
        "quarantine_select_failed" => {
            if lower.contains("not a space candidate") || lower.contains("notcandidate") {
                "所选路径属于您的工作文稿，不在可清理范围内；仅支持清理缓存、临时文件或已核验重复副本。"
                    .to_owned()
            } else if lower.contains("protected") || lower.contains("blocked") {
                "所选路径包含受保护文件，已禁止移入隔离区。".to_owned()
            } else if lower.contains("already") || lower.contains("not available") {
                "所选项目已在隔离区中或当前不可选择。".to_owned()
            } else if lower.contains("escape") {
                "所选路径超出工作区授权范围，已拒绝操作。".to_owned()
            } else {
                "所选路径不符合移入隔离区条件，请确认仅选择了可清理项。".to_owned()
            }
        }
        "quarantine_prepare_failed" => "隔离预演未能完成，请确认目标文件状态后重试。".to_owned(),
        "quarantine_stage_failed" => {
            if lower.contains("manifest") || lower.contains("stale") || lower.contains("drift") {
                "待移入隔离区的文件在预演后已发生变化，请重新预演确认。".to_owned()
            } else {
                "移入隔离区失败，请重新预演后重试。".to_owned()
            }
        }
        "quarantine_restore_failed" => {
            if lower.contains("occupied")
                || lower.contains("conflict")
                || lower.contains("revision")
            {
                "原位置已存在同名文件或修订号不匹配，请先在预演中勾选授权覆盖后再还原。".to_owned()
            } else if lower.contains("nothing") {
                "当前没有可还原的隔离区项目。".to_owned()
            } else {
                "隔离区还原失败，请重新预演并检查目标位置后重试。".to_owned()
            }
        }
        "purge_prepare_failed" => "永久清空预演失败，请刷新隔离区列表后重试。".to_owned(),
        "quarantine_purge_failed" => {
            if lower.contains("token") || lower.contains("mismatch") {
                "清空确认凭证已失效，请重新预演后再确认。".to_owned()
            } else {
                "永久清空隔离区失败，请刷新状态后重试。".to_owned()
            }
        }
        "invalid_path" => "路径格式无效，请使用工作区内的相对路径。".to_owned(),
        "path_escapes_root" => "目标路径超出已授权工作区范围，已拒绝访问。".to_owned(),
        "symlink_blocked" | "symlink_not_allowed" | "symlink_target_rejected" => {
            "检测到符号链接或重解析点，为防止越界访问已拒绝操作。".to_owned()
        }
        "sensitive_path_blocked" => {
            "目标路径属于受保护的敏感凭证或密钥文件，已拒绝访问。".to_owned()
        }
        "unsupported_path" => "目标路径不是普通文件或不受支持，已拒绝访问。".to_owned(),
        "not_found" => "未找到目标文件或目录，请核对相对路径。".to_owned(),
        "missing_confirm_token" => "缺少二次确认凭证，请先执行预演后再提交。".to_owned(),
        "invalid_confirm_token" => "确认凭证无效或已被使用，请重新预演获取新凭证。".to_owned(),
        "expired_confirm_token" => "确认凭证已过期，请重新预演获取新凭证。".to_owned(),
        "confirm_payload_mismatch" => "提交参数与预演内容不一致，请重新预演后再确认。".to_owned(),
        _ => "操作未能完成，请检查输入参数与工作区状态后重试。".to_owned(),
    }
}

fn friendly_writeback_message(code: &str, _message: &str) -> String {
    match code {
        "empty_edits" => "没有需要写回的修改内容，请至少填写一处有效修改。",
        "sanitized_export_recursion_denied" => {
            "不能对外发纯净副本再次执行写回或净化，请选择原始文件。"
        }
        "redaction_placeholder_rejected" => "包含脱敏占位符的内容不能写回原文件，请核对后再试。",
        "unsupported_writeback_target" => "当前文件类型暂不支持写回，请确认目标文件格式。",
        "clean_export_not_supported_for_text" => {
            "纯文本文件不支持生成外发纯净副本，请使用支持的文档格式。"
        }
        "stale_revision" | "revision_mismatch" => {
            "文件自预演后已发生变化，请重新预演后再确认写回。"
        }
        "clean_export_same_as_target" => "外发纯净副本路径不能与目标文件路径相同，请更换路径。",
        "clean_export_already_exists" => "外发纯净副本路径已存在文件，请更换路径或勾选允许覆盖。",
        "invalid_text_edit" => "纯文本写回内容格式无效，请检查行号与内容后重试。",
        "newline_injection_rejected" => "写回内容包含多余换行，可能破坏文件结构，已拒绝写入。",
        "line_too_long" => "写回单行内容过长，已超出允许上限，请缩短后重试。",
        "line_out_of_range" => "写回目标行号超出文件范围，请重新核对后再试。",
        "invalid_utf8" => "目标文件不是有效的 UTF-8 文本，无法执行文本写回。",
        "file_too_large" => "目标文件体积超过当前操作上限，已拒绝写回。",
        "symlink_target_rejected" | "symlink_blocked" | "symlink_not_allowed" => {
            "检测到符号链接或重解析点，为防止越界访问已拒绝操作。"
        }
        "state_dir_failed" => "状态目录读写失败，请检查状态目录权限后重试。",
        "writeback_owner_check_failed" | "writeback_owner_mismatch" => {
            "写回归属校验未通过，请刷新后重新预演再试。"
        }
        "writeback_backup_failed" => "写回前备份失败，原文件未被修改，请检查权限后重试。",
        "writeback_permissions_failed" => "文件权限设置未能完成，请检查目录权限后重试。",
        "writeback_replace_failed" => "替换目标文件失败，请检查文件是否被占用后重试。",
        "writeback_rollback_failed" => "写回失败且自动回滚未完成，请立即核对磁盘上的文件状态。",
        "writeback_tx_failed" => "写回事务执行失败，原文件未被修改，请稍后重试。",
        "read_failed" | "write_failed" => "文件读写失败，请确认文件存在且可访问后重试。",
        "invalid_target_path" | "invalid_path" => "目标路径格式无效，请使用工作区内的相对路径。",
        _ => return map_friendly_error(code, ""),
    }
    .to_owned()
}

#[cfg(feature = "directory")]
#[allow(dead_code)]
fn map_desktop_space_error(
    err: &DesktopSpaceError,
    default_code: &'static str,
) -> (u16, &'static str, String) {
    match err {
        DesktopSpaceError::NotCandidate(_) => (
            400,
            default_code,
            "所选路径属于您的工作文稿，不在可清理范围内；仅支持清理缓存、临时文件或已核验重复副本。"
                .to_owned(),
        ),
        DesktopSpaceError::Blocked { .. } => (
            400,
            default_code,
            "所选路径包含受保护文件，已禁止移入隔离区。".to_owned(),
        ),
        DesktopSpaceError::AlreadyQuarantined(_) => (
            400,
            default_code,
            "所选项目已在隔离区中或当前不可选择。".to_owned(),
        ),
        DesktopSpaceError::NoSelection => (
            400,
            default_code,
            "当前没有可操作的选择项，请先勾选需要处理的文件。".to_owned(),
        ),
        DesktopSpaceError::PathEscapesRoot(_) => (
            403,
            "path_escapes_root",
            "所选路径超出工作区授权范围，已拒绝操作。".to_owned(),
        ),
        DesktopSpaceError::ManifestMismatch => (
            409,
            default_code,
            "待处理文件在预演后已发生变化，请重新预演确认。".to_owned(),
        ),
        DesktopSpaceError::StaleCandidate(_) => (
            409,
            default_code,
            "待处理文件在预演后已发生变化，请重新预演确认。".to_owned(),
        ),
        DesktopSpaceError::RestoreTargetOccupied(_) => (
            409,
            default_code,
            "原位置已存在同名文件，请先在预演中勾选授权覆盖后再还原。".to_owned(),
        ),
        DesktopSpaceError::DestinationOccupied(_) => (
            409,
            default_code,
            "目标位置已存在同名文件，请调整目标路径或确认覆盖策略。".to_owned(),
        ),
        DesktopSpaceError::NothingToUndo => (
            400,
            default_code,
            "当前没有可撤销或还原的操作。".to_owned(),
        ),
        DesktopSpaceError::LedgerWriteFailed { .. } => (
            500,
            default_code,
            "状态记录写入失败，请检查状态目录权限后重试。".to_owned(),
        ),
        DesktopSpaceError::VerificationFailed(_) => (
            500,
            default_code,
            "操作结果校验失败，请刷新状态后重试。".to_owned(),
        ),
        DesktopSpaceError::Io(_) => (
            500,
            default_code,
            "文件操作未能完成，请检查目标文件状态后重试。".to_owned(),
        ),
        DesktopSpaceError::NotAnalyzed => (
            409,
            default_code,
            "当前尚未完成候选分析，请先执行分析后再操作。".to_owned(),
        ),
        DesktopSpaceError::NoPlanPrepared => (
            409,
            default_code,
            "尚未生成执行预演，请先完成预演后再确认。".to_owned(),
        ),
        DesktopSpaceError::Cancelled => (
            409,
            default_code,
            "操作已取消，未对文件进行修改。".to_owned(),
        ),
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let a_text = strip_verbatim_prefix(&a.to_string_lossy());
    let b_text = strip_verbatim_prefix(&b.to_string_lossy());
    if cfg!(windows) {
        a_text.eq_ignore_ascii_case(&b_text)
    } else {
        a_text == b_text
    }
}

fn next_request_id() -> String {
    let counter = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let timestamp = now_unix_ms();
    format!("gateway-{timestamp}-{counter}")
}

// ---------------------------------------------------------------------------
// View 3: search and time machine (directory feature)
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
fn handle_search_query(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let query = tri!(parse_req_str(sec, &body, "query"));
    let project_id = tri!(parse_opt_str(sec, &body, "project_id"));
    let include_deleted = tri!(parse_opt_bool(sec, &body, "include_deleted")).unwrap_or(false);
    let include_old_values =
        tri!(parse_opt_bool(sec, &body, "include_old_values")).unwrap_or(false);
    let limit = tri!(parse_opt_usize(sec, &body, "limit"))
        .unwrap_or(50)
        .min(500);

    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir.to_path_buf(),
        _ => {
            let safe_query = sec.redact_error(&query);
            return HttpResponse::ok_json(&json!({
                "ok": true,
                "query": safe_query,
                "hit_count": 0,
                "hits": [],
                "truncated": false,
            }));
        }
    };

    let pending_path = state_dir.join(PENDING_REMOVALS_FILE_NAME);
    match fs::symlink_metadata(&pending_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "pending_removals_unreadable",
                "待移除项目状态文件异常，暂无法完成检索，请稍后重试或检查状态目录。",
                true,
            )
        }
        Ok(meta) => {
            if is_symlink_or_reparse(&meta)
                || !meta.is_file()
                || meta.len() > MAX_PENDING_REMOVALS_BYTES
            {
                return redacted_error(
                    sec,
                    500,
                    "pending_removals_unreadable",
                    "待移除项目状态文件异常，暂无法完成检索，请稍后重试或检查状态目录。",
                    true,
                );
            }
            let bytes = match read_file_bytes_bounded(&pending_path, MAX_PENDING_REMOVALS_BYTES) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return redacted_error(
                        sec,
                        500,
                        "pending_removals_unreadable",
                        "待移除项目状态文件异常，暂无法完成检索，请稍后重试或检查状态目录。",
                        true,
                    )
                }
            };
            if serde_json::from_slice::<Value>(&bytes).is_err() {
                return redacted_error(
                    sec,
                    500,
                    "pending_removals_corrupt",
                    "待移除项目状态文件异常，暂无法完成检索，请稍后重试或检查状态目录。",
                    true,
                );
            }
        }
    }

    let registry =
        match WorkspaceRegistry::load_or_default(&state_dir.join(WORKSPACE_REGISTRY_FILE_NAME)) {
            Ok(registry) => registry,
            Err(_) => {
                return redacted_error(
                    sec,
                    500,
                    "registry_unavailable",
                    "工作区列表暂不可用，请稍后重试或检查状态目录。",
                    true,
                )
            }
        };
    let mut allowed_ids: BTreeSet<String> = BTreeSet::new();
    for project in &registry.projects {
        if sec.is_path_under_allowed_roots(&project.root_path) {
            allowed_ids.insert(project.id.clone());
        }
    }

    let hub = match WorkspaceSearchHub::open(state_dir) {
        Ok(hub) => hub,
        Err(err) => {
            return redacted_error(
                sec,
                500,
                "search_unavailable",
                &map_friendly_error("search_unavailable", &err.to_string()),
                true,
            )
        }
    };
    let result = match hub.search_authorized(
        &query,
        project_id.as_deref(),
        include_deleted,
        include_old_values,
        limit,
    ) {
        Ok(result) => result,
        Err(err) => {
            return redacted_error(
                sec,
                500,
                "search_failed",
                &map_friendly_error("search_failed", &err.to_string()),
                true,
            )
        }
    };
    let hits: Vec<Value> = result
        .hits
        .into_iter()
        .filter(|hit| allowed_ids.contains(hit.project_id.as_str()))
        .map(|hit| {
            json!({
                "project_id": hit.project_id,
                "rel_path": hit.rel_path,
                "source": hit.source,
                "snippet": hit.snippet,
                "score_or_rank": hit.score_or_rank,
                "content_digest": hit.content_digest,
            })
        })
        .collect();
    let hit_count = hits.len();
    let mut value = json!({
        "ok": true,
        "query": query,
        "hit_count": hit_count,
        "hits": hits,
        "truncated": result.truncated,
    });
    sec.redact_json_value(&mut value);
    HttpResponse::ok_json(&value)
}

#[cfg(feature = "directory")]
const MAX_PENDING_REMOVALS_BYTES: u64 = 4 * 1024 * 1024;

#[cfg(feature = "directory")]
const MAX_ANCHOR_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(feature = "directory")]
fn read_file_bytes_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, std::io::Error> {
    use std::io::Read;

    let metadata = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&metadata) || !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "path is not a regular file",
        ));
    }
    if metadata.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    Ok(buf)
}

#[cfg(feature = "directory")]
fn load_timeline_scope(
    sec: &SecurityContext,
    state_dir: &Path,
) -> Result<(WorkspaceRegistry, BTreeSet<String>), HttpResponse> {
    let registry = WorkspaceRegistry::load_or_default(
        &state_dir.join(WORKSPACE_REGISTRY_FILE_NAME),
    )
    .map_err(|_| {
        redacted_error(
            sec,
            500,
            "registry_unavailable",
            "工作区列表暂不可用，请稍后重试或检查状态目录。",
            true,
        )
    })?;
    let mut aliases = BTreeSet::new();
    for root in &sec.allowed_roots {
        for alias in derive_project_aliases(root) {
            aliases.insert(alias);
        }
    }
    Ok((registry, aliases))
}

#[cfg(feature = "directory")]
fn sanitize_segment_keep_underscore(name: &str) -> String {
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
    let trimmed = mapped.trim_matches('-');
    if trimmed.is_empty() {
        "root".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(feature = "directory")]
fn sanitize_segment_hyphen(name: &str) -> String {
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
    let trimmed = output.trim_matches('-');
    if trimmed.is_empty() {
        "workspace".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(feature = "directory")]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

#[cfg(feature = "directory")]
fn derive_project_aliases(root: &Path) -> BTreeSet<String> {
    let mut aliases = BTreeSet::new();
    let raw_display = root.to_string_lossy().into_owned();
    let stripped_display = strip_verbatim_prefix(&raw_display);
    let raw_variants = [
        raw_display.clone(),
        stripped_display.clone(),
        raw_display.replace('\\', "/"),
        stripped_display.replace('\\', "/"),
        raw_display
            .strip_prefix("\\\\?\\")
            .unwrap_or(raw_display.as_str())
            .to_owned(),
        raw_display
            .strip_prefix("\\\\?\\UNC\\")
            .map(|tail| format!(r"\\{tail}"))
            .unwrap_or_else(|| raw_display.clone()),
    ];
    let mut variants: Vec<String> = Vec::new();
    for variant in raw_variants {
        if !variants.contains(&variant) {
            variants.push(variant);
        }
    }
    let lowered: Vec<String> = variants
        .iter()
        .map(|variant| variant.to_ascii_lowercase())
        .collect();
    for variant in lowered {
        if !variants.contains(&variant) {
            variants.push(variant);
        }
    }
    let dir_name = root
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "workspace".to_owned());
    let cli_seg = sanitize_segment_keep_underscore(&dir_name).to_ascii_lowercase();
    let mcp_seg = sanitize_segment_hyphen(&dir_name);
    let mut hashes: Vec<u64> = Vec::new();
    for variant in &variants {
        let hash = fnv1a_64(variant.as_bytes());
        if !hashes.contains(&hash) {
            hashes.push(hash);
        }
    }
    for hash in hashes {
        aliases.insert(format!("proj-{hash:016x}"));
        aliases.insert(format!("proj-{cli_seg}-{hash:016x}"));
        aliases.insert(format!("proj-{mcp_seg}-{hash:016x}"));
        aliases.insert(format!("{hash:016x}"));
        aliases.insert(format!("{hash:x}"));
        aliases.insert(format!("project-{hash:016x}"));
        aliases.insert(format!("mcp-{hash:016x}"));
        aliases.insert(format!("mcp-{hash:x}"));
        aliases.insert(format!("mcp:{hash:016x}"));
    }
    aliases
}

#[cfg(feature = "directory")]
fn entry_belongs_to_allowed_roots(
    sec: &SecurityContext,
    state_dir: &Path,
    registry: &WorkspaceRegistry,
    allowed_aliases: &BTreeSet<String>,
    entry: &UnifiedTimelineEntry,
) -> bool {
    let anchor_path = state_dir.join("anchors").join(format!("{}.json", entry.id));
    match fs::symlink_metadata(&anchor_path) {
        Ok(metadata) => {
            if is_symlink_or_reparse(&metadata) || !metadata.is_file() {
                return false;
            }
            if metadata.len() > MAX_ANCHOR_MANIFEST_BYTES {
                return false;
            }
            let bytes = match read_file_bytes_bounded(&anchor_path, MAX_ANCHOR_MANIFEST_BYTES) {
                Ok(bytes) => bytes,
                Err(_) => return false,
            };
            let value = match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) => value,
                Err(_) => return false,
            };
            let map = match value {
                Value::Object(map) => map,
                _ => return false,
            };
            if map.contains_key("root_path") || map.contains_key("project_root") {
                let declared_root = match map
                    .get("root_path")
                    .or_else(|| map.get("project_root"))
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                {
                    Some(value) => value,
                    None => return false,
                };
                let declared_path = Path::new(declared_root);
                if !declared_path.is_absolute() {
                    return false;
                }
                if declared_path
                    .components()
                    .any(|component| matches!(component, std::path::Component::ParentDir))
                {
                    return false;
                }
                let src_path = match std::fs::canonicalize(declared_path) {
                    Ok(path) => path,
                    Err(_) => PathBuf::from(declared_root),
                };
                return sec.is_path_under_allowed_roots(&src_path);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    for project in &registry.projects {
        if project.id == entry.project_id {
            return match std::fs::canonicalize(&project.root_path) {
                Ok(canonical) => sec.is_path_under_allowed_roots(&canonical),
                Err(_) => false,
            };
        }
    }
    allowed_aliases.contains(&entry.project_id.to_ascii_lowercase())
}

#[cfg(feature = "directory")]
fn anchor_allowed(
    sec: &SecurityContext,
    state_dir: &Path,
    anchor_id: &str,
) -> Result<bool, HttpResponse> {
    let (registry, allowed_aliases) = load_timeline_scope(sec, state_dir)?;
    let machine = UnifiedTimeMachine::load_or_default(state_dir);
    for entry in machine.entries() {
        if entry.id == anchor_id {
            if matches!(&entry.kind, TimelineKind::QuarantineReceipt) {
                return Ok(false);
            }
            return Ok(entry_belongs_to_allowed_roots(
                sec,
                state_dir,
                &registry,
                &allowed_aliases,
                entry,
            ));
        }
    }
    Ok(false)
}

#[cfg(feature = "directory")]
fn handle_timemachine_anchors(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir,
        _ => return HttpResponse::ok_json(&json!({"ok": true, "anchors": []})),
    };
    let (registry, allowed_aliases) = tri!(load_timeline_scope(sec, state_dir));
    let machine = UnifiedTimeMachine::load_or_default(state_dir);
    let mut anchors: Vec<Value> = Vec::new();
    for entry in machine.entries() {
        if matches!(&entry.kind, TimelineKind::QuarantineReceipt) {
            continue;
        }
        if !entry_belongs_to_allowed_roots(sec, state_dir, &registry, &allowed_aliases, entry) {
            continue;
        }
        let kind = serde_json::to_value(entry.kind).unwrap_or(Value::Null);
        anchors.push(json!({
            "id": entry.id,
            "project_id": sec.redact_error(&entry.project_id),
            "project_name": sec.redact_error(&entry.project_name),
            "kind": kind,
            "label": sec.redact_error(&entry.label),
            "created_unix_ms": entry.created_unix_ms,
            "verified_object_count": entry.verified_object_count,
            "total_bytes": entry.total_bytes,
            "restorable": entry.verified_object_count > 0,
        }));
    }
    let count = anchors.len();
    HttpResponse::ok_json(&json!({"ok": true, "count": count, "anchors": anchors}))
}

#[cfg(feature = "directory")]
fn parse_restore_scope(
    sec: &SecurityContext,
    scope: Option<&str>,
    prefix: Option<String>,
    paths: Option<Vec<String>>,
) -> Result<RestoreScope, HttpResponse> {
    let mode = scope.unwrap_or("full").to_ascii_lowercase();
    match mode.as_str() {
        "full" => Ok(RestoreScope::FullTree),
        "subtree" => {
            let raw = match prefix {
                Some(value) if !value.is_empty() => value,
                _ => {
                    return Err(redacted_error(
                        sec,
                        400,
                        "invalid_request",
                        "按子目录恢复时，必须提供非空的路径前缀。",
                        true,
                    ))
                }
            };
            let clean = validate_safe_rel_path(&raw).map_err(|err| path_error(sec, &err))?;
            Ok(RestoreScope::Subtree { prefix: clean })
        }
        "selected" => {
            let raw_paths = match paths {
                Some(values) if !values.is_empty() => values,
                _ => {
                    return Err(redacted_error(
                        sec,
                        400,
                        "invalid_request",
                        "按选中文件恢复时，文件列表不能为空。",
                        true,
                    ))
                }
            };
            let mut clean_paths = Vec::with_capacity(raw_paths.len());
            for raw in raw_paths {
                let clean = validate_safe_rel_path(&raw).map_err(|err| path_error(sec, &err))?;
                clean_paths.push(clean);
            }
            Ok(RestoreScope::SelectedPaths { paths: clean_paths })
        }
        _ => Err(redacted_error(
            sec,
            400,
            "invalid_request",
            "恢复范围参数无效，仅支持整体、子目录或选中文件。",
            true,
        )),
    }
}

#[cfg(feature = "directory")]
fn collect_timemachine_conflicts(
    sec: &SecurityContext,
    dest_dir: &Path,
    conflict_paths: &[String],
) -> Result<BTreeMap<String, String>, HttpResponse> {
    let mut revisions = BTreeMap::new();
    for rel in conflict_paths {
        let clean = match validate_safe_rel_path(rel) {
            Ok(clean) => clean,
            Err(_) => continue,
        };
        let full = dest_dir.join(&clean);
        let metadata = match fs::symlink_metadata(&full) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if is_symlink_or_reparse(&metadata) || !metadata.is_file() {
            continue;
        }
        let (revision, _) = hash_file_bounded(sec, &full, MAX_HASH_FILE_BYTES, "256 MiB")?;
        revisions.insert(clean, revision.0);
    }
    Ok(revisions)
}

#[cfg(feature = "directory")]
fn timemachine_canonical(
    anchor_id: &str,
    root_index: Option<usize>,
    dest_clean: &str,
    scope: &RestoreScope,
    expected_revisions: &BTreeMap<String, String>,
    overwrite_newer_edits: bool,
) -> Value {
    let (scope_name, prefix, paths) = match scope {
        RestoreScope::FullTree => ("full", Value::Null, Value::Null),
        RestoreScope::Subtree { prefix } => ("subtree", Value::String(prefix.clone()), Value::Null),
        RestoreScope::SelectedPaths { paths } => ("selected", Value::Null, json!(paths)),
    };
    json!({
        "anchor_id": anchor_id,
        "root_index": root_index.unwrap_or(0),
        "dest_rel": dest_clean,
        "scope": scope_name,
        "prefix": prefix,
        "paths": paths,
        "expected_revisions": expected_revisions,
        "overwrite_newer_edits": overwrite_newer_edits,
    })
}

#[cfg(feature = "directory")]
fn handle_timemachine_preview(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let anchor_id = tri!(parse_req_str(sec, &body, "anchor_id"));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let dest_rel = tri!(parse_opt_str(sec, &body, "dest_rel"));
    let scope_raw = tri!(parse_opt_str(sec, &body, "scope"));
    let prefix = tri!(parse_opt_str(sec, &body, "prefix"));
    let paths = tri!(parse_string_vec(sec, &body, "paths"));
    let expected_revisions = tri!(parse_string_map(sec, &body, "expected_revisions"));

    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir,
        _ => {
            return redacted_error(
                sec,
                503,
                "state_dir_unavailable",
                "状态目录暂不可用，请检查本地存储配置后重试。",
                true,
            )
        }
    };
    if !tri!(anchor_allowed(sec, state_dir, &anchor_id)) {
        return redacted_error(
            sec,
            403,
            "anchor_forbidden",
            "当前会话无权访问该恢复点，请确认项目范围后重试。",
            true,
        );
    }
    let (dest_dir, _, dest_clean) = tri_path!(
        sec.confine_dir_under_roots(root_index, dest_rel.as_deref()),
        sec
    );
    let scope = tri!(parse_restore_scope(
        sec,
        scope_raw.as_deref(),
        prefix,
        paths
    ));

    let machine = UnifiedTimeMachine::load_or_default(state_dir);
    let base_preview = match machine
        .preview_checkpoint_restore_with_scope(&anchor_id, &dest_dir, &scope, None, None)
    {
        Ok(preview) => preview,
        Err(err) => {
            return redacted_error(
                sec,
                400,
                "restore_preview_failed",
                &map_friendly_error("restore_preview_failed", &err.to_string()),
                true,
            )
        }
    };
    let conflict_revisions = tri!(collect_timemachine_conflicts(
        sec,
        &dest_dir,
        &base_preview.conflict_paths
    ));

    let mut authorized_str: BTreeMap<String, String> = BTreeMap::new();
    let mut authorized_rev: BTreeMap<String, ContentRevision> = BTreeMap::new();
    if let Some(map) = expected_revisions {
        for (raw_rel, raw_rev) in map {
            let clean = tri_path!(validate_safe_rel_path(&raw_rel), sec);
            let parsed_rev = tri!(parse_content_revision(sec, &raw_rev));
            match conflict_revisions.get(&clean) {
                None => {
                    return redacted_error(
                        sec,
                        403,
                        "overwrite_not_in_conflict_set",
                        "请求覆盖的路径不在本次恢复预演的冲突范围内，已拒绝越权授权。",
                        true,
                    )
                }
                Some(live_rev) if live_rev.as_str() != parsed_rev.as_str() => {
                    return redacted_error(
                        sec,
                        409,
                        "revision_mismatch",
                        "目标文件修订号与当前磁盘内容不一致，请重新预演获取最新修订号。",
                        true,
                    )
                }
                Some(_) => {
                    authorized_str.insert(clean.clone(), parsed_rev.0.clone());
                    authorized_rev.insert(clean, parsed_rev);
                }
            }
        }
    }

    let effective_preview = if authorized_rev.is_empty() {
        base_preview
    } else {
        let authorization = RestoreAuthorization {
            overwrite_newer_edits: true,
            authorized_overwrites: authorized_rev,
        };
        match machine.preview_checkpoint_restore_with_scope(
            &anchor_id,
            &dest_dir,
            &scope,
            Some(&authorization),
            None,
        ) {
            Ok(preview) => preview,
            Err(err) => {
                return redacted_error(
                    sec,
                    400,
                    "restore_preview_failed",
                    &map_friendly_error("restore_preview_failed", &err.to_string()),
                    true,
                )
            }
        }
    };

    let has_unauthorized_conflicts = conflict_revisions
        .keys()
        .any(|key| !authorized_str.contains_key(key));
    let blocked = effective_preview.blocked || has_unauthorized_conflicts;
    let overwrite_newer_edits = !authorized_str.is_empty();

    let mut preview_val = match serde_json::to_value(&effective_preview) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "恢复预览结果序列化异常，请稍后重试。",
                true,
            )
        }
    };
    sec.redact_json_value(&mut preview_val);
    let confirm_token_val = if blocked {
        Value::Null
    } else {
        let canonical = timemachine_canonical(
            &anchor_id,
            root_index,
            &dest_clean,
            &scope,
            &authorized_str,
            overwrite_newer_edits,
        );
        Value::String(sec.confirm_tokens.issue("timemachine.restore", &canonical))
    };
    HttpResponse::ok_json(&json!({
        "ok": true,
        "anchor_id": anchor_id,
        "blocked": blocked,
        "has_unauthorized_conflicts": has_unauthorized_conflicts,
        "conflict_revisions": conflict_revisions,
        "preview": preview_val,
        "confirm_token": confirm_token_val,
    }))
}

#[cfg(feature = "directory")]
fn handle_timemachine_restore(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let anchor_id = tri!(parse_req_str(sec, &body, "anchor_id"));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let dest_rel = tri!(parse_opt_str(sec, &body, "dest_rel"));
    let scope_raw = tri!(parse_opt_str(sec, &body, "scope"));
    let prefix = tri!(parse_opt_str(sec, &body, "prefix"));
    let paths = tri!(parse_string_vec(sec, &body, "paths"));
    let expected_revisions = tri!(parse_string_map(sec, &body, "expected_revisions"));
    let confirm_token = tri!(parse_opt_str(sec, &body, "confirm_token"));

    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir,
        _ => {
            return redacted_error(
                sec,
                503,
                "state_dir_unavailable",
                "状态目录暂不可用，请检查本地存储配置后重试。",
                true,
            )
        }
    };
    if !tri!(anchor_allowed(sec, state_dir, &anchor_id)) {
        return redacted_error(
            sec,
            403,
            "anchor_forbidden",
            "当前会话无权访问该恢复点，请确认项目范围后重试。",
            true,
        );
    }
    let (dest_dir, _, dest_clean) = tri_path!(
        sec.confine_dir_under_roots(root_index, dest_rel.as_deref()),
        sec
    );
    let scope = tri!(parse_restore_scope(
        sec,
        scope_raw.as_deref(),
        prefix,
        paths
    ));

    let mut authorized_str: BTreeMap<String, String> = BTreeMap::new();
    let mut authorized_rev: BTreeMap<String, ContentRevision> = BTreeMap::new();
    if let Some(map) = expected_revisions {
        for (raw_rel, raw_revision) in map {
            let clean = tri_path!(validate_safe_rel_path(&raw_rel), sec);
            let revision = tri!(parse_content_revision(sec, &raw_revision));
            authorized_str.insert(clean.clone(), revision.0.clone());
            authorized_rev.insert(clean, revision);
        }
    }
    let overwrite_newer_edits = !authorized_str.is_empty();
    let canonical = timemachine_canonical(
        &anchor_id,
        root_index,
        &dest_clean,
        &scope,
        &authorized_str,
        overwrite_newer_edits,
    );
    tri_confirm!(
        sec.confirm_tokens
            .consume(confirm_token.as_deref(), "timemachine.restore", &canonical),
        sec
    );

    let machine = UnifiedTimeMachine::load_or_default(state_dir);
    let current_preview = match machine
        .preview_checkpoint_restore_with_scope(&anchor_id, &dest_dir, &scope, None, None)
    {
        Ok(preview) => preview,
        Err(err) => {
            return redacted_error(
                sec,
                400,
                "restore_preview_failed",
                &map_friendly_error("restore_preview_failed", &err.to_string()),
                true,
            )
        }
    };
    let live_conflicts = tri!(collect_timemachine_conflicts(
        sec,
        &dest_dir,
        &current_preview.conflict_paths
    ));
    for (clean, expected_revision) in &authorized_str {
        match live_conflicts.get(clean) {
            None => {
                return redacted_error(
                    sec,
                    403,
                    "overwrite_not_in_conflict_set",
                    "授权覆盖路径超出当前恢复冲突范围，恢复已中止且未写入任何文件。",
                    true,
                )
            }
            Some(live_revision) if live_revision.as_str() != expected_revision.as_str() => {
                return redacted_error(
                    sec,
                    409,
                    "revision_mismatch",
                    "目标文件在预演后发生变化，请重新预演确认。",
                    true,
                )
            }
            Some(_) => {}
        }
    }
    if live_conflicts
        .keys()
        .any(|key| !authorized_str.contains_key(key))
    {
        return redacted_error(
            sec,
            409,
            "conflict_unauthorized",
            "目标目录存在未授权覆盖的较新修改，恢复已中止且未写入任何文件。",
            true,
        );
    }

    let authorization = RestoreAuthorization {
        overwrite_newer_edits,
        authorized_overwrites: authorized_rev,
    };
    let auth_opt = if overwrite_newer_edits {
        Some(&authorization)
    } else {
        None
    };

    let outcome =
        match machine.restore_checkpoint_with_scope(&anchor_id, &dest_dir, &scope, auth_opt) {
            Ok(outcome) => outcome,
            Err(err) => {
                return redacted_error(
                    sec,
                    409,
                    "restore_failed",
                    &map_friendly_error("restore_failed", &err.to_string()),
                    false,
                )
            }
        };
    let restored_count = outcome.verified_entries.len();
    let skipped_count = outcome.skipped_already_present.len();
    let conflict_count = authorized_str.len();
    let mut measured_total_bytes: Option<u64> = Some(0);
    for rel in &outcome.verified_entries {
        match fs::symlink_metadata(dest_dir.join(rel.as_str())) {
            Ok(metadata) if !is_symlink_or_reparse(&metadata) && metadata.is_file() => {
                if let Some(acc) = measured_total_bytes.as_mut() {
                    *acc = acc.saturating_add(metadata.len());
                }
            }
            _ => {
                measured_total_bytes = None;
                break;
            }
        }
    }
    let bytes_measured = measured_total_bytes.is_some();
    let total_bytes_val = match measured_total_bytes {
        Some(bytes) => json!(bytes),
        None => Value::Null,
    };
    let (status, status_label) = if restored_count == 0 && skipped_count == 0 {
        ("no_change", "未写入")
    } else if restored_count > 0
        && skipped_count == 0
        && outcome.verified_complete
        && outcome.missing_originals.is_empty()
    {
        ("restored", "已恢复")
    } else {
        ("partial_skipped", "部分跳过")
    };
    let mut outcome_val = match serde_json::to_value(&outcome) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "恢复结果序列化异常，请刷新列表核对磁盘实际状态。",
                false,
            )
        }
    };
    sec.redact_json_value(&mut outcome_val);
    HttpResponse::ok_json(&json!({
        "ok": true,
        "anchor_id": anchor_id,
        "outcome": outcome_val,
        "restored_count": restored_count,
        "total_bytes": total_bytes_val,
        "bytes_measured": bytes_measured,
        "skipped_count": skipped_count,
        "conflict_count": conflict_count,
        "status": status,
        "status_label": status_label,
        "no_files_modified": restored_count == 0,
    }))
}

// ---------------------------------------------------------------------------
// View 4: storage cleanup and quarantine (directory feature)
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
fn handle_storage_scan(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let rel_dir = tri!(parse_opt_str(sec, &body, "rel_dir"));
    let _include_residuals = tri!(parse_opt_bool(sec, &body, "include_residuals"));
    let (target_dir, _, _) = tri_path!(
        sec.confine_dir_under_roots(root_index, rel_dir.as_deref()),
        sec
    );
    let mut config = StorageScanConfig::new(&target_dir);
    config.redact_paths = true;
    let report = match scan_storage_readonly(&config) {
        Ok(report) => report,
        Err(err) => {
            return redacted_error(
                sec,
                500,
                "storage_scan_failed",
                &map_friendly_error("storage_scan_failed", &err.to_string()),
                true,
            )
        }
    };
    let mut report_val = match serde_json::to_value(&report) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "存储扫描结果序列化异常，请稍后重试。",
                true,
            )
        }
    };
    sec.redact_json_value(&mut report_val);
    HttpResponse::ok_json(&json!({"ok": true, "read_only": true, "report": report_val}))
}

#[cfg(feature = "directory")]
fn is_excluded_dup_candidate(rel: &str, bytes: u64, min_bytes: u64, include_hidden: bool) -> bool {
    if bytes < min_bytes {
        return true;
    }
    if is_sensitive_rel_path(rel) {
        return true;
    }
    for component in rel.split(['/', '\\']) {
        if component.is_empty() || component == "." || component == ".." {
            continue;
        }
        if component.eq_ignore_ascii_case(".git") {
            return true;
        }
        if component.starts_with('.') && !include_hidden {
            return true;
        }
    }
    false
}

#[cfg(feature = "directory")]
pub(crate) fn combine_dup_completeness(report_complete: bool, walk_complete: bool) -> (bool, bool) {
    let complete = report_complete && walk_complete;
    (complete, !complete)
}

#[cfg(feature = "directory")]
fn handle_storage_dup(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let rel_dir = tri!(parse_opt_str(sec, &body, "rel_dir"));
    let min_bytes = tri!(parse_opt_u64(sec, &body, "min_bytes")).unwrap_or(0);
    let include_hidden = tri!(parse_opt_bool(sec, &body, "include_hidden")).unwrap_or(false);
    let (_, target_dir, _) = tri_path!(
        sec.confine_dir_under_roots(root_index, rel_dir.as_deref()),
        sec
    );
    let (scanned, walk_complete) = scan_real_directory_for_workspace(&target_dir);
    let mut filtered = Vec::new();
    for entry in scanned {
        if is_excluded_dup_candidate(
            entry.rel_path.as_str(),
            entry.logical_bytes,
            min_bytes,
            include_hidden,
        ) {
            continue;
        }
        filtered.push(entry);
    }
    let report = discover_exact_duplicates_streaming(
        &target_dir,
        &filtered,
        DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
    );
    let reclaimable_min: u64 = report.groups.iter().fold(0u64, |acc, group| {
        acc.saturating_add(group.reclaimable_min_bytes)
    });
    let reclaimable_max: u64 = report.groups.iter().fold(0u64, |acc, group| {
        acc.saturating_add(group.reclaimable_max_bytes)
    });
    let mut report_val = match serde_json::to_value(&report) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "重复文件结果序列化异常，请稍后重试。",
                true,
            )
        }
    };
    sec.redact_json_value(&mut report_val);
    let report_complete = report_val
        .get("complete")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (complete, coverage_incomplete) = combine_dup_completeness(report_complete, walk_complete);
    let coverage_notice = if coverage_incomplete {
        Some("目录遍历或读取受限，本次查重覆盖不完整，结果仅供参考。")
    } else {
        None
    };
    let groups = report_val
        .get("groups")
        .cloned()
        .unwrap_or(Value::Array(Vec::new()));
    let scanned_candidates = report_val
        .get("scanned_candidates")
        .cloned()
        .unwrap_or(json!(filtered.len()));
    let group_count = report_val
        .get("group_count")
        .cloned()
        .unwrap_or(json!(groups
            .as_array()
            .map(|items| items.len())
            .unwrap_or(0)));
    HttpResponse::ok_json(&json!({
        "ok": true,
        "read_only": true,
        "complete": complete,
        "walk_complete": walk_complete,
        "coverage_incomplete": coverage_incomplete,
        "coverage_notice": coverage_notice,
        "scanned_candidates": scanned_candidates,
        "group_count": group_count,
        "reclaimable_min_bytes": reclaimable_min,
        "reclaimable_max_bytes": reclaimable_max,
        "groups": groups,
    }))
}

#[cfg(feature = "directory")]
fn open_desktop_flow(
    sec: &SecurityContext,
    root_index: Option<usize>,
    state_dir: &Path,
) -> Result<DesktopSpaceFlow, HttpResponse> {
    let (_, root_dir, _) = sec
        .confine_dir_under_roots(root_index, None)
        .map_err(|err| path_error(sec, &err))?;
    let mut config = DesktopSpaceConfig::new(
        root_dir,
        state_dir.join("quarantine"),
        now_unix_secs() as i64,
    );
    config.savings_ledger_path = Some(state_dir.join("savings_ledger.json"));
    DesktopSpaceFlow::open(config).map_err(|err| {
        let (status, code, message) = map_desktop_space_error(&err, "quarantine_unavailable");
        redacted_error(sec, status, code, &message, true)
    })
}

#[cfg(feature = "directory")]
const GATEWAY_QUARANTINE_BATCHES_FILE: &str = "gateway_quarantine_batches.json";
#[cfg(feature = "directory")]
const MAX_QUARANTINE_BATCHES_BYTES: u64 = 4 * 1024 * 1024;

#[cfg(feature = "directory")]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct GatewayQuarantineBatch {
    batch_id: String,
    root_key: String,
    paths: Vec<String>,
}

#[cfg(feature = "directory")]
fn quarantine_root_key(root_dir: &Path) -> String {
    let raw = root_dir.to_string_lossy();
    let stripped = strip_verbatim_prefix(raw.as_ref());
    let normalized = stripped.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(feature = "directory")]
fn quarantine_batch_state_invalid(sec: &SecurityContext) -> HttpResponse {
    redacted_error(
        sec,
        500,
        "quarantine_batch_state_invalid",
        "隔离区批次状态文件异常，暂无法确认还原范围，请检查状态目录。",
        true,
    )
}

#[cfg(feature = "directory")]
fn quarantine_batch_write_failed(sec: &SecurityContext) -> HttpResponse {
    redacted_error(
        sec,
        500,
        "quarantine_batch_write_failed",
        "隔离批次状态写入失败，请检查状态目录权限与磁盘空间。",
        false,
    )
}

#[cfg(feature = "directory")]
fn quarantine_batches_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

#[cfg(feature = "directory")]
fn load_quarantine_batches_unlocked(
    sec: &SecurityContext,
    state_dir: &Path,
) -> Result<Vec<GatewayQuarantineBatch>, HttpResponse> {
    let path = state_dir.join(GATEWAY_QUARANTINE_BATCHES_FILE);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(quarantine_batch_state_invalid(sec)),
    };
    if is_symlink_or_reparse(&metadata)
        || !metadata.is_file()
        || metadata.len() > MAX_QUARANTINE_BATCHES_BYTES
    {
        return Err(quarantine_batch_state_invalid(sec));
    }
    let file = std::fs::File::open(&path).map_err(|_| quarantine_batch_state_invalid(sec))?;
    let mut limited = std::io::Read::take(file, MAX_QUARANTINE_BATCHES_BYTES.saturating_add(1));
    let mut raw = Vec::new();
    std::io::Read::read_to_end(&mut limited, &mut raw)
        .map_err(|_| quarantine_batch_state_invalid(sec))?;
    if raw.len() as u64 > MAX_QUARANTINE_BATCHES_BYTES {
        return Err(quarantine_batch_state_invalid(sec));
    }
    serde_json::from_slice::<Vec<GatewayQuarantineBatch>>(&raw)
        .map_err(|_| quarantine_batch_state_invalid(sec))
}

#[cfg(feature = "directory")]
fn load_quarantine_batches(
    sec: &SecurityContext,
    state_dir: &Path,
) -> Result<Vec<GatewayQuarantineBatch>, HttpResponse> {
    let _guard = quarantine_batches_lock()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    load_quarantine_batches_unlocked(sec, state_dir)
}

#[cfg(feature = "directory")]
fn replace_file_with_bak_using<F>(
    temp: &Path,
    target: &Path,
    bak: &Path,
    mut rename_fn: F,
) -> Result<(), ()>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    if rename_fn(temp, target).is_ok() {
        return Ok(());
    }
    match fs::symlink_metadata(target) {
        Ok(metadata) => {
            if is_symlink_or_reparse(&metadata) || !metadata.is_file() {
                let _ = fs::remove_file(temp);
                return Err(());
            }
            if fs::symlink_metadata(bak).is_ok() {
                let _ = fs::remove_file(temp);
                return Err(());
            }
            if rename_fn(target, bak).is_err() {
                let _ = fs::remove_file(temp);
                return Err(());
            }
            if rename_fn(temp, target).is_err() {
                let _ = rename_fn(bak, target);
                let _ = fs::remove_file(temp);
                return Err(());
            }
            let _ = fs::remove_file(bak);
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if rename_fn(temp, target).is_err() {
                let _ = fs::remove_file(temp);
                return Err(());
            }
            Ok(())
        }
        Err(_) => {
            let _ = fs::remove_file(temp);
            Err(())
        }
    }
}

#[cfg(feature = "directory")]
fn append_quarantine_batch(
    sec: &SecurityContext,
    state_dir: &Path,
    root_dir: &Path,
    batch_id: String,
    paths: Vec<String>,
    active_paths: &BTreeSet<String>,
) -> Result<(), HttpResponse> {
    let _guard = quarantine_batches_lock()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    super::security::ensure_owner_only_dir(state_dir)
        .map_err(|_| quarantine_batch_write_failed(sec))?;
    let mut batches = load_quarantine_batches_unlocked(sec, state_dir).map_err(|_| {
        redacted_error(
            sec,
            500,
            "quarantine_batch_state_invalid",
            "隔离区批次状态文件异常，暂无法确认还原范围，请检查状态目录。",
            false,
        )
    })?;
    let root_key = quarantine_root_key(root_dir);
    batches.push(GatewayQuarantineBatch {
        batch_id,
        root_key: root_key.clone(),
        paths,
    });
    let mut payload =
        serde_json::to_vec(&batches).map_err(|_| quarantine_batch_write_failed(sec))?;
    if payload.len() as u64 > MAX_QUARANTINE_BATCHES_BYTES {
        let last_index = batches.len().saturating_sub(1);
        let mut kept = Vec::with_capacity(batches.len());
        for (index, batch) in batches.into_iter().enumerate() {
            let is_new = index == last_index;
            let is_inactive_historical = !is_new
                && batch.root_key == root_key
                && !batch.paths.iter().any(|path| active_paths.contains(path));
            if is_new || !is_inactive_historical {
                kept.push(batch);
            }
        }
        batches = kept;
        payload = serde_json::to_vec(&batches).map_err(|_| quarantine_batch_write_failed(sec))?;
        if payload.len() as u64 > MAX_QUARANTINE_BATCHES_BYTES {
            return Err(quarantine_batch_write_failed(sec));
        }
    }
    let target = state_dir.join(GATEWAY_QUARANTINE_BATCHES_FILE);
    static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let counter = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp = state_dir.join(format!(
        ".gateway_quarantine_batches.tmp_{}_{}",
        std::process::id(),
        counter
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|_| quarantine_batch_write_failed(sec))?;
    if std::io::Write::write_all(&mut file, &payload).is_err() || file.sync_all().is_err() {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(quarantine_batch_write_failed(sec));
    }
    drop(file);
    let bak = state_dir.join(format!(
        ".gateway_quarantine_batches.bak_{}_{}",
        std::process::id(),
        counter
    ));
    replace_file_with_bak_using(&temp, &target, &bak, |from, to| fs::rename(from, to))
        .map_err(|()| quarantine_batch_write_failed(sec))?;
    Ok(())
}

#[cfg(feature = "directory")]
fn handle_quarantine_list(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let root_index = match req.query.get("root_index") {
        None => None,
        Some(raw) => match raw.parse::<usize>() {
            Ok(index) => Some(index),
            Err(_) => {
                return redacted_error(
                    sec,
                    400,
                    "invalid_request",
                    "查询参数 `root_index` 必须为非负整数。",
                    true,
                )
            }
        },
    };
    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir,
        _ => {
            return HttpResponse::ok_json(&json!({
                "ok": true,
                "active_count": 0,
                "total_bytes": 0,
                "entries": [],
            }))
        }
    };
    let flow = tri!(open_desktop_flow(sec, root_index, state_dir));
    let mut entries: Vec<Value> = Vec::new();
    let mut total_bytes: u64 = 0;
    for record in flow.journal_records() {
        if record.undone || record.purged {
            continue;
        }
        total_bytes = total_bytes.saturating_add(record.bytes);
        entries.push(json!({
            "rel_path": sec.redact_error(&record.rel_path),
            "quarantine_rel": sec.redact_error(&record.quarantine_rel),
            "bytes": record.bytes,
            "original_revision": record.original_revision.as_ref().map(|r| r.as_str()),
        }));
    }
    let active_count = entries.len();
    HttpResponse::ok_json(&json!({
        "ok": true,
        "active_count": active_count,
        "total_bytes": total_bytes,
        "entries": entries,
    }))
}

#[cfg(feature = "directory")]
fn resolve_quarantine_targets<'a, I>(
    sec: &SecurityContext,
    paths: Option<&[String]>,
    ids: Option<&[String]>,
    active: I,
) -> Result<(BTreeSet<String>, bool), HttpResponse>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut requested_paths: Vec<String> = Vec::new();
    if let Some(raw_paths) = paths {
        for raw in raw_paths {
            let clean = validate_safe_rel_path(raw).map_err(|err| path_error(sec, &err))?;
            if is_sensitive_rel_path(&clean) {
                return Err(redacted_error(
                    sec,
                    400,
                    "sensitive_path",
                    "敏感路径不允许进行隔离区操作。",
                    true,
                ));
            }
            requested_paths.push(clean);
        }
    }
    let mut requested_ids: Vec<String> = Vec::new();
    if let Some(raw_ids) = ids {
        for raw in raw_ids {
            let clean = validate_safe_rel_path(raw).map_err(|err| path_error(sec, &err))?;
            if is_sensitive_rel_path(&clean) {
                return Err(redacted_error(
                    sec,
                    400,
                    "sensitive_path",
                    "敏感路径不允许进行隔离区操作。",
                    true,
                ));
            }
            requested_ids.push(clean);
        }
    }
    let has_filters = !requested_paths.is_empty() || !requested_ids.is_empty();
    if !has_filters {
        return Ok((BTreeSet::new(), false));
    }
    let active_pairs: Vec<(&'a str, &'a str)> = active.into_iter().collect();
    let mut targets = BTreeSet::new();
    for path in &requested_paths {
        let matched = active_pairs
            .iter()
            .any(|(rel_path, _)| *rel_path == path.as_str());
        if !matched {
            return Err(redacted_error(
                sec,
                400,
                "quarantine_item_not_found",
                "未找到指定的隔离区项目，请刷新列表后重试。",
                true,
            ));
        }
        targets.insert(path.clone());
    }
    for id in &requested_ids {
        let mut matched = false;
        for (rel_path, quarantine_rel) in &active_pairs {
            if *rel_path == id.as_str() || *quarantine_rel == id.as_str() {
                targets.insert((*rel_path).to_owned());
                matched = true;
            }
        }
        if !matched {
            return Err(redacted_error(
                sec,
                400,
                "quarantine_item_not_found",
                "未找到指定的隔离区项目，请刷新列表后重试。",
                true,
            ));
        }
    }
    Ok((targets, true))
}

#[cfg(feature = "directory")]
const MAX_DIR_PREVIEW_DEPTH: usize = 64;
#[cfg(feature = "directory")]
const MAX_DIR_PREVIEW_ENTRIES: usize = 10_000;
#[cfg(feature = "directory")]
const MAX_DIR_PREVIEW_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

#[cfg(feature = "directory")]
struct DirPreviewBudget {
    max_depth: usize,
    max_entries: usize,
    max_total_bytes: u64,
    seen_entries: usize,
    total_bytes: u64,
    truncated: bool,
}

#[cfg(feature = "directory")]
fn map_stage_confine_error(sec: &SecurityContext, err: PathGuardError) -> HttpResponse {
    match err {
        PathGuardError::SymlinkBlocked(_) | PathGuardError::EscapesRoot(_) => redacted_error(
            sec,
            403,
            "path_escapes_root",
            "目标路径超出已授权工作区范围，已拒绝访问。",
            true,
        ),
        PathGuardError::NotFound(_) => redacted_error(
            sec,
            404,
            "path_not_found",
            "未找到指定路径，请确认文件或目录是否存在。",
            true,
        ),
        other => path_error(sec, &other),
    }
}

#[cfg(feature = "directory")]
fn confine_stage_target(
    sec: &SecurityContext,
    root_index: Option<usize>,
    root_dir: &Path,
    clean_rel: &str,
) -> Result<(PathBuf, fs::Metadata), HttpResponse> {
    let canon_root = fs::canonicalize(root_dir).map_err(|_| {
        redacted_error(
            sec,
            403,
            "path_escapes_root",
            "目标路径超出已授权工作区范围，已拒绝访问。",
            true,
        )
    })?;
    let mut current = canon_root.clone();
    let mut leaf_meta: Option<fs::Metadata> = None;
    let segment_count = clean_rel.split('/').count();
    for (index, segment) in clean_rel.split('/').enumerate() {
        current.push(segment);
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(redacted_error(
                    sec,
                    404,
                    "path_not_found",
                    "未找到指定路径，请确认文件或目录是否存在。",
                    true,
                ))
            }
            Err(_) => {
                return Err(redacted_error(
                    sec,
                    403,
                    "path_escapes_root",
                    "目标路径超出已授权工作区范围，已拒绝访问。",
                    true,
                ))
            }
        };
        if is_symlink_or_reparse(&meta) {
            return Err(redacted_error(
                sec,
                403,
                "path_escapes_root",
                "目标路径包含符号链接或重解析点，超出已授权工作区范围，已拒绝操作。",
                true,
            ));
        }
        if index + 1 < segment_count && !meta.is_dir() {
            return Err(redacted_error(
                sec,
                404,
                "path_not_found",
                "未找到指定路径，请确认文件或目录是否存在。",
                true,
            ));
        }
        leaf_meta = Some(meta);
    }
    let leaf_meta = match leaf_meta {
        Some(meta) => meta,
        None => {
            return Err(redacted_error(
                sec,
                404,
                "path_not_found",
                "未找到指定路径，请确认文件或目录是否存在。",
                true,
            ))
        }
    };
    let canon_target = match fs::canonicalize(&current) {
        Ok(path) => path,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(redacted_error(
                sec,
                404,
                "path_not_found",
                "未找到指定路径，请确认文件或目录是否存在。",
                true,
            ))
        }
        Err(_) => {
            return Err(redacted_error(
                sec,
                403,
                "path_escapes_root",
                "目标路径超出已授权工作区范围，已拒绝访问。",
                true,
            ))
        }
    };
    if !canon_target.starts_with(&canon_root) {
        return Err(redacted_error(
            sec,
            403,
            "path_escapes_root",
            "目标路径超出已授权工作区范围，已拒绝访问。",
            true,
        ));
    }
    let confined_path = if leaf_meta.is_file() {
        match sec.confine_existing_file(root_index, clean_rel) {
            Ok((_, path, _)) => path,
            Err(err) => return Err(map_stage_confine_error(sec, err)),
        }
    } else if leaf_meta.is_dir() {
        match sec.confine_dir_under_roots(root_index, Some(clean_rel)) {
            Ok((_, dir, _)) => dir,
            Err(err) => return Err(map_stage_confine_error(sec, err)),
        }
    } else {
        return Err(redacted_error(
            sec,
            400,
            "unsupported_path",
            "指定路径不是常规文件或目录，无法移入隔离区。",
            true,
        ));
    };
    if !confined_path.starts_with(&canon_root) {
        return Err(redacted_error(
            sec,
            403,
            "path_escapes_root",
            "目标路径超出已授权工作区范围，已拒绝访问。",
            true,
        ));
    }
    Ok((confined_path, leaf_meta))
}

#[cfg(feature = "directory")]
fn collect_stage_preview(
    sec: &SecurityContext,
    root_index: Option<usize>,
    root_dir: &Path,
    clean_rel: &str,
    budget: &mut DirPreviewBudget,
) -> Result<(u64, BTreeMap<String, String>), HttpResponse> {
    let (full, metadata) = confine_stage_target(sec, root_index, root_dir, clean_rel)?;
    if budget.seen_entries >= budget.max_entries || budget.total_bytes >= budget.max_total_bytes {
        budget.truncated = true;
        return Ok((0, BTreeMap::new()));
    }
    let mut total_bytes: u64 = 0;
    let mut revisions: BTreeMap<String, String> = BTreeMap::new();
    if metadata.is_file() {
        budget.seen_entries += 1;
        if budget.total_bytes.saturating_add(metadata.len()) > budget.max_total_bytes
            && budget.seen_entries > 1
        {
            budget.truncated = true;
            return Ok((0, BTreeMap::new()));
        }
        let (rev, bytes) = hash_file_bounded(sec, &full, MAX_HASH_FILE_BYTES, "256 MiB")?;
        budget.total_bytes = budget.total_bytes.saturating_add(bytes);
        total_bytes = bytes;
        revisions.insert(clean_rel.to_owned(), rev.0);
    } else if metadata.is_dir() {
        collect_dir_preview(
            sec,
            &full,
            clean_rel,
            0,
            &mut total_bytes,
            &mut revisions,
            budget,
        )?;
    } else {
        return Err(redacted_error(
            sec,
            400,
            "unsupported_path",
            "指定路径不是常规文件或目录，无法预览。",
            true,
        ));
    }
    Ok((total_bytes, revisions))
}

#[cfg(feature = "directory")]
fn collect_dir_preview(
    sec: &SecurityContext,
    dir: &Path,
    prefix: &str,
    depth: usize,
    total_bytes: &mut u64,
    revisions: &mut BTreeMap<String, String>,
    budget: &mut DirPreviewBudget,
) -> Result<(), HttpResponse> {
    if depth >= budget.max_depth {
        budget.truncated = true;
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|_| {
        redacted_error(
            sec,
            500,
            "read_failed",
            "无法读取指定目录内容，请确认目录存在且具有访问权限。",
            true,
        )
    })?;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                return Err(redacted_error(
                    sec,
                    500,
                    "read_failed",
                    "无法读取目录项，请确认目录内容可访问。",
                    true,
                ))
            }
        };
        if budget.seen_entries >= budget.max_entries || budget.total_bytes >= budget.max_total_bytes
        {
            budget.truncated = true;
            return Ok(());
        }
        budget.seen_entries += 1;
        let name = entry.file_name().to_string_lossy().into_owned();
        let child_clean = format!("{}/{}", prefix.trim_end_matches('/'), name);
        let child_path = entry.path();
        let metadata = fs::symlink_metadata(&child_path).map_err(|_| {
            redacted_error(
                sec,
                500,
                "read_failed",
                "无法检查目录项状态，请确认目录内容可访问。",
                true,
            )
        })?;
        if is_symlink_or_reparse(&metadata) {
            return Err(redacted_error(
                sec,
                403,
                "path_escapes_root",
                "目标路径包含符号链接或重解析点，超出已授权工作区范围，已拒绝操作。",
                true,
            ));
        }
        if metadata.is_dir() {
            collect_dir_preview(
                sec,
                &child_path,
                &child_clean,
                depth + 1,
                total_bytes,
                revisions,
                budget,
            )?;
        } else if metadata.is_file() {
            if budget.total_bytes.saturating_add(metadata.len()) > budget.max_total_bytes
                && budget.seen_entries > 1
            {
                budget.truncated = true;
                return Ok(());
            }
            let (rev, bytes) = hash_file_bounded(sec, &child_path, MAX_HASH_FILE_BYTES, "256 MiB")?;
            budget.total_bytes = budget.total_bytes.saturating_add(bytes);
            *total_bytes = (*total_bytes).saturating_add(bytes);
            revisions.insert(child_clean, rev.0);
        }
    }
    Ok(())
}

#[cfg(feature = "directory")]
fn prepare_quarantine_stage_flow(
    sec: &SecurityContext,
    root_index: Option<usize>,
    root_dir: &Path,
    state_dir: &Path,
    sorted_paths: &[String],
) -> Result<(DesktopSpaceFlow, QuarantinePlan), HttpResponse> {
    for rel in sorted_paths {
        confine_stage_target(sec, root_index, root_dir, rel)?;
    }
    let mut flow = open_desktop_flow(sec, root_index, state_dir)?;
    if let Err(err) = flow.analyze(None) {
        let (status, code, message) = map_desktop_space_error(&err, "quarantine_analyze_failed");
        return Err(redacted_error(sec, status, code, &message, true));
    }
    for rel in sorted_paths {
        let (_confined, metadata) = confine_stage_target(sec, root_index, root_dir, rel)?;
        if metadata.is_dir() {
            if let Err(err) = flow.select_audited_directory(rel) {
                let (status, code, message) =
                    map_desktop_space_error(&err, "quarantine_select_failed");
                return Err(redacted_error(sec, status, code, &message, true));
            }
        } else if metadata.is_file() {
            if let Err(err) = flow.select(rel) {
                let (status, code, message) =
                    map_desktop_space_error(&err, "quarantine_select_failed");
                return Err(redacted_error(sec, status, code, &message, true));
            }
        } else {
            return Err(redacted_error(
                sec,
                400,
                "unsupported_path",
                "指定路径不是常规文件或目录，无法移入隔离区。",
                true,
            ));
        }
    }
    match flow.prepare_quarantine() {
        Ok(plan) => Ok((flow, plan)),
        Err(err) => {
            let default_code = match &err {
                DesktopSpaceError::Blocked { .. }
                | DesktopSpaceError::NotCandidate(_)
                | DesktopSpaceError::AlreadyQuarantined(_)
                | DesktopSpaceError::NoSelection => "quarantine_select_failed",
                DesktopSpaceError::PathEscapesRoot(_) => "path_escapes_root",
                _ => "quarantine_prepare_failed",
            };
            let (status, code, message) = map_desktop_space_error(&err, default_code);
            Err(redacted_error(sec, status, code, &message, true))
        }
    }
}

#[cfg(feature = "directory")]
fn quarantine_preview_stage(
    sec: &SecurityContext,
    root_index: Option<usize>,
    root_dir: &Path,
    state_dir: &Path,
    paths: Option<Vec<String>>,
) -> HttpResponse {
    let raw_paths = match paths {
        Some(values) if !values.is_empty() => values,
        _ => {
            return redacted_error(
                sec,
                400,
                "invalid_request",
                "请求字段 `paths` 至少需要包含一个路径。",
                true,
            )
        }
    };
    let mut sorted = BTreeSet::new();
    for raw in raw_paths {
        let clean = tri_path!(validate_safe_rel_path(&raw), sec);
        if is_sensitive_rel_path(&clean) {
            return redacted_error(
                sec,
                400,
                "sensitive_path",
                "敏感路径不允许移入隔离区。",
                true,
            );
        }
        sorted.insert(clean);
    }
    let mut revisions = serde_json::Map::new();
    let mut budget = DirPreviewBudget {
        max_depth: MAX_DIR_PREVIEW_DEPTH,
        max_entries: MAX_DIR_PREVIEW_ENTRIES,
        max_total_bytes: MAX_DIR_PREVIEW_TOTAL_BYTES,
        seen_entries: 0,
        total_bytes: 0,
        truncated: false,
    };
    for rel in &sorted {
        let (_bytes, file_revisions) = tri!(collect_stage_preview(
            sec,
            root_index,
            root_dir,
            rel,
            &mut budget
        ));
        for (path, revision) in file_revisions {
            revisions.insert(path, Value::String(revision));
        }
    }
    let any_truncated = budget.truncated;
    let sorted_paths: Vec<String> = sorted.iter().cloned().collect();
    let (_flow, plan) = tri!(prepare_quarantine_stage_flow(
        sec,
        root_index,
        root_dir,
        state_dir,
        &sorted_paths,
    ));
    let manifest_digest = plan.manifest_digest.as_str().to_owned();
    let canonical = json!({
        "root_index": root_index.unwrap_or(0),
        "paths": &sorted_paths,
        "manifest_digest": &manifest_digest,
    });
    let confirm_token = sec.confirm_tokens.issue("quarantine.stage", &canonical);
    let coverage_notice = if any_truncated {
        Value::String("目录层级或文件数量超过预演预算，仅展示部分文件摘要。".to_owned())
    } else {
        Value::Null
    };
    HttpResponse::ok_json(&json!({
        "ok": true,
        "action": "stage",
        "preview": true,
        "paths": sorted_paths,
        "item_count": plan.items.len(),
        "total_bytes": plan.total_bytes,
        "manifest_digest": manifest_digest,
        "revisions": Value::Object(revisions),
        "truncated": any_truncated,
        "coverage_incomplete": any_truncated,
        "coverage_notice": coverage_notice,
        "confirm_token": confirm_token,
    }))
}

#[cfg(feature = "directory")]
struct QuarantineRestorePlan {
    mode: &'static str,
    batch_id: Option<String>,
    targets: Vec<String>,
}

#[cfg(feature = "directory")]
fn deterministic_journal_batch_id(targets: &[String]) -> Option<String> {
    let joined = targets.join("\n");
    let digest = super::security::blake3_hex(joined.as_bytes());
    Some(format!("journal-batch-{}", &digest[..digest.len().min(16)]))
}

#[cfg(feature = "directory")]
fn resolve_quarantine_restore_plan(
    sec: &SecurityContext,
    root_dir: &Path,
    state_dir: &Path,
    flow: &DesktopSpaceFlow,
    paths: Option<&[String]>,
    ids: Option<&[String]>,
) -> Result<QuarantineRestorePlan, HttpResponse> {
    let records = flow.journal_records();
    let mut active_ordered: Vec<&str> = Vec::new();
    let mut active_set: BTreeSet<String> = BTreeSet::new();
    let mut active_pairs: Vec<(&str, &str)> = Vec::new();
    for record in records {
        if record.undone || record.purged {
            continue;
        }
        active_ordered.push(record.rel_path.as_str());
        active_set.insert(record.rel_path.clone());
        active_pairs.push((record.rel_path.as_str(), record.quarantine_rel.as_str()));
    }
    let (targets, has_filters) = resolve_quarantine_targets(sec, paths, ids, active_pairs)?;
    if has_filters {
        return Ok(QuarantineRestorePlan {
            mode: "explicit_targets",
            batch_id: None,
            targets: targets.into_iter().collect(),
        });
    }
    if active_set.is_empty() {
        return Ok(QuarantineRestorePlan {
            mode: "last_batch",
            batch_id: None,
            targets: Vec::new(),
        });
    }
    let batches = load_quarantine_batches(sec, state_dir)?;
    let root_key = quarantine_root_key(root_dir);
    let root_batches: Vec<&GatewayQuarantineBatch> = batches
        .iter()
        .filter(|batch| batch.root_key == root_key)
        .collect();
    let recorded_paths: BTreeSet<&str> = root_batches
        .iter()
        .flat_map(|batch| batch.paths.iter().map(|path| path.as_str()))
        .collect();
    let last_active = active_ordered.last().copied().unwrap_or("");
    if !recorded_paths.contains(last_active) {
        let mut unrecorded: BTreeSet<String> = BTreeSet::new();
        for rel_path in &active_ordered {
            if !recorded_paths.contains(*rel_path) {
                unrecorded.insert((*rel_path).to_owned());
            }
        }
        if unrecorded.len() > 1 {
            return Err(redacted_error(
                sec,
                409,
                "legacy_quarantine_batch_ambiguous",
                "检测到多条未记录批次归属的旧隔离项，无法自动判断最后一批范围，请勾选指定项目后再还原。",
                true,
            ));
        }
        let targets: Vec<String> = unrecorded.into_iter().collect();
        let batch_id = deterministic_journal_batch_id(&targets);
        return Ok(QuarantineRestorePlan {
            mode: "last_batch",
            batch_id,
            targets,
        });
    }
    for batch in root_batches.iter().rev() {
        let batch_active: BTreeSet<String> = batch
            .paths
            .iter()
            .filter(|path| active_set.contains(path.as_str()))
            .cloned()
            .collect();
        if !batch_active.is_empty() {
            return Ok(QuarantineRestorePlan {
                mode: "last_batch",
                batch_id: Some(batch.batch_id.clone()),
                targets: batch_active.into_iter().collect(),
            });
        }
    }
    let targets: Vec<String> = active_set.into_iter().collect();
    let batch_id = deterministic_journal_batch_id(&targets);
    Ok(QuarantineRestorePlan {
        mode: "last_batch",
        batch_id,
        targets,
    })
}

#[cfg(feature = "directory")]
fn collect_quarantine_conflicts(
    sec: &SecurityContext,
    root_dir: &Path,
    scope_paths: &[String],
) -> Result<BTreeMap<String, String>, HttpResponse> {
    let mut conflicts: BTreeMap<String, String> = BTreeMap::new();
    for rel in scope_paths {
        let clean = validate_safe_rel_path(rel).map_err(|err| path_error(sec, &err))?;
        let full = root_dir.join(&clean);
        let metadata = match fs::symlink_metadata(&full) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                return Err(redacted_error(
                    sec,
                    500,
                    "conflict_probe_failed",
                    "无法检查原位置文件状态，已中止隔离还原。",
                    true,
                ))
            }
        };
        if is_symlink_or_reparse(&metadata) {
            return Err(redacted_error(
                sec,
                409,
                "restore_target_occupied",
                "原位置存在符号链接或重解析点，无法安全覆盖还原。",
                true,
            ));
        }
        if !metadata.is_file() {
            return Err(redacted_error(
                sec,
                409,
                "restore_target_occupied",
                "原位置已存在同名目录或非常规文件，无法安全覆盖还原。",
                true,
            ));
        }
        let (rev, _) = hash_file_bounded(sec, &full, MAX_HASH_FILE_BYTES, "256 MiB")?;
        conflicts.insert(clean, rev.0);
    }
    Ok(conflicts)
}

#[cfg(feature = "directory")]
fn quarantine_restore_canonical(
    root_index: Option<usize>,
    plan: &QuarantineRestorePlan,
    expected_revisions: &BTreeMap<String, String>,
) -> Value {
    json!({
        "root_index": root_index.unwrap_or(0),
        "mode": plan.mode,
        "batch_id": &plan.batch_id,
        "targets": &plan.targets,
        "expected_revisions": expected_revisions,
    })
}

#[cfg(feature = "directory")]
fn quarantine_preview_restore(
    sec: &SecurityContext,
    root_index: Option<usize>,
    root_dir: &Path,
    state_dir: &Path,
    paths: Option<Vec<String>>,
    ids: Option<Vec<String>>,
    expected_revisions: Option<BTreeMap<String, String>>,
) -> HttpResponse {
    let flow = tri!(open_desktop_flow(sec, root_index, state_dir));
    let plan = tri!(resolve_quarantine_restore_plan(
        sec,
        root_dir,
        state_dir,
        &flow,
        paths.as_deref(),
        ids.as_deref(),
    ));
    let conflict_revisions = tri!(collect_quarantine_conflicts(sec, root_dir, &plan.targets));
    let mut authorized_map: BTreeMap<String, String> = BTreeMap::new();
    if let Some(map) = expected_revisions {
        for (raw_rel, raw_rev) in map {
            let clean = tri_path!(validate_safe_rel_path(&raw_rel), sec);
            let parsed_rev = tri!(parse_content_revision(sec, &raw_rev));
            match conflict_revisions.get(&clean) {
                None => {
                    return redacted_error(
                        sec,
                        403,
                        "overwrite_not_in_conflict_set",
                        "请求覆盖的路径不在本次隔离还原的冲突范围内，已拒绝越权授权。",
                        true,
                    )
                }
                Some(live) if live != parsed_rev.as_str() => {
                    return redacted_error(
                        sec,
                        409,
                        "revision_mismatch",
                        "原位置文件修订号与当前磁盘内容不一致，请重新预演获取最新修订号。",
                        true,
                    )
                }
                Some(_) => {
                    authorized_map.insert(clean, parsed_rev.0);
                }
            }
        }
    }
    let has_unauthorized_conflicts = conflict_revisions
        .keys()
        .any(|key| !authorized_map.contains_key(key));
    let confirm_token_val = if has_unauthorized_conflicts || plan.targets.is_empty() {
        Value::Null
    } else {
        let canonical = quarantine_restore_canonical(root_index, &plan, &authorized_map);
        Value::String(sec.confirm_tokens.issue("quarantine.restore", &canonical))
    };
    HttpResponse::ok_json(&json!({
        "ok": true,
        "action": "restore",
        "preview": true,
        "mode": plan.mode,
        "batch_id": &plan.batch_id,
        "last_batch": plan.mode == "last_batch",
        "targets": &plan.targets,
        "blocked": has_unauthorized_conflicts,
        "has_unauthorized_conflicts": has_unauthorized_conflicts,
        "conflict_revisions": conflict_revisions,
        "confirm_token": confirm_token_val,
    }))
}

#[cfg(feature = "directory")]
fn quarantine_preview_purge(
    sec: &SecurityContext,
    root_index: Option<usize>,
    _root_dir: &Path,
    state_dir: &Path,
    paths: Option<Vec<String>>,
    ids: Option<Vec<String>>,
) -> HttpResponse {
    let flow = tri!(open_desktop_flow(sec, root_index, state_dir));
    let records = flow.journal_records();
    let active = records
        .iter()
        .filter(|record| !record.undone && !record.purged);
    let (targets, has_filters) = tri!(resolve_quarantine_targets(
        sec,
        paths.as_deref(),
        ids.as_deref(),
        active.map(|record| (record.rel_path.as_str(), record.quarantine_rel.as_str())),
    ));
    let target_list: Vec<String> = targets.iter().cloned().collect();
    let target_opt: Option<Vec<String>> = if has_filters {
        Some(target_list.clone())
    } else {
        None
    };
    let plan = match flow.prepare_purge_quarantine(target_opt.as_deref()) {
        Ok(plan) => plan,
        Err(err) => {
            let (status, code, message) = map_desktop_space_error(&err, "purge_prepare_failed");
            return redacted_error(sec, status, code, &message, true);
        }
    };
    let plan_token = plan.confirmation_token.clone();
    let total_bytes = plan.total_bytes;
    let canonical = json!({
        "root_index": root_index.unwrap_or(0),
        "targets": &target_list,
        "plan_token": &plan_token,
    });
    let confirm_token = sec.confirm_tokens.issue("quarantine.purge", &canonical);
    let mut plan_val = match serde_json::to_value(&plan) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "清空预演计划序列化异常，请重新预演后重试。",
                true,
            )
        }
    };
    sec.redact_json_value(&mut plan_val);
    HttpResponse::ok_json(&json!({
        "ok": true,
        "action": "purge",
        "preview": true,
        "plan_token": plan_token,
        "total_bytes": total_bytes,
        "plan": plan_val,
        "confirm_token": confirm_token,
    }))
}

#[cfg(feature = "directory")]
fn handle_quarantine_preview(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let action_raw = tri!(parse_req_str(sec, &body, "action"));
    let action = action_raw.to_ascii_lowercase();
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let paths = tri!(parse_string_vec(sec, &body, "paths"));
    let ids = tri!(parse_string_vec(sec, &body, "ids"));
    let expected_revisions = tri!(parse_string_map(sec, &body, "expected_revisions"));

    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir,
        _ => {
            return redacted_error(
                sec,
                503,
                "state_dir_unavailable",
                "状态目录不可用，请检查运行环境配置后重试。",
                true,
            )
        }
    };
    let (_, root_dir, _) = tri_path!(sec.confine_dir_under_roots(root_index, None), sec);
    match action.as_str() {
        "stage" => quarantine_preview_stage(sec, root_index, &root_dir, state_dir, paths),
        "restore" => quarantine_preview_restore(
            sec,
            root_index,
            &root_dir,
            state_dir,
            paths,
            ids,
            expected_revisions,
        ),
        "purge" => quarantine_preview_purge(sec, root_index, &root_dir, state_dir, paths, ids),
        _ => redacted_error(
            sec,
            400,
            "invalid_request",
            "请求字段 `action` 仅支持 stage、restore 或 purge。",
            true,
        ),
    }
}

#[cfg(feature = "directory")]
fn handle_quarantine_stage(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let raw_paths = match tri!(parse_string_vec(sec, &body, "paths")) {
        Some(values) => values,
        None => {
            return redacted_error(
                sec,
                400,
                "invalid_request",
                "请求字段 `paths` 为必填项，且必须是字符串数组。",
                true,
            )
        }
    };
    let confirm_token = tri!(parse_opt_str(sec, &body, "confirm_token"));
    let requested_manifest_digest = tri!(parse_opt_str(sec, &body, "manifest_digest"));

    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir,
        _ => {
            return redacted_error(
                sec,
                503,
                "state_dir_unavailable",
                "状态目录不可用，请检查运行环境配置后重试。",
                true,
            )
        }
    };
    let (_, root_dir, _) = tri_path!(sec.confine_dir_under_roots(root_index, None), sec);
    if raw_paths.is_empty() {
        return redacted_error(
            sec,
            400,
            "invalid_request",
            "请求字段 `paths` 至少需要包含一个路径。",
            true,
        );
    }
    let mut sorted = BTreeSet::new();
    for raw in &raw_paths {
        let clean = tri_path!(validate_safe_rel_path(raw), sec);
        if is_sensitive_rel_path(&clean) {
            return redacted_error(
                sec,
                400,
                "sensitive_path",
                "敏感路径不允许移入隔离区。",
                true,
            );
        }
        sorted.insert(clean);
    }
    let sorted_paths: Vec<String> = sorted.iter().cloned().collect();
    let (mut flow, plan) = tri!(prepare_quarantine_stage_flow(
        sec,
        root_index,
        &root_dir,
        state_dir,
        &sorted_paths,
    ));
    let current_digest = plan.manifest_digest.as_str().to_owned();
    let canonical_digest = requested_manifest_digest
        .clone()
        .unwrap_or_else(|| current_digest.clone());
    let canonical = json!({
        "root_index": root_index.unwrap_or(0),
        "paths": &sorted_paths,
        "manifest_digest": &canonical_digest,
    });
    tri_confirm!(
        sec.confirm_tokens
            .consume(confirm_token.as_deref(), "quarantine.stage", &canonical),
        sec
    );
    if canonical_digest != current_digest {
        return redacted_error(
            sec,
            409,
            "quarantine_manifest_drift",
            "待移入隔离区的文件在预演后已发生变化，请重新预演确认。",
            true,
        );
    }
    let report = match flow.confirm_quarantine(plan.manifest_digest.as_str()) {
        Ok(report) => report,
        Err(err) => {
            let (status, code, message) = map_desktop_space_error(&err, "quarantine_stage_failed");
            return redacted_error(sec, status, code, &message, false);
        }
    };
    if !report.quarantined.is_empty() {
        let digest = super::security::blake3_hex(report.manifest_digest.as_str().as_bytes());
        let batch_id = format!(
            "batch-{}-{}",
            next_request_id(),
            digest.chars().take(12).collect::<String>()
        );
        let staged_paths: Vec<String> = report
            .quarantined
            .iter()
            .map(|item| item.rel_path.clone())
            .collect();
        let active_paths: BTreeSet<String> = flow
            .journal_records()
            .iter()
            .filter(|record| !record.undone && !record.purged)
            .map(|record| record.rel_path.clone())
            .collect();
        tri!(append_quarantine_batch(
            sec,
            state_dir,
            &root_dir,
            batch_id,
            staged_paths,
            &active_paths,
        ));
    }
    let mut report_val = match serde_json::to_value(&report) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "隔离结果序列化异常，请刷新列表核对磁盘实际状态。",
                false,
            )
        }
    };
    sec.redact_json_value(&mut report_val);
    let staged_count = report.quarantined.len();
    let total_bytes = report.total_bytes;
    let (status, status_label) = if staged_count == 0 {
        ("no_change", "未移入")
    } else {
        ("staged", "已移入隔离区")
    };
    HttpResponse::ok_json(&json!({
        "ok": true,
        "action": "stage",
        "report": report_val,
        "staged_count": staged_count,
        "total_bytes": total_bytes,
        "status": status,
        "status_label": status_label,
        "no_files_modified": staged_count == 0,
    }))
}

#[cfg(feature = "directory")]
fn handle_quarantine_restore(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let paths = tri!(parse_string_vec(sec, &body, "paths"));
    let ids = tri!(parse_string_vec(sec, &body, "ids"));
    let expected_revisions = tri!(parse_string_map(sec, &body, "expected_revisions"));
    let confirm_token = tri!(parse_opt_str(sec, &body, "confirm_token"));

    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir,
        _ => {
            return redacted_error(
                sec,
                503,
                "state_dir_unavailable",
                "状态目录不可用，请检查运行环境配置后重试。",
                true,
            )
        }
    };
    let (_, root_dir, _) = tri_path!(sec.confine_dir_under_roots(root_index, None), sec);
    let mut flow = tri!(open_desktop_flow(sec, root_index, state_dir));
    let plan = tri!(resolve_quarantine_restore_plan(
        sec,
        &root_dir,
        state_dir,
        &flow,
        paths.as_deref(),
        ids.as_deref(),
    ));

    let mut auth_map: BTreeMap<String, String> = BTreeMap::new();
    if let Some(map) = expected_revisions {
        for (raw_rel, raw_revision) in map {
            let clean = tri_path!(validate_safe_rel_path(&raw_rel), sec);
            let parsed_revision = tri!(parse_content_revision(sec, &raw_revision));
            auth_map.insert(clean, parsed_revision.0);
        }
    }
    let canonical = quarantine_restore_canonical(root_index, &plan, &auth_map);
    tri_confirm!(
        sec.confirm_tokens
            .consume(confirm_token.as_deref(), "quarantine.restore", &canonical),
        sec
    );

    let live_conflicts = tri!(collect_quarantine_conflicts(sec, &root_dir, &plan.targets));
    for (clean, expected_rev) in &auth_map {
        match live_conflicts.get(clean) {
            None => {
                return redacted_error(
                    sec,
                    403,
                    "overwrite_not_in_conflict_set",
                    "授权覆盖路径超出当前隔离还原冲突范围，还原已中止且未写入任何文件。",
                    true,
                )
            }
            Some(live) if live.as_str() != expected_rev.as_str() => {
                return redacted_error(
                    sec,
                    409,
                    "revision_mismatch",
                    "原位置文件在预演后发生变化，请重新预演确认。",
                    true,
                )
            }
            Some(_) => {}
        }
    }
    if live_conflicts.keys().any(|key| !auth_map.contains_key(key)) {
        return redacted_error(
            sec,
            409,
            "conflict_unauthorized",
            "原位置存在未授权覆盖的同名文件，还原已中止且未写入任何文件。",
            true,
        );
    }
    if plan.targets.is_empty() {
        return redacted_error(
            sec,
            400,
            "quarantine_restore_failed",
            "当前没有可还原的隔离区项目。",
            true,
        );
    }

    let auth_opt = if auth_map.is_empty() {
        None
    } else {
        Some(&auth_map)
    };
    let report = match flow.undo_quarantine_items_with_authorization(&plan.targets, None, auth_opt)
    {
        Ok(report) => report,
        Err(err) => {
            let (status, code, message) =
                map_desktop_space_error(&err, "quarantine_restore_failed");
            return redacted_error(sec, status, code, &message, false);
        }
    };
    let mut report_val = match serde_json::to_value(&report) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "恢复结果序列化异常，请刷新列表核对磁盘实际状态。",
                false,
            )
        }
    };
    sec.redact_json_value(&mut report_val);
    let restored_count = report.restored.len();
    let total_bytes = report.total_bytes;
    let skipped_count = plan.targets.len().saturating_sub(restored_count);
    let (status, status_label) = if restored_count == 0 {
        ("no_change", "未写入")
    } else if skipped_count == 0 && report.all_verified {
        ("restored", "已恢复")
    } else {
        ("partial_skipped", "部分跳过")
    };
    HttpResponse::ok_json(&json!({
        "ok": true,
        "action": "restore",
        "mode": plan.mode,
        "batch_id": &plan.batch_id,
        "report": report_val,
        "restored_count": restored_count,
        "total_bytes": total_bytes,
        "skipped_count": skipped_count,
        "status": status,
        "status_label": status_label,
        "no_files_modified": restored_count == 0,
    }))
}

#[cfg(feature = "directory")]
fn handle_quarantine_purge(sec: &SecurityContext, req: &HttpRequest) -> HttpResponse {
    let body = tri!(parse_json_body(sec, req));
    let root_index = tri!(parse_opt_usize(sec, &body, "root_index"));
    let paths = tri!(parse_string_vec(sec, &body, "paths"));
    let ids = tri!(parse_string_vec(sec, &body, "ids"));
    let requested_plan_token = tri!(parse_opt_str(sec, &body, "plan_token"));
    let confirm_token = tri!(parse_opt_str(sec, &body, "confirm_token"));

    let state_dir = match sec.state_dir.as_deref() {
        Some(dir) if dir.is_dir() => dir,
        _ => {
            return redacted_error(
                sec,
                503,
                "state_dir_unavailable",
                "状态目录不可用，请检查运行环境配置后重试。",
                true,
            )
        }
    };
    let mut flow = tri!(open_desktop_flow(sec, root_index, state_dir));
    let (targets, has_filters) = {
        let records = flow.journal_records();
        let active = records
            .iter()
            .filter(|record| !record.undone && !record.purged);
        tri!(resolve_quarantine_targets(
            sec,
            paths.as_deref(),
            ids.as_deref(),
            active.map(|record| (record.rel_path.as_str(), record.quarantine_rel.as_str())),
        ))
    };
    let target_list: Vec<String> = targets.iter().cloned().collect();
    let target_opt: Option<Vec<String>> = if has_filters {
        Some(target_list.clone())
    } else {
        None
    };
    let plan = match flow.prepare_purge_quarantine(target_opt.as_deref()) {
        Ok(plan) => plan,
        Err(err) => {
            let (status, code, message) = map_desktop_space_error(&err, "purge_prepare_failed");
            return redacted_error(sec, status, code, &message, true);
        }
    };
    let Some(requested_plan) = requested_plan_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
    else {
        return redacted_error(
            sec,
            400,
            "missing_plan_token",
            "缺少清空计划令牌，请先预演清空并携带计划令牌确认。",
            true,
        );
    };
    let canonical = json!({
        "root_index": root_index.unwrap_or(0),
        "targets": &target_list,
        "plan_token": requested_plan,
    });
    tri_confirm!(
        sec.confirm_tokens
            .consume(confirm_token.as_deref(), "quarantine.purge", &canonical),
        sec
    );
    if requested_plan != plan.confirmation_token {
        return redacted_error(
            sec,
            400,
            "plan_token_mismatch",
            "清空计划令牌与当前计划不一致，请重新预演确认。",
            true,
        );
    }
    let receipt = match flow.confirm_purge_quarantine(&plan, &plan.confirmation_token, true) {
        Ok(receipt) => receipt,
        Err(err) => {
            let (status, code, message) = map_desktop_space_error(&err, "quarantine_purge_failed");
            return redacted_error(sec, status, code, &message, false);
        }
    };
    let mut receipt_val = match serde_json::to_value(&receipt) {
        Ok(value) => value,
        Err(_) => {
            return redacted_error(
                sec,
                500,
                "serialize_failed",
                "清空回执序列化异常，请刷新列表核对隔离区实际状态。",
                false,
            )
        }
    };
    sec.redact_json_value(&mut receipt_val);
    let purged_count = receipt.purged.len();
    let deleted_logical_bytes = receipt.space_release_metrics.deleted_logical_bytes;
    let freed_allocated_bytes = receipt.space_release_metrics.freed_allocated_bytes;
    let volume_free_delta_bytes: Option<i64> =
        receipt.space_release_metrics.volume_free_delta_bytes;
    let volume_free_delta_measured = volume_free_delta_bytes.is_some();
    let (status, status_label) = if purged_count == 0 {
        ("no_change", "未清空")
    } else {
        ("purged", "已永久清空")
    };
    HttpResponse::ok_json(&json!({
        "ok": true,
        "action": "purge",
        "receipt": receipt_val,
        "purged_count": purged_count,
        "deleted_logical_bytes": deleted_logical_bytes,
        "freed_allocated_bytes": freed_allocated_bytes,
        "volume_free_delta_bytes": volume_free_delta_bytes,
        "volume_free_delta_measured": volume_free_delta_measured,
        "status": status,
        "status_label": status_label,
        "no_files_modified": purged_count == 0,
    }))
}

#[cfg(not(feature = "directory"))]
fn handle_search_query(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(not(feature = "directory"))]
fn handle_timemachine_anchors(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(not(feature = "directory"))]
fn handle_timemachine_preview(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(not(feature = "directory"))]
fn handle_timemachine_restore(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(not(feature = "directory"))]
fn handle_storage_scan(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(not(feature = "directory"))]
fn handle_storage_dup(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(not(feature = "directory"))]
fn handle_quarantine_list(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(not(feature = "directory"))]
fn handle_quarantine_preview(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(not(feature = "directory"))]
fn handle_quarantine_stage(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(not(feature = "directory"))]
fn handle_quarantine_restore(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(not(feature = "directory"))]
fn handle_quarantine_purge(sec: &SecurityContext, _req: &HttpRequest) -> HttpResponse {
    feature_disabled(sec)
}

#[cfg(all(test, feature = "directory"))]
mod quarantine_restore_tests {
    use super::{
        append_quarantine_batch, combine_dup_completeness, load_quarantine_batches,
        quarantine_root_key, replace_file_with_bak_using, SecurityContext,
        GATEWAY_QUARANTINE_BATCHES_FILE,
    };
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn unique_temp_dir(label: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "diff-cli-quarantine-test-{}-{}-{}",
            std::process::id(),
            label,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn test_security_context(root_dir: &Path, state_dir: &Path) -> SecurityContext {
        SecurityContext::new(
            0,
            String::new(),
            60,
            vec![root_dir.to_path_buf()],
            Some(state_dir.to_path_buf()),
        )
    }

    fn write_batches_file(state_dir: &Path, batch_id: &str, root_key: &str, path: &str) {
        let payload = serde_json::to_vec(&serde_json::json!([{
            "batch_id": batch_id,
            "root_key": root_key,
            "paths": [path],
        }]))
        .expect("serialize quarantine batches");
        fs::write(state_dir.join(GATEWAY_QUARANTINE_BATCHES_FILE), payload)
            .expect("write quarantine batches");
    }

    #[test]
    fn combine_dup_completeness_requires_both_report_and_walk() {
        assert_eq!(combine_dup_completeness(true, false), (false, true));
        assert_eq!(combine_dup_completeness(false, true), (false, true));
        assert_eq!(combine_dup_completeness(false, false), (false, true));
        assert_eq!(combine_dup_completeness(true, true), (true, false));
    }

    #[test]
    fn r2_s2_r2_concurrent_append_quarantine_batch_preserves_all_batches() {
        let base_dir = unique_temp_dir("concurrent");
        let state_dir = base_dir.join("state");
        let root_dir = base_dir.join("root");
        fs::create_dir_all(&root_dir).expect("create root dir");
        crate::gateway::security::ensure_owner_only_dir(&state_dir)
            .expect("create owner-only state dir");
        let handles: Vec<_> = (0..8)
            .map(|index| {
                let state_dir = state_dir.clone();
                let root_dir = root_dir.clone();
                std::thread::spawn(move || {
                    let sec = test_security_context(&root_dir, &state_dir);
                    let active_paths: BTreeSet<String> = BTreeSet::new();
                    append_quarantine_batch(
                        &sec,
                        &state_dir,
                        &root_dir,
                        format!("batch-{index}"),
                        vec![format!("file-{index}.tmp")],
                        &active_paths,
                    )
                    .expect("append quarantine batch");
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("append thread");
        }
        let sec = test_security_context(&root_dir, &state_dir);
        let batches = load_quarantine_batches(&sec, &state_dir).expect("load quarantine batches");
        let ids: BTreeSet<String> = batches.into_iter().map(|batch| batch.batch_id).collect();
        for index in 0..8 {
            assert!(ids.contains(&format!("batch-{index}")));
        }
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn r2_s2_r3_append_quarantine_batch_prunes_inactive_and_rejects_active_overflow() {
        let base_dir = unique_temp_dir("prune");
        let state_dir = base_dir.join("state");
        let root_dir = base_dir.join("root");
        fs::create_dir_all(&root_dir).expect("create root dir");
        crate::gateway::security::ensure_owner_only_dir(&state_dir)
            .expect("create owner-only state dir");
        let root_key = quarantine_root_key(&root_dir);
        let sec = test_security_context(&root_dir, &state_dir);

        let inactive_path = format!("inactive-{}", "x".repeat(4_100_000));
        write_batches_file(&state_dir, "old-inactive", &root_key, &inactive_path);
        let new_path = format!("active-{}", "y".repeat(200 * 1024));
        let mut active_paths = BTreeSet::new();
        active_paths.insert(new_path.clone());
        append_quarantine_batch(
            &sec,
            &state_dir,
            &root_dir,
            "new-batch".to_owned(),
            vec![new_path],
            &active_paths,
        )
        .expect("append should prune inactive historical batch");
        let batches = load_quarantine_batches(&sec, &state_dir).expect("load pruned batches");
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].batch_id, "new-batch");

        let active_old_path = format!("active-old-{}", "z".repeat(4_100_000));
        write_batches_file(&state_dir, "old-active", &root_key, &active_old_path);
        let batches_path = state_dir.join(GATEWAY_QUARANTINE_BATCHES_FILE);
        let original_bytes = fs::read(&batches_path).expect("read original batches file");
        let overflow_path = format!("active-new-{}", "w".repeat(200 * 1024));
        let mut active_paths = BTreeSet::new();
        active_paths.insert(active_old_path);
        active_paths.insert(overflow_path.clone());
        let error = append_quarantine_batch(
            &sec,
            &state_dir,
            &root_dir,
            "overflow-batch".to_owned(),
            vec![overflow_path],
            &active_paths,
        )
        .expect_err("active overflow must fail");
        assert_eq!(error.status, 500);
        assert_eq!(
            fs::read(&batches_path).expect("read batches file after overflow"),
            original_bytes
        );
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn r2_s2_r4_replace_file_with_bak_restores_original_on_second_rename_failure() {
        let dir = unique_temp_dir("replace");
        let target = dir.join("ledger.json");
        let temp = dir.join("ledger.tmp");
        let bak = dir.join("ledger.bak");
        fs::write(&target, b"original-ledger-bytes").expect("write target");
        fs::write(&temp, b"new-ledger-bytes").expect("write temp");
        let mut calls = 0u8;
        let result = replace_file_with_bak_using(&temp, &target, &bak, |from, to| {
            calls += 1;
            match calls {
                1 => Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "simulated first rename failure",
                )),
                2 => fs::rename(from, to),
                3 => Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated second rename failure",
                )),
                4 => fs::rename(from, to),
                _ => panic!("unexpected rename invocation"),
            }
        });
        assert_eq!(result, Err(()));
        assert_eq!(
            fs::read(&target).expect("read restored target"),
            b"original-ledger-bytes"
        );
        assert!(!temp.exists());
        assert!(!bak.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
