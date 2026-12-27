//! Read-only private operation dispatcher for `diff-cli` (`private-op`).
//!
//! Parses `{ "op": "<snake_case_name>", "payload": <json> }` from standard
//! input (or a JSON string via [`execute_private_op_json`]), dispatches
//! across all private SDK and entitlement modules, and writes a single JSON
//! envelope `{ "ok", "read_only", "applicable", "op", "result", "error" }`
//! to standard output.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod ca_report;

use std::collections::BTreeMap;
#[cfg(feature = "legacy-enterprise")]
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(feature = "legacy-enterprise")]
use std::time::Duration;

use serde_json::{json, Value};

const MAX_PRIVATE_OP_INPUT_BYTES: u64 = 256 * 1024 * 1024;

macro_rules! from_payload {
    ($op:expr, $val:expr, $ty:ty) => {
        match serde_json::from_value::<$ty>($val) {
            Ok(parsed) => parsed,
            Err(err) => {
                return err_envelope(
                    $op,
                    "invalid_request",
                    format!("invalid payload for `{}`: {err}", $op),
                );
            }
        }
    };
}

fn ok_envelope(op: &str, result: Value) -> (Value, i32) {
    (
        json!({
            "ok": true,
            "read_only": true,
            "applicable": false,
            "op": op,
            "result": result,
            "error": Value::Null,
            "completed": false,
            "changed_paths": [],
            "unresolved_paths": [],
        }),
        0,
    )
}

fn err_envelope(op: &str, code: &str, message: impl Into<String>) -> (Value, i32) {
    (
        json!({
            "ok": false,
            "read_only": true,
            "applicable": false,
            "op": op,
            "result": Value::Null,
            "error": {
                "code": code,
                "message": message.into(),
            },
            "completed": false,
            "changed_paths": [],
            "unresolved_paths": [],
        }),
        0,
    )
}

fn set_report_fields(
    mut envelope: (Value, i32),
    completed: bool,
    changed_paths: Vec<String>,
    unresolved_paths: Vec<String>,
) -> (Value, i32) {
    if let Some(obj) = envelope.0.as_object_mut() {
        obj.insert("completed".to_string(), Value::Bool(completed));
        obj.insert("changed_paths".to_string(), json!(changed_paths));
        obj.insert("unresolved_paths".to_string(), json!(unresolved_paths));
    }
    envelope
}

fn set_read_only(mut envelope: (Value, i32), read_only: bool) -> (Value, i32) {
    if let Some(obj) = envelope.0.as_object_mut() {
        obj.insert("read_only".to_string(), Value::Bool(read_only));
    }
    envelope
}

fn mark_unknown_changes(mut envelope: (Value, i32)) -> (Value, i32) {
    let unknown = matches!(
        envelope
            .0
            .get("error")
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str),
        Some("io_error" | "restore_failed")
    );
    if unknown {
        if let Some(obj) = envelope.0.as_object_mut() {
            obj.insert("changed_paths".to_string(), Value::Null);
        }
    }
    envelope
}

fn run_tree_three_way_merge_op(op: &str, payload: Value) -> (Value, i32) {
    let read_only = !matches!(
        payload.get("action").and_then(Value::as_str),
        Some("execute" | "undo")
    );
    let envelope = run_tree_three_way_merge(op, payload);
    let envelope = set_read_only(envelope, read_only);
    if read_only {
        envelope
    } else {
        mark_unknown_changes(envelope)
    }
}

fn run_tree_restore_engine_op(op: &str, payload: Value) -> (Value, i32) {
    let read_only = !matches!(
        payload.get("action").and_then(Value::as_str),
        Some("execute")
    );
    let envelope = run_tree_restore_engine(op, payload);
    let envelope = set_read_only(envelope, read_only);
    if read_only {
        envelope
    } else {
        mark_unknown_changes(envelope)
    }
}

fn req_non_empty_str<'a>(obj: &'a Value, field: &str) -> Result<&'a str, String> {
    let value = req_str(obj, field)?;
    if value.trim().is_empty() {
        return Err(format!("field `{field}` must not be empty"));
    }
    Ok(value)
}

fn push_unique_path(out: &mut Vec<String>, path: &str) {
    if !out.iter().any(|existing| existing.as_str() == path) {
        out.push(path.to_string());
    }
}

fn framing_error(code: &str, message: impl Into<String>) -> (Value, i32) {
    (
        json!({
            "ok": false,
            "read_only": true,
            "applicable": false,
            "op": "",
            "result": Value::Null,
            "error": {
                "code": code,
                "message": message.into(),
            },
        }),
        1,
    )
}

fn serialize_result(op: &str, value: Result<Value, serde_json::Error>) -> (Value, i32) {
    match value {
        Ok(val) => ok_envelope(op, val),
        Err(err) => err_envelope(op, "internal_error", format!("serialization failed: {err}")),
    }
}

#[allow(dead_code)]
fn disabled_v1_op(op: &str) -> (Value, i32) {
    err_envelope(
        op,
        "unsupported_format",
        format!("private op `{op}` is disabled in V1 default build"),
    )
}

fn req_str<'a>(obj: &'a Value, field: &str) -> Result<&'a str, String> {
    obj.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field `{field}`"))
}

fn opt_str<'a>(obj: &'a Value, field: &str) -> Option<&'a str> {
    obj.get(field).and_then(Value::as_str)
}

fn opt_bool(obj: &Value, field: &str, default: bool) -> bool {
    obj.get(field).and_then(Value::as_bool).unwrap_or(default)
}

fn opt_u64(obj: &Value, field: &str, default: u64) -> u64 {
    obj.get(field).and_then(Value::as_u64).unwrap_or(default)
}

fn opt_usize(obj: &Value, field: &str, default: usize) -> usize {
    obj.get(field)
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(default)
}

fn check_directory_gate(op: &str, payload: &Value) -> Option<(Value, i32)> {
    let wants_dir = opt_bool(payload, "require_directory", false)
        || opt_str(payload, "action") == Some("directory");
    if wants_dir && !cfg!(feature = "directory") {
        return Some(err_envelope(
            op,
            "unsupported_format",
            "directory feature is disabled in this build",
        ));
    }
    None
}

/// Read one JSON `{ "op": "<name>", "payload": ... }` document from standard
/// input, execute the corresponding private operation, and write the response
/// JSON to standard output.
pub fn execute_private_op_from_stdio() -> ExitCode {
    let mut limited = std::io::stdin().take(MAX_PRIVATE_OP_INPUT_BYTES + 1);
    let mut raw = Vec::new();
    let (response, code) = match limited.read_to_end(&mut raw) {
        Err(err) => framing_error("invalid_json", format!("stdin read failed: {err}")),
        Ok(_) if raw.len() as u64 > MAX_PRIVATE_OP_INPUT_BYTES => framing_error(
            "invalid_request",
            format!("input exceeds {MAX_PRIVATE_OP_INPUT_BYTES} byte limit"),
        ),
        Ok(_) => match String::from_utf8(raw) {
            Err(err) => framing_error("invalid_json", format!("stdin is not valid UTF-8: {err}")),
            Ok(text) => execute_private_op_json(&text),
        },
    };
    let encoded = serde_json::to_string(&response).unwrap_or_else(|err| {
        json!({
            "ok": false,
            "read_only": true,
            "applicable": false,
            "op": "",
            "result": Value::Null,
            "error": { "code": "internal_error", "message": err.to_string() },
        })
        .to_string()
    });
    let mut stdout = std::io::stdout().lock();
    if writeln!(stdout, "{encoded}").is_err() || stdout.flush().is_err() {
        return ExitCode::from(1);
    }
    ExitCode::from(code as u8)
}

/// Execute one private operation JSON document (`{ "op": ..., "payload": ... }`)
/// and return `(response_json, exit_code)`.
pub fn execute_private_op_json(input: &str) -> (Value, i32) {
    let parsed: Value = match serde_json::from_str(input) {
        Ok(val) => val,
        Err(err) => return framing_error("invalid_json", format!("invalid request JSON: {err}")),
    };
    let Some(obj) = parsed.as_object() else {
        return framing_error("invalid_request", "top-level request must be a JSON object");
    };
    let Some(op) = obj.get("op").and_then(Value::as_str) else {
        return framing_error("invalid_request", "missing string field `op`");
    };
    let payload = obj
        .get("payload")
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

    if let Some(blocked) = check_directory_gate(op, &payload) {
        return blocked;
    }

    match op {
        "entitlements" => disabled_v1_op(op),
        #[cfg(feature = "legacy-enterprise")]
        "scope_guard" => run_scope_guard(op, payload),
        #[cfg(not(feature = "legacy-enterprise"))]
        "scope_guard" => disabled_v1_op(op),
        #[cfg(feature = "cabi")]
        "cabi_probe" | "abi_core" => run_cabi_probe(op, payload),
        #[cfg(not(feature = "cabi"))]
        "cabi_probe" | "abi_core" => disabled_v1_op(op),
        "searchable_segments" => run_searchable_segments(op, payload),
        "bm25_index" => run_bm25_index(op, payload),
        "candidate_retrieval" => run_candidate_retrieval(op, payload),
        #[cfg(feature = "eval-lab")]
        "rerank_bench" => run_rerank_bench(op, payload),
        #[cfg(not(feature = "eval-lab"))]
        "rerank_bench" => disabled_v1_op(op),
        "lineage_history" => run_lineage_history(op, payload),
        "cross_format_alias" => run_cross_format_alias(op, payload),
        "multi_hop_impact" => run_multi_hop_impact(op, payload),
        #[cfg(feature = "legacy-enterprise")]
        "stale_recheck" => run_stale_recheck(op, payload),
        #[cfg(not(feature = "legacy-enterprise"))]
        "stale_recheck" => disabled_v1_op(op),
        "context_pack" => run_context_pack(op, payload),
        "proof_bundle" => run_proof_bundle(op, payload),
        #[cfg(feature = "legacy-enterprise")]
        "policy_governance" => run_policy_governance(op, payload),
        #[cfg(not(feature = "legacy-enterprise"))]
        "policy_governance" => disabled_v1_op(op),
        #[cfg(feature = "enterprise-self-host")]
        "self_host_service" => run_self_host_service(op, payload),
        #[cfg(not(feature = "enterprise-self-host"))]
        "self_host_service" => disabled_v1_op(op),
        #[cfg(feature = "enterprise-self-host")]
        "project_isolation" => run_project_isolation(op, payload),
        #[cfg(not(feature = "enterprise-self-host"))]
        "project_isolation" => disabled_v1_op(op),
        #[cfg(feature = "legacy-enterprise")]
        "scale_concurrency" => run_scale_concurrency(op, payload),
        #[cfg(not(feature = "legacy-enterprise"))]
        "scale_concurrency" => disabled_v1_op(op),
        #[cfg(feature = "legacy-enterprise")]
        "host_workspace_pilot" => run_host_workspace_pilot(op, payload),
        #[cfg(not(feature = "legacy-enterprise"))]
        "host_workspace_pilot" => disabled_v1_op(op),
        "work_product_guard" => run_work_product_guard(op, payload),
        "tree_three_way_merge" => run_tree_three_way_merge_op(op, payload),
        "tree_restore_engine" => run_tree_restore_engine_op(op, payload),
        "merge_preview" | "single_file_merge3" => run_merge_preview(op, payload),
        #[cfg(feature = "multi-device-sync")]
        "sync_endpoint_engine" => run_sync_endpoint_engine(op, payload),
        #[cfg(not(feature = "multi-device-sync"))]
        "sync_endpoint_engine" => disabled_v1_op(op),
        #[cfg(feature = "legacy-enterprise")]
        "desktop_workbench_readonly" => run_desktop_workbench_readonly(op, payload),
        #[cfg(not(feature = "legacy-enterprise"))]
        "desktop_workbench_readonly" => disabled_v1_op(op),
        #[cfg(feature = "enterprise-self-host")]
        "enterprise_release_pack" => run_enterprise_release_pack(op, payload),
        #[cfg(not(feature = "enterprise-self-host"))]
        "enterprise_release_pack" => disabled_v1_op(op),
        #[cfg(feature = "eval-lab")]
        "eval_baseline" => run_eval_baseline(op, payload),
        #[cfg(not(feature = "eval-lab"))]
        "eval_baseline" => disabled_v1_op(op),
        "ci_verdict_report" => run_ci_verdict_report(op, payload),
        "ai_draft_groups" => run_ai_draft_groups(op, payload),
        "cleanup_quarantine" => run_cleanup_quarantine(op, payload),
        #[cfg(feature = "multi-device-sync")]
        "sync_conflict_soak" => run_sync_conflict_soak(op, payload),
        #[cfg(not(feature = "multi-device-sync"))]
        "sync_conflict_soak" => disabled_v1_op(op),
        #[cfg(feature = "eval-lab")]
        "eval_thresholds" => run_eval_thresholds(op, payload),
        #[cfg(not(feature = "eval-lab"))]
        "eval_thresholds" => disabled_v1_op(op),
        "action_pr_runner" => run_action_pr_runner(op, payload),
        #[cfg(feature = "eval-lab")]
        "eval_history_replay" => run_eval_history_replay(op, payload),
        #[cfg(not(feature = "eval-lab"))]
        "eval_history_replay" => disabled_v1_op(op),
        #[cfg(feature = "eval-lab")]
        "eval_ci_release" => run_eval_ci_release(op, payload),
        #[cfg(not(feature = "eval-lab"))]
        "eval_ci_release" => disabled_v1_op(op),
        #[cfg(feature = "legacy-enterprise")]
        "audit_retention_acceptance" => run_audit_retention_acceptance(op, payload),
        #[cfg(not(feature = "legacy-enterprise"))]
        "audit_retention_acceptance" => disabled_v1_op(op),
        "membership_lifecycle" => run_membership_lifecycle(op, payload),
        "draft_retain_merge" => run_draft_retain_merge(op, payload),
        "desktop_organizer_flows" => run_desktop_organizer_flows(op, payload),
        "git_style_organizer" => run_git_style_organizer_op(op, payload),
        _ => err_envelope(op, "invalid_request", format!("unknown private op `{op}`")),
    }
}

#[cfg(feature = "legacy-enterprise")]
fn run_scope_guard(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::scope_isolation_guard::{
        outcome_is_read_only, AuthorizedHostContext, IsolatedCompareRequest, ScopeIsolationRegistry,
    };
    use diff_sdk::{PageLimit, PageRequest, SdkRequest};

    let mut registry = match ScopeIsolationRegistry::new() {
        Ok(reg) => reg,
        Err(err) => return err_envelope(op, "internal_error", err.to_string()),
    };

    if let Some(contexts) = payload.get("contexts").and_then(Value::as_array) {
        for ctx_val in contexts {
            let Ok(ctx_id) = req_str(ctx_val, "context_id") else {
                return err_envelope(op, "invalid_request", "context missing `context_id`");
            };
            let principal = opt_str(ctx_val, "principal_id").unwrap_or("principal");
            let account = opt_str(ctx_val, "account_id").unwrap_or("account");
            let token = opt_str(ctx_val, "token_binding").unwrap_or("token");
            let mut ctx = AuthorizedHostContext::new(ctx_id, principal, account, token);
            if let Some(roots) = ctx_val.get("roots").and_then(Value::as_array) {
                for r in roots.iter().filter_map(Value::as_str) {
                    ctx = ctx.with_root(r);
                }
            }
            registry.register_context(ctx);
        }
    }

    if let Some(revoke_id) = opt_str(&payload, "revoke_context_id") {
        if let Err(err) = registry.revoke_context(revoke_id) {
            return err_envelope(op, "invalid_request", err.to_string());
        }
    }

    let action = opt_str(&payload, "action").unwrap_or("compare");
    if action == "history" {
        let ctx_id = match req_str(&payload, "context_id") {
            Ok(v) => v,
            Err(msg) => return err_envelope(op, "invalid_request", msg),
        };
        let principal = opt_str(&payload, "principal_id").unwrap_or("principal");
        let token = opt_str(&payload, "token_binding").unwrap_or("token");
        return match registry.history_for(ctx_id, principal, token) {
            Ok(entries) => {
                let rows: Vec<Value> = entries
                    .iter()
                    .map(|e| {
                        json!({
                            "context_id": e.context_id,
                            "request_id": e.request_id,
                            "status": e.status,
                            "format": e.format,
                            "read_only": e.read_only,
                            "applicable": e.applicable,
                        })
                    })
                    .collect();
                ok_envelope(op, json!({ "history": rows }))
            }
            Err(err) => err_envelope(op, "invalid_request", err.to_string()),
        };
    }

    let req_val = payload.get("request").cloned().unwrap_or(Value::Null);
    #[cfg(not(feature = "directory"))]
    if req_val.get("format").and_then(Value::as_str) == Some("local_directory")
        || req_val
            .get("input")
            .and_then(|v| v.get("kind"))
            .and_then(Value::as_str)
            == Some("local_directory")
    {
        return err_envelope(
            op,
            "unsupported_format",
            "local_directory requires the `directory` feature",
        );
    }
    let sdk_req: SdkRequest = from_payload!(op, req_val, SdkRequest);

    let ctx_id = match req_str(&payload, "context_id") {
        Ok(v) => v.to_string(),
        Err(msg) => return err_envelope(op, "invalid_request", msg),
    };
    let principal_id = opt_str(&payload, "principal_id")
        .unwrap_or("principal")
        .to_string();
    let token_binding = opt_str(&payload, "token_binding")
        .unwrap_or("token")
        .to_string();
    let requested_write = opt_bool(&payload, "requested_write", false);
    let mutation_flags: Vec<String> = payload
        .get("mutation_flags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let isolated = IsolatedCompareRequest {
        context_id: ctx_id.clone(),
        principal_id: principal_id.clone(),
        token_binding: token_binding.clone(),
        request: sdk_req,
        requested_write,
        mutation_flags,
    };

    if action == "job" {
        let job_id = match registry.job_create(&isolated, diff_sdk::JobOptions::default()) {
            Ok(id) => id,
            Err(err) => return err_envelope(op, "invalid_request", err.to_string()),
        };
        let page_req = PageRequest {
            job_id: job_id.clone(),
            cursor: None,
            limit: Some(PageLimit {
                max_items: 64,
                max_bytes: 1_048_576,
            }),
            wait_ms: 5_000,
        };
        let page_res =
            match registry.job_next_page(&ctx_id, &principal_id, &token_binding, &page_req) {
                Ok(out) => out,
                Err(err) => return err_envelope(op, "invalid_request", err.to_string()),
            };
        let release = registry
            .job_release(&ctx_id, &principal_id, &token_binding, &job_id)
            .ok();
        return ok_envelope(
            op,
            json!({
                "job_id": job_id,
                "read_only": page_res.read_only,
                "applicable": page_res.applicable,
                "page": page_res.page,
                "released": release.map(|r| r.released),
            }),
        );
    }

    match registry.compare_isolated(&isolated) {
        Ok(resp) => {
            let ro = outcome_is_read_only(&resp.outcome);
            ok_envelope(
                op,
                json!({
                    "response": resp,
                    "outcome_read_only": ro,
                }),
            )
        }
        Err(err) => err_envelope(op, "invalid_request", err.to_string()),
    }
}

#[cfg(feature = "cabi")]
fn run_cabi_probe(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::abi_core::{AbiContext, ABI_VERSION_MAJOR, ABI_VERSION_MINOR};
    use diff_sdk::cabi_exports::{
        diff_abi_version, diff_buf_free, diff_buf_new_from_chunk, diff_buf_read, diff_compare_sync,
        diff_ctx_create, diff_ctx_destroy, diff_last_error, DiffAbiChunk, DIFF_ABI_CHUNK_CAP,
    };

    let client_major = payload
        .get("client_major")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(ABI_VERSION_MAJOR);
    let client_minor = payload
        .get("client_minor")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(ABI_VERSION_MINOR);

    let mut major = 0u32;
    let mut minor = 0u32;
    let ver_rc = diff_abi_version(Some(&mut major), Some(&mut minor));

    let abi_ctx = AbiContext::new();
    let core_ver_ok = AbiContext::negotiate_version(client_major, client_minor).is_ok();
    let caps_json = abi_ctx.capabilities_json().ok();

    let mut ctx_handle = 0u64;
    let ctx_rc = diff_ctx_create(client_major, client_minor, Some(&mut ctx_handle));
    if ctx_rc != 0 {
        return err_envelope(
            op,
            "incompatible_version",
            format!("diff_ctx_create({client_major}, {client_minor}) returned {ctx_rc}"),
        );
    }

    let compare_req_str = payload.get("request").map(|v| v.to_string());
    let mut core_compare: Option<Value> = None;
    let mut cabi_compare: Option<Value> = None;
    let mut cabi_compare_rc: Option<i32> = None;
    let mut cabi_last_err: Option<String> = None;

    if let Some(req_json) = compare_req_str {
        core_compare = abi_ctx
            .compare_json(&req_json)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());

        let bytes = req_json.as_bytes();
        if bytes.len() <= DIFF_ABI_CHUNK_CAP {
            let mut in_chunk = DiffAbiChunk {
                offset: 0,
                len: bytes.len() as u32,
                total_len: bytes.len() as u32,
                bytes: [0u8; DIFF_ABI_CHUNK_CAP],
            };
            in_chunk.bytes[..bytes.len()].copy_from_slice(bytes);

            let mut probe_buf = 0u64;
            let _ = diff_buf_new_from_chunk(Some(&in_chunk), Some(&mut probe_buf));
            if probe_buf != 0 {
                let _ = diff_buf_free(probe_buf);
            }

            let mut out_buf = 0u64;
            let rc = diff_compare_sync(ctx_handle, Some(&in_chunk), Some(&mut out_buf));
            cabi_compare_rc = Some(rc);
            if rc == 0 && out_buf != 0 {
                let mut assembled = Vec::new();
                let mut offset = 0u32;
                loop {
                    let mut read_chunk = DiffAbiChunk::default();
                    let read_rc = diff_buf_read(out_buf, offset, Some(&mut read_chunk));
                    if read_rc != 0 || read_chunk.len == 0 {
                        break;
                    }
                    assembled.extend_from_slice(&read_chunk.bytes[..read_chunk.len as usize]);
                    offset = offset.saturating_add(read_chunk.len);
                    if offset >= read_chunk.total_len {
                        break;
                    }
                }
                let _ = diff_buf_free(out_buf);
                cabi_compare = String::from_utf8(assembled)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok());
            } else {
                let mut err_chunk = DiffAbiChunk::default();
                if diff_last_error(ctx_handle, Some(&mut err_chunk)) == 0 && err_chunk.len > 0 {
                    cabi_last_err =
                        String::from_utf8(err_chunk.bytes[..err_chunk.len as usize].to_vec()).ok();
                }
            }
        }
    }

    let destroy_rc = diff_ctx_destroy(ctx_handle);
    ok_envelope(
        op,
        json!({
            "abi_version_rc": ver_rc,
            "major": major,
            "minor": minor,
            "core_negotiate_ok": core_ver_ok,
            "core_live_jobs": abi_ctx.live_job_count(),
            "capabilities_loaded": caps_json.is_some(),
            "core_compare": core_compare,
            "cabi_compare_rc": cabi_compare_rc,
            "cabi_compare": cabi_compare,
            "cabi_last_error": cabi_last_err,
            "destroy_rc": destroy_rc,
        }),
    )
}

fn run_searchable_segments(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::searchable_segments::{
        extract_searchable_segments, ChangeEventIndex, EventQuery, IndexedChangeEvent, SegmentInput,
    };

    let scopes: Vec<String> = from_payload!(
        op,
        payload
            .get("authorized_scopes")
            .cloned()
            .unwrap_or_else(|| json!([])),
        Vec<String>
    );
    let entries: Vec<SegmentInput> = from_payload!(
        op,
        payload.get("entries").cloned().unwrap_or_else(|| json!([])),
        Vec<SegmentInput>
    );
    let scope_refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
    let extracted = extract_searchable_segments(&scope_refs, &entries);

    let mut event_query_out: Option<Vec<IndexedChangeEvent>> = None;
    if let Some(events_val) = payload.get("events") {
        let events: Vec<IndexedChangeEvent> =
            from_payload!(op, events_val.clone(), Vec<IndexedChangeEvent>);
        let mut idx = ChangeEventIndex::new();
        for ev in events {
            idx.ingest(ev);
        }
        let query: EventQuery = payload
            .get("event_query")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .unwrap_or(None)
            .unwrap_or_default();
        event_query_out = Some(idx.query(&query));
    }

    serialize_result(
        op,
        Ok(json!({
            "segments": extracted,
            "queried_events": event_query_out,
        })),
    )
}

fn run_bm25_index(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::bm25_index::{Bm25Index, IndexConfig, IndexGenerationStore, UpdateEvent};
    use diff_sdk::searchable_segments::SegmentInput;

    let rule_version = opt_str(&payload, "rule_version").unwrap_or("1");
    let retention_days = opt_u64(&payload, "retention_days", 30);
    let config = IndexConfig::new(rule_version, retention_days);

    let scopes: Vec<String> = from_payload!(
        op,
        payload
            .get("authorized_scopes")
            .cloned()
            .unwrap_or_else(|| json!([])),
        Vec<String>
    );
    let scope_refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
    let query = opt_str(&payload, "query").unwrap_or("");
    let limit = opt_usize(&payload, "limit", 10);

    if let Some(events_val) = payload.get("events") {
        let events: Vec<UpdateEvent> = from_payload!(op, events_val.clone(), Vec<UpdateEvent>);
        let mut store = IndexGenerationStore::new(config);
        let apply_status = store.apply(&events);
        let search_out = store
            .active()
            .map(|idx| idx.search(&scope_refs, query, None, limit));
        return serialize_result(
            op,
            Ok(json!({
                "generation": store.generation(),
                "apply_status": apply_status,
                "verified_doc_ids": store.verified_doc_ids(),
                "search_outcome": search_out,
            })),
        );
    }

    let inputs: Vec<SegmentInput> = from_payload!(
        op,
        payload.get("inputs").cloned().unwrap_or_else(|| json!([])),
        Vec<SegmentInput>
    );
    let index = Bm25Index::build(&inputs, config);
    let outcome = index.search(&scope_refs, query, None, limit);
    serialize_result(
        op,
        Ok(json!({
            "generation": index.generation(),
            "total_docs": index.total_docs(),
            "total_terms": index.total_terms(),
            "model_calls_performed": index.model_calls_performed(),
            "search_outcome": outcome,
        })),
    )
}

fn run_candidate_retrieval(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::candidate_retrieval::{
        search_candidates, verify_candidates_with_sdk, CandidateSearchQuery, VerifyCandidatePair,
        VerifyCandidatesRequest,
    };
    use diff_sdk::{ContentRevision, ProfileRef};

    let action = opt_str(&payload, "action").unwrap_or("search");
    if action == "verify" {
        let left_label = opt_str(&payload, "left_label").unwrap_or("left.txt");
        let left_bytes = opt_str(&payload, "left_text").unwrap_or("").as_bytes();
        let top_k = opt_usize(&payload, "top_k", 10);
        let profile = ProfileRef::new(
            opt_str(&payload, "profile_id").unwrap_or("bytes/exact"),
            opt_str(&payload, "rule_revision").unwrap_or("1"),
        );
        let mut candidates_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut pair_specs: Vec<(String, Option<ContentRevision>)> = Vec::new();
        if let Some(arr) = payload.get("pairs").and_then(Value::as_array) {
            for item in arr {
                let Ok(path) = req_str(item, "path") else {
                    return err_envelope(op, "invalid_request", "verify pair missing `path`");
                };
                if let Some(text) = opt_str(item, "text") {
                    candidates_map.insert(path.to_string(), text.as_bytes().to_vec());
                }
                let expected_rev =
                    opt_str(item, "expected_revision").map(|s| ContentRevision(s.to_string()));
                pair_specs.push((path.to_string(), expected_rev));
            }
        }
        let pairs: Vec<VerifyCandidatePair<'_>> = pair_specs
            .iter()
            .map(|(p, rev)| VerifyCandidatePair {
                path: p.as_str(),
                expected_revision: rev.clone(),
            })
            .collect();
        let lookup = |path: &str| candidates_map.get(path).cloned();
        let report = verify_candidates_with_sdk(&VerifyCandidatesRequest {
            profile: &profile,
            left_label,
            left_bytes,
            pairs,
            lookup: &lookup,
            top_k,
        });
        return serialize_result(op, serde_json::to_value(report));
    }

    let query_val = payload.get("query").cloned().unwrap_or(payload);
    let query: CandidateSearchQuery = from_payload!(op, query_val, CandidateSearchQuery);
    let outcome = search_candidates(&query);
    serialize_result(op, serde_json::to_value(outcome))
}

#[cfg(feature = "eval-lab")]
fn run_rerank_bench(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::rerank_bench::{
        rerank_authorized_candidates, run_real_disk_benchmark, run_real_pipeline_rerank,
        run_retrieval_benchmark, BenchSample, BenchScaleTier, BenchmarkRequest, DiskBenchBudget,
        LinearFeatureWeights, PipelineDocument, RealPipelineRerankRequest, RerankCandidate,
        RerankMode, RerankRequest,
    };

    let action = opt_str(&payload, "action").unwrap_or("rerank");
    match action {
        "pipeline" => {
            let query = opt_str(&payload, "query").unwrap_or("").to_string();
            let authorized_scopes: Vec<String> = from_payload!(
                op,
                payload
                    .get("authorized_scopes")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<String>
            );
            let authorized_roots: Vec<String> = from_payload!(
                op,
                payload
                    .get("authorized_roots")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<String>
            );
            let documents: Vec<PipelineDocument> = from_payload!(
                op,
                payload
                    .get("documents")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<PipelineDocument>
            );
            let mode: RerankMode = match payload.get("mode") {
                Some(v) => from_payload!(op, v.clone(), RerankMode),
                None => RerankMode::Sag2Heuristic,
            };
            let top_k = opt_usize(&payload, "top_k", 10);
            let mmr_lambda = payload
                .get("mmr_lambda")
                .and_then(Value::as_f64)
                .unwrap_or(0.6);
            let weights: Option<LinearFeatureWeights> = payload
                .get("linear_weights")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .unwrap_or(None);
            let deadline_elapsed = opt_bool(&payload, "deadline_elapsed", false);
            let outcome = run_real_pipeline_rerank(&RealPipelineRerankRequest {
                query,
                authorized_scopes,
                authorized_roots,
                documents,
                reference_left: None,
                mode,
                top_k,
                mmr_lambda,
                linear_weights: weights.as_ref(),
                deadline_elapsed,
            });
            serialize_result(op, serde_json::to_value(outcome))
        }
        "benchmark" => {
            let samples: Vec<BenchSample> = from_payload!(
                op,
                payload.get("samples").cloned().unwrap_or_else(|| json!([])),
                Vec<BenchSample>
            );
            let executed_tiers: Vec<BenchScaleTier> = match payload.get("executed_tiers") {
                Some(v) => from_payload!(op, v.clone(), Vec<BenchScaleTier>),
                None => vec![BenchScaleTier::Tier1k],
            };
            let retrieved_map: BTreeMap<String, Vec<String>> = from_payload!(
                op,
                payload
                    .get("retrieved_by_query")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
                BTreeMap<String, Vec<String>>
            );
            let retrieval = |q: &str| retrieved_map.get(q).cloned().unwrap_or_default();
            let results = run_retrieval_benchmark(&BenchmarkRequest {
                samples,
                executed_tiers,
                retrieval: &retrieval,
                disk_bytes_per_query: opt_u64(&payload, "disk_bytes_per_query", 0),
                peak_memory_bytes: opt_u64(&payload, "peak_memory_bytes", 0),
                model_calls: opt_u64(&payload, "model_calls", 0),
                p95_latency_ms: payload
                    .get("p95_latency_ms")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
            });
            serialize_result(op, serde_json::to_value(results))
        }
        "disk_benchmark" => {
            let root = match req_str(&payload, "root") {
                Ok(v) => PathBuf::from(v),
                Err(msg) => return err_envelope(op, "invalid_request", msg),
            };
            let tiers: Vec<usize> = from_payload!(
                op,
                payload
                    .get("tiers")
                    .cloned()
                    .unwrap_or_else(|| json!([1000])),
                Vec<usize>
            );
            let budget: DiskBenchBudget = payload
                .get("budget")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .unwrap_or(None)
                .unwrap_or_default();
            let report = run_real_disk_benchmark(&root, &tiers, &budget);
            serialize_result(op, serde_json::to_value(report))
        }
        _ => {
            let candidates: Vec<RerankCandidate> = from_payload!(
                op,
                payload
                    .get("candidates")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<RerankCandidate>
            );
            let mode: RerankMode = match payload.get("mode") {
                Some(v) => from_payload!(op, v.clone(), RerankMode),
                None => RerankMode::DiversityDedup,
            };
            let top_k = opt_usize(&payload, "top_k", 10);
            let deadline_elapsed = opt_bool(&payload, "deadline_elapsed", false);
            let outcome = rerank_authorized_candidates(&RerankRequest {
                candidates,
                mode,
                top_k,
                scorer: None,
                deadline_elapsed,
            });
            serialize_result(op, serde_json::to_value(outcome))
        }
    }
}

fn run_lineage_history(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::lineage_history::{
        build_lineage_graph, query_change_history, HistoryEventRecord, HistoryQueryFilter,
        LineageObservation,
    };

    let action = opt_str(&payload, "action").unwrap_or("lineage");
    if action == "history" {
        let records: Vec<HistoryEventRecord> = from_payload!(
            op,
            payload.get("records").cloned().unwrap_or_else(|| json!([])),
            Vec<HistoryEventRecord>
        );
        let filter: HistoryQueryFilter = from_payload!(
            op,
            payload.get("filter").cloned().unwrap_or_else(|| json!({})),
            HistoryQueryFilter
        );
        let result = query_change_history(&records, &filter);
        return serialize_result(op, serde_json::to_value(result));
    }

    let observations: Vec<LineageObservation> = from_payload!(
        op,
        payload
            .get("observations")
            .cloned()
            .unwrap_or_else(|| json!([])),
        Vec<LineageObservation>
    );
    let graph = build_lineage_graph(&observations);
    let origin_for = opt_str(&payload, "origin_node_id").map(|id| graph.origin_verdict(id));
    serialize_result(
        op,
        Ok(json!({
            "graph": graph,
            "origin_verdict": origin_for,
        })),
    )
}

fn run_cross_format_alias(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::cross_format_alias::{
        trace_cross_format_relations, verify_cross_file_equivalence, AliasEntry, CrossFormatFact,
        UnitConversionRule,
    };

    let action = opt_str(&payload, "action").unwrap_or("trace");
    if action == "equivalence" {
        let left: CrossFormatFact = from_payload!(
            op,
            payload.get("left").cloned().unwrap_or(Value::Null),
            CrossFormatFact
        );
        let right: CrossFormatFact = from_payload!(
            op,
            payload.get("right").cloned().unwrap_or(Value::Null),
            CrossFormatFact
        );
        let rules: Vec<UnitConversionRule> = from_payload!(
            op,
            payload
                .get("conversion_rules")
                .cloned()
                .unwrap_or_else(|| json!([])),
            Vec<UnitConversionRule>
        );
        let left_bytes = opt_str(&payload, "left_text").map(str::as_bytes);
        let right_bytes = opt_str(&payload, "right_text").map(str::as_bytes);
        let result = verify_cross_file_equivalence(
            &left,
            &right,
            &rules,
            opt_bool(&payload, "left_formula_unknown", false),
            opt_bool(&payload, "right_page_missing", false),
            opt_bool(&payload, "right_locator_stale", false),
            left_bytes,
            right_bytes,
        );
        return serialize_result(op, serde_json::to_value(result));
    }

    let facts: Vec<CrossFormatFact> = from_payload!(
        op,
        payload.get("facts").cloned().unwrap_or_else(|| json!([])),
        Vec<CrossFormatFact>
    );
    let alias_table: Vec<AliasEntry> = from_payload!(
        op,
        payload
            .get("alias_table")
            .cloned()
            .unwrap_or_else(|| json!([])),
        Vec<AliasEntry>
    );
    let report = trace_cross_format_relations(&facts, &alias_table);
    serialize_result(op, serde_json::to_value(report))
}

fn run_multi_hop_impact(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::multi_hop_impact::{
        compare_impact_methods, expand_impact_paths, verify_impact_with_reread, BridgeEdge,
        ImpactBudget, ImpactCandidate, ImpactObject, ImpactReviewRequest, ImpactVerifyBudget,
    };

    let action = opt_str(&payload, "action").unwrap_or("verify");
    match action {
        "expand" => {
            let seed: ImpactObject = from_payload!(
                op,
                payload.get("seed").cloned().unwrap_or(Value::Null),
                ImpactObject
            );
            let objects: BTreeMap<String, ImpactObject> = from_payload!(
                op,
                payload
                    .get("objects")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
                BTreeMap<String, ImpactObject>
            );
            let edges: Vec<BridgeEdge> = from_payload!(
                op,
                payload.get("edges").cloned().unwrap_or_else(|| json!([])),
                Vec<BridgeEdge>
            );
            let budget = ImpactBudget::new(
                opt_u64(&payload, "max_hops", 3) as u32,
                opt_u64(&payload, "max_fanout", 16) as u32,
                opt_u64(&payload, "max_reads", 64) as u32,
                opt_u64(&payload, "time_budget_ms", 5_000),
            );
            let outcome = expand_impact_paths(&seed, &objects, &edges, budget);
            serialize_result(op, serde_json::to_value(outcome))
        }
        "compare" => {
            let graph: ImpactReviewRequest = from_payload!(
                op,
                payload.get("graph").cloned().unwrap_or(Value::Null),
                ImpactReviewRequest
            );
            let candidates: Vec<ImpactCandidate> = from_payload!(
                op,
                payload
                    .get("candidates")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<ImpactCandidate>
            );
            let (single, multi) = compare_impact_methods(&graph, &candidates);
            serialize_result(
                op,
                Ok(json!({
                    "single_hop": single,
                    "multi_hop": multi,
                })),
            )
        }
        _ => {
            let graph: ImpactReviewRequest = from_payload!(
                op,
                payload.get("graph").cloned().unwrap_or(Value::Null),
                ImpactReviewRequest
            );
            let candidates: Vec<ImpactCandidate> = from_payload!(
                op,
                payload
                    .get("candidates")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<ImpactCandidate>
            );
            let budget = ImpactVerifyBudget::new(
                opt_u64(&payload, "max_reads", 64) as u32,
                opt_u64(&payload, "time_budget_ms", 5_000),
            );
            let report = verify_impact_with_reread(&graph, &candidates, budget);
            serialize_result(op, serde_json::to_value(report))
        }
    }
}

#[cfg(feature = "legacy-enterprise")]
fn run_stale_recheck(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::stale_recheck::{
        classify_historical_claims, reconcile_recheck_queue, ChangeDelta, MaterialClaim,
        RecheckQueue, ReviewedObject,
    };

    let action = opt_str(&payload, "action").unwrap_or("classify");
    if action == "reconcile" {
        let queue: RecheckQueue = payload
            .get("queue")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .unwrap_or(None)
            .unwrap_or_else(RecheckQueue::new);
        let reviewed: Vec<ReviewedObject> = from_payload!(
            op,
            payload
                .get("reviewed")
                .cloned()
                .unwrap_or_else(|| json!([])),
            Vec<ReviewedObject>
        );
        let deltas: Vec<ChangeDelta> = from_payload!(
            op,
            payload.get("deltas").cloned().unwrap_or_else(|| json!([])),
            Vec<ChangeDelta>
        );
        let report = reconcile_recheck_queue(&queue, &reviewed, &deltas);
        return serialize_result(op, serde_json::to_value(report));
    }

    let claims: Vec<MaterialClaim> = from_payload!(
        op,
        payload.get("claims").cloned().unwrap_or_else(|| json!([])),
        Vec<MaterialClaim>
    );
    let report = classify_historical_claims(&claims);
    serialize_result(op, serde_json::to_value(report))
}

fn run_context_pack(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::context_pack::{
        build_task_context_pack, continue_context_pack, serve_context_pack_port, ContextBudget,
        ContextCandidate, ContextPort, ContextSeed, ContinuationCursor, ContinuationScope,
    };

    let budget: ContextBudget = from_payload!(
        op,
        payload.get("budget").cloned().unwrap_or(Value::Null),
        ContextBudget
    );
    let seed: ContextSeed = from_payload!(
        op,
        payload.get("seed").cloned().unwrap_or(Value::Null),
        ContextSeed
    );
    let candidates: Vec<ContextCandidate> = from_payload!(
        op,
        payload
            .get("candidates")
            .cloned()
            .unwrap_or_else(|| json!([])),
        Vec<ContextCandidate>
    );

    let action = opt_str(&payload, "action").unwrap_or("build");
    match action {
        "continue" => {
            let cursor: ContinuationCursor = from_payload!(
                op,
                payload.get("cursor").cloned().unwrap_or(Value::Null),
                ContinuationCursor
            );
            let scope_val = payload.get("scope").cloned().unwrap_or_else(|| json!({}));
            let scope = ContinuationScope {
                authorized_scope: opt_bool(&scope_val, "authorized_scope", true),
                revoked: opt_bool(&scope_val, "revoked", false),
                expired: opt_bool(&scope_val, "expired", false),
                disconnected: opt_bool(&scope_val, "disconnected", false),
            };
            let res = continue_context_pack(budget, &seed, &candidates, &cursor, &scope);
            serialize_result(op, serde_json::to_value(res))
        }
        "port" => {
            let port: ContextPort = match payload.get("port") {
                Some(v) => from_payload!(op, v.clone(), ContextPort),
                None => ContextPort::Sdk,
            };
            let res = serve_context_pack_port(port, budget, &seed, &candidates);
            serialize_result(op, serde_json::to_value(res))
        }
        _ => {
            let res = build_task_context_pack(budget, &seed, &candidates);
            serialize_result(op, serde_json::to_value(res))
        }
    }
}

fn run_proof_bundle(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::proof_bundle::{
        assemble_proof_bundle, export_masked_view, verify_proof_bundle, MaskingPolicy, ProofBundle,
    };

    let bundle: ProofBundle = from_payload!(
        op,
        payload.get("bundle").cloned().unwrap_or(Value::Null),
        ProofBundle
    );
    let originals_available = opt_bool(&payload, "originals_available", false);
    let sealed = if opt_bool(&payload, "seal", true) {
        assemble_proof_bundle(&bundle)
    } else {
        bundle
    };
    let verdict = verify_proof_bundle(&sealed, originals_available);
    let masked = payload
        .get("masking_policy")
        .cloned()
        .map(serde_json::from_value::<MaskingPolicy>)
        .transpose()
        .unwrap_or(None)
        .map(|policy| export_masked_view(&policy, &sealed));

    serialize_result(
        op,
        Ok(json!({
            "bundle": sealed,
            "verdict": verdict,
            "masked_view": masked,
        })),
    )
}

#[cfg(feature = "legacy-enterprise")]
fn run_policy_governance(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::policy_governance::{
        PolicyReviewWorkflow, PolicyRuleRegistry, RuleBinding, RuleContent, RuleReviewRequest,
        RuleScopeKey,
    };

    let scope: RuleScopeKey = from_payload!(
        op,
        payload.get("scope").cloned().unwrap_or(Value::Null),
        RuleScopeKey
    );
    let action = opt_str(&payload, "action").unwrap_or("publish");

    if action == "review" {
        let request: RuleReviewRequest = from_payload!(
            op,
            payload
                .get("review_request")
                .cloned()
                .unwrap_or(Value::Null),
            RuleReviewRequest
        );
        let mut wf = PolicyReviewWorkflow::new();
        if let Err(reason) = wf.submit_for_review(request.clone()) {
            return serialize_result(
                op,
                Ok(json!({ "submitted": false, "reject_reason": reason })),
            );
        }
        let approver = opt_str(&payload, "approver").unwrap_or(&request.reviewer);
        let ts_ms = payload
            .get("timestamp_ms")
            .and_then(Value::as_i64)
            .unwrap_or(request.timestamp_ms);
        let rationale = opt_str(&payload, "rationale").unwrap_or("approved");
        let approval = wf.record_approval(&request.rule_id, approver, ts_ms, rationale);
        let untampered = payload
            .get("live_content")
            .cloned()
            .map(serde_json::from_value::<RuleContent>)
            .transpose()
            .unwrap_or(None)
            .map(|c| wf.verify_untampered(&request.rule_id, &c));
        return serialize_result(
            op,
            Ok(json!({
                "submitted": true,
                "approval": approval,
                "untampered": untampered,
            })),
        );
    }

    let mut registry = PolicyRuleRegistry::new();
    if let Some(caps) = payload.get("host_capabilities").and_then(Value::as_array) {
        registry.set_host_capabilities(
            caps.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
        );
    }
    let binding: RuleBinding = from_payload!(
        op,
        payload.get("binding").cloned().unwrap_or(Value::Null),
        RuleBinding
    );
    let now_ms = payload.get("now_ms").and_then(Value::as_i64).unwrap_or(0);
    let expected_version = payload.get("expected_version").and_then(Value::as_u64);
    let rule_name = binding.name.clone();
    let outcome = registry.publish_version(&scope, now_ms, expected_version, binding);
    let active = registry.active_version(&scope, &rule_name).cloned();
    serialize_result(
        op,
        Ok(json!({
            "publish_outcome": outcome,
            "active_version": active,
        })),
    )
}

#[cfg(feature = "enterprise-self-host")]
fn run_self_host_service(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::self_host_service::{SelfHostedService, ServiceConfig};

    let volume = match req_str(&payload, "index_volume") {
        Ok(v) => PathBuf::from(v),
        Err(msg) => return err_envelope(op, "invalid_request", msg),
    };
    let disk_budget = opt_u64(&payload, "disk_budget_bytes", 10_000_000);
    let sim_free = opt_u64(&payload, "simulated_free_bytes", 10_000_000);
    let mut config = ServiceConfig::new(volume, disk_budget, sim_free);
    if let Some(mounts) = payload.get("read_only_mounts").and_then(Value::as_array) {
        for m in mounts.iter().filter_map(Value::as_str) {
            config = config.with_read_only_mount(m);
        }
    }
    if opt_bool(&payload, "retrieval_disabled", false) {
        config = config.with_retrieval_disabled();
    }

    let mut service = match SelfHostedService::new(config) {
        Ok(svc) => svc,
        Err(err) => return err_envelope(op, "invalid_request", err),
    };

    let health = service.health_and_capabilities();
    let mut build_report = None;
    if let Some(docs_arr) = payload.get("docs").and_then(Value::as_array) {
        let mut owned_docs: Vec<(String, String, String)> = Vec::new();
        for d in docs_arr {
            let id = opt_str(d, "doc_id").unwrap_or("").to_string();
            let scope = opt_str(d, "scope").unwrap_or("").to_string();
            let body = opt_str(d, "text").unwrap_or("").to_string();
            owned_docs.push((id, scope, body));
        }
        let doc_refs: Vec<(&str, &str, &str)> = owned_docs
            .iter()
            .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
            .collect();
        let auth_mounts: Vec<String> = from_payload!(
            op,
            payload
                .get("authorized_mounts")
                .cloned()
                .unwrap_or_else(|| json!([])),
            Vec<String>
        );
        let auth_refs: Vec<&str> = auth_mounts.iter().map(String::as_str).collect();
        match service.build_or_open_index(&doc_refs, &auth_refs) {
            Ok(rep) => build_report = Some(rep),
            Err(err) => return err_envelope(op, "invalid_request", err),
        }
    }

    let search_report = opt_str(&payload, "query").map(|q| service.search(q));
    let compare_resp = if let (Some(l), Some(r)) = (
        opt_str(&payload, "left_text"),
        opt_str(&payload, "right_text"),
    ) {
        Some(service.compare_pair(
            opt_str(&payload, "request_id").unwrap_or("self-host-cmp"),
            opt_str(&payload, "scope").unwrap_or("doc.txt"),
            l,
            r,
        ))
    } else {
        None
    };

    serialize_result(
        op,
        Ok(json!({
            "health": health,
            "build_report": build_report,
            "search_report": search_report,
            "compare_response": compare_resp,
        })),
    )
}

#[cfg(feature = "enterprise-self-host")]
fn run_project_isolation(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::project_isolation::{
        export_project_evidence, restore_project_backup, ProjectIsolatedStore, ProjectScope,
        ScopedDocumentRecord,
    };

    let scope: ProjectScope = from_payload!(
        op,
        payload.get("scope").cloned().unwrap_or(Value::Null),
        ProjectScope
    );
    let principal = opt_str(&payload, "principal").unwrap_or("alice");
    let mut store = ProjectIsolatedStore::new();
    let _ctx = store.open_context(scope.clone(), principal);

    if let Some(docs) = payload.get("documents").and_then(Value::as_array) {
        for d in docs {
            let rec: ScopedDocumentRecord = from_payload!(op, d.clone(), ScopedDocumentRecord);
            if let Err(err) = store.insert_document(rec, principal) {
                return err_envelope(op, "invalid_request", err);
            }
        }
    }

    if opt_bool(&payload, "revoke", false) {
        store.revoke_context_access(&scope, principal);
    }

    let query_scope: ProjectScope = payload
        .get("query_scope")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .unwrap_or(None)
        .unwrap_or_else(|| scope.clone());
    let query_principal = opt_str(&payload, "query_principal").unwrap_or(principal);
    let docs = store.query_documents(&query_scope, query_principal);
    let audit = store.export_audit_events(&query_scope.project_id, query_principal);

    let backup_verdict = if opt_bool(&payload, "test_backup_restore", false) {
        let backup = export_project_evidence(&mut store, &scope, principal);
        Some(restore_project_backup(&mut store, backup, query_principal))
    } else {
        None
    };

    serialize_result(
        op,
        Ok(json!({
            "documents": docs,
            "audit": audit,
            "backup_verdict": backup_verdict,
        })),
    )
}

#[cfg(feature = "legacy-enterprise")]
fn run_scale_concurrency(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::scale_concurrency::{
        record_tiered_benchmark, run_fair_scheduler, ConcurrencyLevel, ProjectQuota, QueuedOp,
        TierExecution,
    };

    let action = opt_str(&payload, "action").unwrap_or("tiers");
    if action == "scheduler" {
        let level: ConcurrencyLevel = match payload.get("level") {
            Some(v) => from_payload!(op, v.clone(), ConcurrencyLevel),
            None => ConcurrencyLevel::C1,
        };
        let mut quotas: HashMap<String, ProjectQuota> = HashMap::new();
        if let Some(qmap) = payload.get("quotas").and_then(Value::as_object) {
            for (proj, qv) in qmap {
                let max_queue_depth = opt_usize(qv, "max_queue_depth", 16);
                let timeout_ms = opt_u64(qv, "op_timeout_ms", 5_000);
                quotas.insert(
                    proj.clone(),
                    ProjectQuota {
                        max_queue_depth,
                        op_timeout: Duration::from_millis(timeout_ms),
                    },
                );
            }
        }
        let mut ops: Vec<QueuedOp> = Vec::new();
        if let Some(arr) = payload.get("ops").and_then(Value::as_array) {
            for item in arr {
                ops.push(QueuedOp {
                    project_id: opt_str(item, "project_id").unwrap_or("proj-1").to_string(),
                    op_id: opt_str(item, "op_id").unwrap_or("op-1").to_string(),
                    payload_fingerprint: opt_u64(item, "payload_fingerprint", 1),
                    simulate_disconnect: opt_bool(item, "simulate_disconnect", false),
                    simulate_slow: opt_bool(item, "simulate_slow", false),
                    cancel: opt_bool(item, "cancel", false),
                });
            }
        }
        let run = run_fair_scheduler(level, &quotas, ops, None::<fn(&QueuedOp) -> u64>);
        let outcomes: Vec<Value> = run
            .outcomes
            .iter()
            .map(|o| {
                json!({
                    "op_id": o.op_id,
                    "project_id": o.project_id,
                    "state": o.state,
                    "verdict": o.verdict.as_ref().map(|v| json!({
                        "project_id": v.project_id,
                        "op_id": v.op_id,
                        "verdict_fingerprint": v.verdict_fingerprint,
                        "identical": v.identical,
                    })),
                })
            })
            .collect();
        return serialize_result(
            op,
            Ok(json!({
                "outcomes": outcomes,
                "metrics": run.metrics,
            })),
        );
    }

    let executions: Vec<TierExecution> = from_payload!(
        op,
        payload
            .get("executions")
            .cloned()
            .unwrap_or_else(|| json!([])),
        Vec<TierExecution>
    );
    let record = record_tiered_benchmark(&executions);
    serialize_result(op, serde_json::to_value(record))
}

#[cfg(feature = "legacy-enterprise")]
fn run_host_workspace_pilot(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::host_workspace_pilot::{
        classify_workspace_assets, replay_workspace_edits, HostAssetEntry, WorkspaceEditStep,
    };

    let action = opt_str(&payload, "action").unwrap_or("classify");
    if action == "replay" {
        let edits: Vec<WorkspaceEditStep> = from_payload!(
            op,
            payload.get("edits").cloned().unwrap_or_else(|| json!([])),
            Vec<WorkspaceEditStep>
        );
        return match replay_workspace_edits(&edits) {
            Ok(report) => serialize_result(op, serde_json::to_value(report)),
            Err(err) => err_envelope(op, err.reason.as_str(), err.message),
        };
    }

    let left: Vec<HostAssetEntry> = from_payload!(
        op,
        payload.get("left").cloned().unwrap_or_else(|| json!([])),
        Vec<HostAssetEntry>
    );
    let right: Vec<HostAssetEntry> = from_payload!(
        op,
        payload.get("right").cloned().unwrap_or_else(|| json!([])),
        Vec<HostAssetEntry>
    );
    let left_label = opt_str(&payload, "left_label").unwrap_or("left");
    let right_label = opt_str(&payload, "right_label").unwrap_or("right");
    let report = classify_workspace_assets(&left, &right, left_label, right_label);
    serialize_result(op, serde_json::to_value(report))
}

fn run_work_product_guard(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::work_product_guard::{
        build_auto_artifact, build_cleanup_preview, classify_path_automatically,
        is_auto_protected_work_product, verify_work_product_content, KeepRuleSet,
        WorkProductArtifact,
    };

    let action = opt_str(&payload, "action").unwrap_or("preview");
    if action == "verify_content" {
        let artifact: WorkProductArtifact = from_payload!(
            op,
            payload.get("artifact").cloned().unwrap_or(Value::Null),
            WorkProductArtifact
        );
        let baseline = opt_str(&payload, "baseline_text").unwrap_or("").as_bytes();
        let candidate = opt_str(&payload, "candidate_text").unwrap_or("").as_bytes();
        let check = verify_work_product_content(&artifact, baseline, candidate);
        return serialize_result(op, serde_json::to_value(check));
    }

    let keep_rules: KeepRuleSet = payload
        .get("keep_rules")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .unwrap_or(None)
        .unwrap_or_else(KeepRuleSet::new);
    let now_unix = opt_u64(&payload, "now_unix", 0);

    if action == "auto_classify" {
        let mut paths: Vec<String> = Vec::new();
        if let Some(arr) = payload.get("paths").and_then(Value::as_array) {
            paths.extend(arr.iter().filter_map(Value::as_str).map(str::to_string));
        }
        if let Some(path) = opt_str(&payload, "path") {
            paths.push(path.to_string());
        }

        let mut classified = Vec::with_capacity(paths.len());
        let mut artifacts = Vec::with_capacity(paths.len());
        for path in &paths {
            let (classification, attribution_status) = classify_path_automatically(path);
            let auto_protected = is_auto_protected_work_product(path);
            artifacts.push(build_auto_artifact(path, 0, None));
            classified.push(json!({
                "path": path,
                "classification": classification,
                "attribution_status": attribution_status,
                "auto_protected": auto_protected,
            }));
        }
        let preview = build_cleanup_preview(&artifacts, &keep_rules, now_unix);
        return serialize_result(
            op,
            Ok(json!({
                "classified": classified,
                "preview": preview,
            })),
        );
    }

    let artifacts: Vec<WorkProductArtifact> = from_payload!(
        op,
        payload
            .get("artifacts")
            .cloned()
            .unwrap_or_else(|| json!([])),
        Vec<WorkProductArtifact>
    );
    let preview = build_cleanup_preview(&artifacts, &keep_rules, now_unix);
    serialize_result(op, serde_json::to_value(preview))
}

fn run_tree_three_way_merge(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::tree_three_way_merge::{
        build_merge_plan, compute_three_way_conflict_graph, execute_merge_plan_with_batch,
        undo_merge_plan_with_batch, MergeError, MergeSourceRoots, Resolution, TreeSnapshot,
    };

    let action = match payload.get("action") {
        None => "plan",
        Some(Value::String(value)) => value.as_str(),
        Some(_) => {
            return err_envelope(op, "invalid_request", "`action` must be a string");
        }
    };
    if !matches!(action, "plan" | "execute" | "undo") {
        return err_envelope(
            op,
            "invalid_request",
            format!("invalid `action` value `{action}`"),
        );
    }

    let batch_id = match payload.get("batch_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) if !value.trim().is_empty() => Some(value.as_str()),
        _ => {
            return err_envelope(
                op,
                "invalid_request",
                "`batch_id` must be null or a non-empty string",
            );
        }
    };

    let base: TreeSnapshot = from_payload!(
        op,
        payload.get("base").cloned().unwrap_or_else(|| json!({})),
        TreeSnapshot
    );
    let left: TreeSnapshot = from_payload!(
        op,
        payload.get("left").cloned().unwrap_or_else(|| json!({})),
        TreeSnapshot
    );
    let right: TreeSnapshot = from_payload!(
        op,
        payload.get("right").cloned().unwrap_or_else(|| json!({})),
        TreeSnapshot
    );
    let resolutions: BTreeMap<String, Resolution> = from_payload!(
        op,
        payload
            .get("resolutions")
            .cloned()
            .unwrap_or_else(|| json!({})),
        BTreeMap<String, Resolution>
    );

    let graph = compute_three_way_conflict_graph(&base, &left, &right);
    let plan = build_merge_plan(&base, &left, &right, &graph, &resolutions);
    let unresolved_conflicts = plan.unresolved_conflicts.clone();

    if action == "undo" {
        let target_root = match req_non_empty_str(&payload, "target_root") {
            Ok(value) => PathBuf::from(value),
            Err(msg) => return err_envelope(op, "invalid_request", msg),
        };
        let journal_path = match req_non_empty_str(&payload, "journal_path") {
            Ok(value) => PathBuf::from(value),
            Err(msg) => return err_envelope(op, "invalid_request", msg),
        };

        let undo_receipt =
            match undo_merge_plan_with_batch(&plan, &target_root, &journal_path, batch_id) {
                Ok(receipt) => receipt,
                Err(MergeError::SourceMissing(msg))
                    if msg.contains("no undoable journal entries") =>
                {
                    return err_envelope(op, "nothing_to_undo", "no undoable journal entries");
                }
                Err(MergeError::JournalMismatch(msg)) => {
                    return err_envelope(op, "journal_mismatch", msg);
                }
                Err(err) => return err_envelope(op, "io_error", err.to_string()),
            };

        let changed_paths = undo_receipt.undone_paths.clone();
        let mut all_unresolved = Vec::new();
        for path in &unresolved_conflicts {
            push_unique_path(&mut all_unresolved, path.as_str());
        }
        for path in &undo_receipt.skipped_modified_paths {
            push_unique_path(&mut all_unresolved, path.as_str());
        }
        for path in &undo_receipt.skipped_missing_paths {
            push_unique_path(&mut all_unresolved, path.as_str());
        }
        for path in &undo_receipt.skipped_occupied_paths {
            push_unique_path(&mut all_unresolved, path.as_str());
        }

        let mut results = Vec::new();
        for _ in &changed_paths {
            results.push(ca_report::StepResult {
                index: results.len(),
                outcome: ca_report::StepOutcome::Done,
                backup: None,
            });
        }
        for (paths, reason) in [
            (&undo_receipt.skipped_modified_paths, "modified in target"),
            (&undo_receipt.skipped_missing_paths, "missing from target"),
            (&undo_receipt.skipped_occupied_paths, "target path occupied"),
            (&unresolved_conflicts, "unresolved conflict"),
        ] {
            for _ in paths {
                results.push(ca_report::StepResult {
                    index: results.len(),
                    outcome: ca_report::StepOutcome::Skipped {
                        reason: reason.to_string(),
                    },
                    backup: None,
                });
            }
        }

        let report = ca_report::ExecutionReport {
            results,
            bytes_copied: 0,
            cancelled: false,
            aborted: false,
        };
        let completed = undo_receipt.completed
            && !changed_paths.is_empty()
            && report.completed() > 0
            && report.is_clean()
            && all_unresolved.is_empty();
        let undone = !changed_paths.is_empty();
        return set_report_fields(
            ok_envelope(
                op,
                json!({
                    "graph": graph,
                    "plan": plan,
                    "undo_receipt": undo_receipt,
                    "undone": undone,
                }),
            ),
            completed,
            changed_paths,
            all_unresolved,
        );
    }

    if action == "execute" {
        let left_root = match req_non_empty_str(&payload, "left_root") {
            Ok(value) => PathBuf::from(value),
            Err(msg) => return err_envelope(op, "invalid_request", msg),
        };
        let right_root = match req_non_empty_str(&payload, "right_root") {
            Ok(value) => PathBuf::from(value),
            Err(msg) => return err_envelope(op, "invalid_request", msg),
        };
        let target_root = match req_non_empty_str(&payload, "target_root") {
            Ok(value) => PathBuf::from(value),
            Err(msg) => return err_envelope(op, "invalid_request", msg),
        };
        let journal_path = match req_non_empty_str(&payload, "journal_path") {
            Ok(value) => PathBuf::from(value),
            Err(msg) => return err_envelope(op, "invalid_request", msg),
        };
        let sources = MergeSourceRoots {
            left: left_root,
            right: right_root,
        };
        let stop_after = payload
            .get("stop_after")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok());

        let receipt = match execute_merge_plan_with_batch(
            &plan,
            &sources,
            &target_root,
            &journal_path,
            stop_after,
            batch_id,
        ) {
            Ok(receipt) => receipt,
            Err(MergeError::JournalMismatch(msg)) => {
                return err_envelope(op, "journal_mismatch", msg);
            }
            Err(err) => return err_envelope(op, "io_error", err.to_string()),
        };

        let changed_paths = receipt.committed.clone();
        let mut all_unresolved = Vec::new();
        for path in &receipt.unresolved_conflicts {
            push_unique_path(&mut all_unresolved, path.as_str());
        }
        for entry in &receipt.external_preserved {
            push_unique_path(&mut all_unresolved, entry.target.as_str());
        }
        for path in &receipt.externally_modified {
            push_unique_path(&mut all_unresolved, path.as_str());
        }
        for path in &receipt.missing_or_moved {
            push_unique_path(&mut all_unresolved, path.as_str());
        }
        let mut results = Vec::new();
        for (index, step) in plan.steps.iter().enumerate() {
            let path = step.target.as_str();
            let outcome = if receipt
                .committed
                .iter()
                .any(|committed| committed.as_str() == path)
                || receipt
                    .already_committed
                    .iter()
                    .any(|committed| committed.as_str() == path)
            {
                ca_report::StepOutcome::Done
            } else if receipt
                .external_preserved
                .iter()
                .any(|entry| entry.target.as_str() == path)
            {
                ca_report::StepOutcome::Skipped {
                    reason: "external preserved".to_string(),
                }
            } else if receipt
                .externally_modified
                .iter()
                .any(|modified| modified.as_str() == path)
            {
                ca_report::StepOutcome::Skipped {
                    reason: "externally modified".to_string(),
                }
            } else if receipt
                .missing_or_moved
                .iter()
                .any(|missing| missing.as_str() == path)
            {
                ca_report::StepOutcome::Skipped {
                    reason: "missing or moved".to_string(),
                }
            } else {
                ca_report::StepOutcome::Skipped {
                    reason: "not committed".to_string(),
                }
            };
            results.push(ca_report::StepResult {
                index,
                outcome,
                backup: None,
            });
        }
        for conflict in &receipt.unresolved_conflicts {
            if !plan
                .steps
                .iter()
                .any(|step| step.target.as_str() == conflict.as_str())
            {
                results.push(ca_report::StepResult {
                    index: results.len(),
                    outcome: ca_report::StepOutcome::Skipped {
                        reason: "unresolved conflict".to_string(),
                    },
                    backup: None,
                });
            }
        }

        let report = ca_report::ExecutionReport {
            results,
            bytes_copied: 0,
            cancelled: receipt.interrupted,
            aborted: false,
        };
        let completed = !plan.steps.is_empty()
            && receipt.is_complete()
            && report.completed() > 0
            && report.is_clean()
            && all_unresolved.is_empty();
        return set_report_fields(
            ok_envelope(
                op,
                json!({
                    "graph": graph,
                    "plan": plan,
                    "receipt": receipt,
                }),
            ),
            completed,
            changed_paths,
            all_unresolved,
        );
    }

    set_report_fields(
        ok_envelope(
            op,
            json!({
                "graph": graph,
                "plan": plan,
            }),
        ),
        false,
        Vec::new(),
        unresolved_conflicts,
    )
}

fn run_tree_restore_engine(op: &str, payload: Value) -> (Value, i32) {
    use std::collections::HashSet;

    use diff_sdk::tree_restore_engine::{
        destination_state, detect_renames_between_generations, execute_staged_restore,
        preview_restore, FaultInjection, RestoreAuthorization, RestoreScope, TargetState,
        TreeSnapshot,
    };

    fn path_string<T: AsRef<Path>>(value: &T) -> String {
        value.as_ref().to_string_lossy().into_owned()
    }

    fn path_under_prefix(entry_path: &str, prefix: &str) -> bool {
        let prefix = prefix.trim_end_matches(['/', '\\']);
        if prefix.is_empty() {
            return true;
        }
        entry_path == prefix
            || entry_path
                .strip_prefix(prefix)
                .map_or(false, |rest| rest.starts_with('/') || rest.starts_with('\\'))
    }

    let action = match payload.get("action") {
        None => "preview",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => {
            return err_envelope(op, "invalid_request", "`action` must be a string");
        }
    };
    if !matches!(action, "preview" | "execute" | "renames") {
        return err_envelope(
            op,
            "invalid_request",
            format!("unknown action `{action}`; expected `preview`, `execute`, or `renames`"),
        );
    }

    if action == "renames" {
        let earlier: TreeSnapshot = from_payload!(
            op,
            payload.get("earlier").cloned().unwrap_or(Value::Null),
            TreeSnapshot
        );
        let later: TreeSnapshot = from_payload!(
            op,
            payload.get("later").cloned().unwrap_or(Value::Null),
            TreeSnapshot
        );
        let renames = detect_renames_between_generations(&earlier, &later);
        return serialize_result(op, serde_json::to_value(renames));
    }

    let snapshot: TreeSnapshot = from_payload!(
        op,
        payload.get("snapshot").cloned().unwrap_or(Value::Null),
        TreeSnapshot
    );

    let scope_value = match payload.get("scope") {
        None | Some(Value::Null) => {
            return err_envelope(
                op,
                "invalid_request",
                "`scope` is required and must not be null",
            );
        }
        Some(value) => value.clone(),
    };
    let scope: RestoreScope = from_payload!(op, scope_value, RestoreScope);
    if let Err(msg) = scope.validate() {
        return err_envelope(op, "invalid_request", msg);
    }

    let auth: RestoreAuthorization = match payload.get("authorization") {
        None | Some(Value::Null) => RestoreAuthorization::default(),
        Some(value) => from_payload!(op, value.clone(), RestoreAuthorization),
    };

    if action == "execute" {
        let dest_raw = match req_str(&payload, "destination_root") {
            Ok(v) => v,
            Err(msg) => return err_envelope(op, "invalid_request", msg),
        };
        if dest_raw.trim().is_empty() {
            return err_envelope(
                op,
                "invalid_request",
                "`destination_root` must not be empty",
            );
        }
        let ckpt_raw = match req_str(&payload, "checkpoint_dir") {
            Ok(v) => v,
            Err(msg) => return err_envelope(op, "invalid_request", msg),
        };
        if ckpt_raw.trim().is_empty() {
            return err_envelope(op, "invalid_request", "`checkpoint_dir` must not be empty");
        }
        let scope_matches_snapshot = match &scope {
            RestoreScope::FullTree => true,
            RestoreScope::Subtree { prefix } => snapshot
                .entries
                .iter()
                .any(|entry| path_under_prefix(&path_string(&entry.path), prefix)),
            RestoreScope::SelectedPaths { paths } => paths.iter().all(|selected| {
                snapshot
                    .entries
                    .iter()
                    .any(|entry| path_under_prefix(&path_string(&entry.path), selected))
            }),
        };
        if !scope_matches_snapshot {
            return err_envelope(
                op,
                "invalid_request",
                "restore scope does not match any entry in the snapshot",
            );
        }

        let dest = PathBuf::from(dest_raw);
        let ckpt = PathBuf::from(ckpt_raw);
        let faults = FaultInjection::default();
        return match execute_staged_restore(&snapshot, &dest, &ckpt, &scope, &auth, &faults) {
            Ok(outcome) => {
                let skipped_paths: HashSet<String> = outcome
                    .skipped_already_present
                    .iter()
                    .map(|entry| path_string(entry))
                    .collect();
                let changed_paths: Vec<String> = outcome
                    .verified_entries
                    .iter()
                    .map(|entry| path_string(entry))
                    .filter(|path| !skipped_paths.contains(path))
                    .collect();

                let mut unresolved_paths: Vec<String> = outcome
                    .missing_originals
                    .iter()
                    .map(|item| path_string(item))
                    .collect();
                unresolved_paths
                    .extend(outcome.degraded_links.iter().map(|item| path_string(item)));

                let mut results = Vec::new();
                for path in &outcome.verified_entries {
                    let step_outcome = if skipped_paths.contains(&path_string(path)) {
                        ca_report::StepOutcome::Skipped {
                            reason: "already present".to_string(),
                        }
                    } else {
                        ca_report::StepOutcome::Done
                    };
                    results.push(ca_report::StepResult {
                        index: results.len(),
                        outcome: step_outcome,
                        backup: None,
                    });
                }
                for path in &outcome.skipped_already_present {
                    if !outcome.verified_entries.iter().any(|v| v == path) {
                        results.push(ca_report::StepResult {
                            index: results.len(),
                            outcome: ca_report::StepOutcome::Skipped {
                                reason: "already present".to_string(),
                            },
                            backup: None,
                        });
                    }
                }
                for _ in &outcome.missing_originals {
                    results.push(ca_report::StepResult {
                        index: results.len(),
                        outcome: ca_report::StepOutcome::Skipped {
                            reason: "missing original".to_string(),
                        },
                        backup: None,
                    });
                }
                for _ in &outcome.degraded_links {
                    results.push(ca_report::StepResult {
                        index: results.len(),
                        outcome: ca_report::StepOutcome::Skipped {
                            reason: "degraded link".to_string(),
                        },
                        backup: None,
                    });
                }
                let report = ca_report::ExecutionReport {
                    results,
                    bytes_copied: 0,
                    cancelled: false,
                    aborted: false,
                };
                let completed = !changed_paths.is_empty()
                    && outcome.verified_complete
                    && report.completed() > 0
                    && report.is_clean()
                    && unresolved_paths.is_empty();
                let response = serialize_result(op, serde_json::to_value(outcome));
                set_report_fields(response, completed, changed_paths, unresolved_paths)
            }
            Err(err) => err_envelope(op, "restore_failed", err.to_string()),
        };
    }

    let target: TargetState = match payload.get("target") {
        None | Some(Value::Null) => match opt_str(&payload, "destination_root") {
            Some(root) if !root.trim().is_empty() => destination_state(Path::new(root)),
            Some(_) => {
                return err_envelope(
                    op,
                    "invalid_request",
                    "`destination_root` must not be empty",
                );
            }
            None => {
                return err_envelope(
                    op,
                    "invalid_request",
                    "expected `target` or `destination_root`",
                );
            }
        },
        Some(value) => from_payload!(op, value.clone(), TargetState),
    };

    match preview_restore(&snapshot, &target, &scope, &auth) {
        Ok(report) => {
            let mut unresolved_paths: Vec<String> = report
                .overwrite_blocks
                .iter()
                .map(|block| path_string(&block.path))
                .collect();
            unresolved_paths.extend(
                report
                    .missing_originals
                    .iter()
                    .map(|item| path_string(item)),
            );
            let response = serialize_result(op, serde_json::to_value(report));
            set_report_fields(response, false, Vec::new(), unresolved_paths)
        }
        Err(err) => err_envelope(op, "invalid_request", err.to_string()),
    }
}

fn run_merge_preview(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::diff_plan::merge::{
        preview_merge3, ByteSpan, MergeKindPreview, MergeStrategy,
    };

    fn resolve_part(
        op: &str,
        payload: &Value,
        inline_key: &str,
        path_key: &str,
    ) -> Result<String, (Value, i32)> {
        let inline = payload.get(inline_key).filter(|value| !value.is_null());
        let path = payload.get(path_key).filter(|value| !value.is_null());

        if inline.is_some() && path.is_some() {
            return Err(err_envelope(
                op,
                "invalid_request",
                format!("`{inline_key}` and `{path_key}` must not both be provided"),
            ));
        }

        if let Some(path_value) = path {
            let raw_path = match path_value.as_str() {
                Some(value) if !value.trim().is_empty() => value,
                _ => {
                    return Err(err_envelope(
                        op,
                        "invalid_request",
                        format!("`{path_key}` must be a non-empty string"),
                    ));
                }
            };
            return std::fs::read_to_string(raw_path).map_err(|err| {
                err_envelope(
                    op,
                    "io_error",
                    format!("failed to read `{raw_path}`: {err}"),
                )
            });
        }

        if let Some(inline_value) = inline {
            return match inline_value.as_str() {
                Some(value) => Ok(value.to_owned()),
                None => Err(err_envelope(
                    op,
                    "invalid_request",
                    format!("`{inline_key}` must be a string"),
                )),
            };
        }

        Err(err_envelope(
            op,
            "invalid_request",
            format!("expected `{inline_key}` or `{path_key}`"),
        ))
    }

    fn push_conflict_block(out: &mut String, block: &str) {
        out.push_str(block);
        if !block.is_empty() && !block.ends_with('\n') {
            out.push('\n');
        }
    }

    fn checked_utf8_slice<'a>(
        op: &str,
        label: &str,
        src: &'a str,
        span: ByteSpan,
    ) -> Result<&'a str, (Value, i32)> {
        let start = match usize::try_from(span.start) {
            Ok(value) => value,
            Err(_) => {
                return Err(err_envelope(
                    op,
                    "internal_error",
                    format!("byte span start {} for `{label}` exceeds usize", span.start),
                ));
            }
        };
        let end = match usize::try_from(span.end) {
            Ok(value) => value,
            Err(_) => {
                return Err(err_envelope(
                    op,
                    "internal_error",
                    format!("byte span end {} for `{label}` exceeds usize", span.end),
                ));
            }
        };

        let invalid_message = || {
            format!(
                "invalid UTF-8 byte range {start}..{end} for `{label}` (len {})",
                src.len()
            )
        };
        if start > end
            || end > src.len()
            || !src.is_char_boundary(start)
            || !src.is_char_boundary(end)
        {
            return Err(err_envelope(op, "internal_error", invalid_message()));
        }

        src.get(start..end)
            .ok_or_else(|| err_envelope(op, "internal_error", invalid_message()))
    }

    let base = match resolve_part(op, &payload, "base", "base_path") {
        Ok(value) => value,
        Err(response) => return response,
    };
    let left = match resolve_part(op, &payload, "left", "left_path") {
        Ok(value) => value,
        Err(response) => return response,
    };
    let right = match resolve_part(op, &payload, "right", "right_path") {
        Ok(value) => value,
        Err(response) => return response,
    };

    let strategy = match payload.get("strategy") {
        None => "default_separation",
        Some(Value::String(value)) => value.as_str(),
        Some(_) => {
            return err_envelope(op, "invalid_request", "`strategy` must be a string");
        }
    };
    if !matches!(
        strategy,
        "default_separation"
            | "changed_lines_only"
            | "fail_on_conflict"
            | "prefer_left"
            | "prefer_right"
            | "conflict_markers"
    ) {
        return err_envelope(
            op,
            "invalid_request",
            format!("unknown merge preview strategy `{strategy}`"),
        );
    }

    let engine_strategy = if strategy == "changed_lines_only"
        || opt_str(&payload, "conflict_scope") == Some("changed_lines_only")
    {
        MergeStrategy::ChangedLinesOnly
    } else {
        MergeStrategy::DefaultSeparation
    };

    let preview = preview_merge3(&base, &left, &right, engine_strategy);

    if strategy == "fail_on_conflict" && preview.conflicts > 0 {
        return err_envelope(
            op,
            "merge_conflict",
            format!(
                "merge preview found {} unresolved conflict(s)",
                preview.conflicts
            ),
        );
    }

    let merged_text = if matches!(
        strategy,
        "default_separation" | "changed_lines_only" | "fail_on_conflict"
    ) {
        preview.merged_text.clone()
    } else {
        let mut merged = String::new();
        for region in &preview.regions {
            let _base_slice = match checked_utf8_slice(op, "base", &base, region.base_bytes) {
                Ok(slice) => slice,
                Err(response) => return response,
            };
            let left_slice = match checked_utf8_slice(op, "left", &left, region.left_bytes) {
                Ok(slice) => slice,
                Err(response) => return response,
            };
            let right_slice = match checked_utf8_slice(op, "right", &right, region.right_bytes) {
                Ok(slice) => slice,
                Err(response) => return response,
            };
            let output_slice = match checked_utf8_slice(
                op,
                "merged_text",
                &preview.merged_text,
                region.output_bytes,
            ) {
                Ok(slice) => slice,
                Err(response) => return response,
            };
            match &region.kind {
                MergeKindPreview::Conflict => match strategy {
                    "prefer_left" => merged.push_str(left_slice),
                    "prefer_right" => merged.push_str(right_slice),
                    "conflict_markers" => {
                        merged.push_str("<<<<<<< left\n");
                        push_conflict_block(&mut merged, left_slice);
                        merged.push_str("=======\n");
                        push_conflict_block(&mut merged, right_slice);
                        merged.push_str(">>>>>>> right\n");
                    }
                    _ => {}
                },
                _ => {
                    merged.push_str(output_slice);
                }
            }
        }
        merged
    };

    let unresolved_paths: Vec<String> = (0..preview.conflicts)
        .map(|index| format!("conflict_region_{index}"))
        .collect();

    set_report_fields(
        ok_envelope(
            op,
            serde_json::json!({
                "read_only": preview.read_only,
                "can_auto_commit": preview.can_auto_commit,
                "can_auto_merge": preview.can_auto_commit,
                "strategy": strategy,
                "engine_strategy": preview.strategy,
                "conflicts": preview.conflicts,
                "is_clean": preview.is_clean,
                "merged_text": merged_text,
                "regions": preview.regions,
                "conflict_regions": preview.conflict_regions,
            }),
        ),
        false,
        Vec::new(),
        unresolved_paths,
    )
}

#[cfg(feature = "multi-device-sync")]
fn run_sync_endpoint_engine(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::sync_endpoint_engine::{
        run_delta_transfer, split_into_chunks, FaultEndpoint, MemoryDestination, SyncBaselineState,
        SyncDirection, TransferLedger, DEFAULT_CHUNK_SIZE,
    };

    let action = opt_str(&payload, "action").unwrap_or("transfer");
    if action == "baseline" {
        let state = SyncBaselineState::new(
            opt_str(&payload, "local_label").unwrap_or("local"),
            opt_str(&payload, "remote_label").unwrap_or("remote"),
            SyncDirection::Bidirectional,
        );
        return serialize_result(op, serde_json::to_value(state));
    }

    let data = opt_str(&payload, "payload_text").unwrap_or("").as_bytes();
    let chunk_size = opt_u64(&payload, "chunk_size", DEFAULT_CHUNK_SIZE);
    let now_unix_ms = opt_u64(&payload, "now_unix_ms", 1_000);

    if action == "split" {
        return match split_into_chunks(data, chunk_size) {
            Ok(manifest) => serialize_result(op, serde_json::to_value(manifest)),
            Err(err) => err_envelope(op, "invalid_request", format!("{err:?}")),
        };
    }

    let endpoint = FaultEndpoint::new(
        opt_str(&payload, "endpoint_label").unwrap_or("remote"),
        data.to_vec(),
    );
    let mut ledger = TransferLedger::new();
    let mut dest = MemoryDestination::new();
    let outcome = run_delta_transfer(
        &endpoint,
        data,
        chunk_size,
        now_unix_ms,
        &mut ledger,
        &mut dest,
    );
    serialize_result(
        op,
        Ok(json!({
            "outcome": outcome,
            "bytes_transferred": ledger.bytes_transferred(),
            "staged_indices": ledger.staged_indices(),
        })),
    )
}

#[cfg(feature = "legacy-enterprise")]
fn run_desktop_workbench_readonly(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::desktop_workbench_readonly::{Workbench, WorkbenchSide};
    use diff_sdk::CsvRules;

    let mut wb = Workbench::new();
    if let Some(rules_val) = payload.get("csv_rules") {
        let rules: CsvRules = from_payload!(op, rules_val.clone(), CsvRules);
        wb.set_csv_rules(rules);
    }

    if let Some(left_files) = payload.get("left_files").and_then(Value::as_array) {
        for p in left_files.iter().filter_map(Value::as_str) {
            if let Err(err) = wb.pick_file(WorkbenchSide::Left, PathBuf::from(p)) {
                return err_envelope(op, &err.code, err.message);
            }
        }
    }
    if let Some(right_files) = payload.get("right_files").and_then(Value::as_array) {
        for p in right_files.iter().filter_map(Value::as_str) {
            if let Err(err) = wb.pick_file(WorkbenchSide::Right, PathBuf::from(p)) {
                return err_envelope(op, &err.code, err.message);
            }
        }
    }

    let preview = wb.scope_preview();
    let report = wb.run();
    let viewer_summary = if opt_bool(&payload, "open_viewer", false) {
        wb.open_viewer(0).ok().map(|mut v| {
            let drifted = v.check_drift();
            json!({
                "total_changes": v.total_changes(),
                "changes_len": v.changes().len(),
                "stale": v.stale(),
                "drifted": drifted,
            })
        })
    } else {
        None
    };

    let pairs_json: Vec<Value> = report
        .pairs
        .iter()
        .map(|p| {
            json!({
                "index": p.index,
                "left_path": p.left_path,
                "right_path": p.right_path,
                "status": p.status,
                "verdict": p.verdict,
                "change_count": p.change_count,
                "executed": p.executed,
            })
        })
        .collect();

    ok_envelope(
        op,
        json!({
            "scope_preview": {
                "left_count": preview.left.len(),
                "right_count": preview.right.len(),
                "roots": preview.roots,
            },
            "run_report": {
                "total": report.total,
                "completed": report.completed,
                "pairs": pairs_json,
                "unpaired_count": report.unpaired.len(),
            },
            "viewer": viewer_summary,
        }),
    )
}

#[cfg(feature = "enterprise-self-host")]
fn run_enterprise_release_pack(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::enterprise_release_pack::{
        evaluate_client_port_call, evaluate_client_port_parity, evaluate_enterprise_release_pack,
        ClientCompatRequest, ReleaseComponent,
    };

    let action = opt_str(&payload, "action").unwrap_or("pack");
    match action {
        "port_call" => {
            let call: ClientCompatRequest = from_payload!(
                op,
                payload.get("call").cloned().unwrap_or(Value::Null),
                ClientCompatRequest
            );
            let verdict = evaluate_client_port_call(&call);
            serialize_result(op, serde_json::to_value(verdict))
        }
        "port_parity" => {
            let template: ClientCompatRequest = from_payload!(
                op,
                payload.get("template").cloned().unwrap_or(Value::Null),
                ClientCompatRequest
            );
            let report = evaluate_client_port_parity(&template);
            serialize_result(op, serde_json::to_value(report))
        }
        _ => {
            let components: Vec<ReleaseComponent> = from_payload!(
                op,
                payload
                    .get("components")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<ReleaseComponent>
            );
            let verdict = evaluate_enterprise_release_pack(&components);
            serialize_result(op, serde_json::to_value(verdict))
        }
    }
}

#[cfg(feature = "eval-lab")]
fn run_eval_baseline(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::eval_baseline::{
        check_identity_drift, ensure_metric_units_match, pair_eval_samples,
        payload_matches_baseline, validate_manifest, EvalBaselineManifest, EvalMetricEntry,
        EvalSampleRecord,
    };

    let action = opt_str(&payload, "action").unwrap_or("pair");
    match action {
        "validate" => {
            let manifest: EvalBaselineManifest = from_payload!(
                op,
                payload.get("manifest").cloned().unwrap_or(Value::Null),
                EvalBaselineManifest
            );
            match validate_manifest(&manifest) {
                Ok(()) => ok_envelope(op, json!({ "valid": true })),
                Err(refusal) => {
                    serialize_result(op, Ok(json!({ "valid": false, "refusal": refusal })))
                }
            }
        }
        "drift" => {
            let frozen: EvalBaselineManifest = from_payload!(
                op,
                payload.get("frozen").cloned().unwrap_or(Value::Null),
                EvalBaselineManifest
            );
            let candidate: EvalBaselineManifest = from_payload!(
                op,
                payload.get("candidate").cloned().unwrap_or(Value::Null),
                EvalBaselineManifest
            );
            let unit_check = ensure_metric_units_match(&frozen, &candidate);
            let report = check_identity_drift(&frozen, &candidate);
            serialize_result(
                op,
                Ok(json!({
                    "drift_report": report,
                    "units_match": unit_check.is_ok(),
                })),
            )
        }
        "match_payload" => {
            let left: EvalSampleRecord = from_payload!(
                op,
                payload.get("baseline").cloned().unwrap_or(Value::Null),
                EvalSampleRecord
            );
            let right: EvalSampleRecord = from_payload!(
                op,
                payload.get("candidate").cloned().unwrap_or(Value::Null),
                EvalSampleRecord
            );
            ok_envelope(
                op,
                json!({ "identical": payload_matches_baseline(&left, &right) }),
            )
        }
        _ => {
            let baseline: EvalBaselineManifest = from_payload!(
                op,
                payload.get("baseline").cloned().unwrap_or(Value::Null),
                EvalBaselineManifest
            );
            let baseline_samples: Vec<EvalSampleRecord> = from_payload!(
                op,
                payload
                    .get("baseline_samples")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<EvalSampleRecord>
            );
            let candidate_samples: Vec<EvalSampleRecord> = from_payload!(
                op,
                payload
                    .get("candidate_samples")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<EvalSampleRecord>
            );
            let units: Option<Vec<EvalMetricEntry>> = payload
                .get("candidate_metric_units")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .unwrap_or(None);
            let ignore_rules: Vec<String> = from_payload!(
                op,
                payload
                    .get("ignore_rules")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<String>
            );
            let report = pair_eval_samples(
                &baseline,
                &baseline_samples,
                &candidate_samples,
                units.as_deref(),
                &ignore_rules,
            );
            serialize_result(op, serde_json::to_value(report))
        }
    }
}

fn run_ci_verdict_report(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::ci_verdict_report::{
        canonical_semantic_json, compute_verdict, effective_rules_from_summary, render_json,
        render_junit_xml, render_markdown, strip_ephemeral, CiRunInput, ItemReport,
    };
    use diff_sdk::EffectiveRuleReceiptSummary;

    let action = opt_str(&payload, "action").unwrap_or("verdict");
    if action == "effective_rules" {
        let summary: EffectiveRuleReceiptSummary = from_payload!(
            op,
            payload.get("summary").cloned().unwrap_or(Value::Null),
            EffectiveRuleReceiptSummary
        );
        let receipt = effective_rules_from_summary(&summary);
        return serialize_result(op, serde_json::to_value(receipt));
    }

    let items: Vec<ItemReport> = from_payload!(
        op,
        payload.get("items").cloned().unwrap_or_else(|| json!([])),
        Vec<ItemReport>
    );
    let input = CiRunInput {
        raw_child_exit: payload
            .get("raw_child_exit")
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok())
            .unwrap_or(0),
        raw_child_stdout: opt_str(&payload, "raw_child_stdout")
            .unwrap_or("")
            .to_string(),
        raw_child_stderr: opt_str(&payload, "raw_child_stderr")
            .unwrap_or("")
            .to_string(),
        child_failed: opt_bool(&payload, "child_failed", false),
        child_failure_reason: opt_str(&payload, "child_failure_reason").map(str::to_string),
        items,
    };
    let mut verdict = compute_verdict(&input).with_digest();
    if opt_bool(&payload, "strip_ephemeral", false) {
        strip_ephemeral(&mut verdict);
    }
    let json_text = match render_json(&verdict) {
        Ok(text) => text,
        Err(err) => return err_envelope(op, "internal_error", err.to_string()),
    };
    let canonical = canonical_semantic_json(&verdict);
    let markdown = render_markdown(&verdict);
    let junit_xml = render_junit_xml(&verdict);
    serialize_result(
        op,
        Ok(json!({
            "verdict": verdict,
            "rendered_json": json_text,
            "canonical_semantic_json": canonical,
            "markdown": markdown,
            "junit_xml": junit_xml,
        })),
    )
}

fn run_ai_draft_groups(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::ai_draft_groups::{
        assess_removals, content_key, group_drafts, normalized_key, GroupMember, NormalizationRules,
    };

    let rules: NormalizationRules = match payload.get("rules") {
        Some(v) if !v.is_null() => from_payload!(op, v.clone(), NormalizationRules),
        _ => NormalizationRules::typography_defaults(),
    };
    let action = opt_str(&payload, "action").unwrap_or("both");
    if action == "keys" {
        let raw_bytes: Vec<u8> = if let Some(b_val) = payload.get("bytes") {
            from_payload!(op, b_val.clone(), Vec<u8>)
        } else {
            opt_str(&payload, "text").unwrap_or("").as_bytes().to_vec()
        };
        return ok_envelope(
            op,
            json!({
                "content_key": content_key(&raw_bytes),
                "normalized_key": normalized_key(&raw_bytes, &rules),
            }),
        );
    }

    let members: Vec<GroupMember> = from_payload!(
        op,
        payload.get("members").cloned().unwrap_or_else(|| json!([])),
        Vec<GroupMember>
    );
    let baseline_index = opt_usize(&payload, "baseline_index", 0);

    let group_report = if action == "group" || action == "both" {
        Some(group_drafts(&members, baseline_index, &rules))
    } else {
        None
    };
    let removal_report = if action == "removals" || action == "both" {
        Some(assess_removals(&members, baseline_index, &rules))
    } else {
        None
    };

    serialize_result(
        op,
        Ok(json!({
            "group_report": group_report,
            "removal_report": removal_report,
        })),
    )
}

fn run_cleanup_quarantine(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::cleanup_quarantine::{
        canonical_manifest_digest, observe_entries, plan_cleanup_preflight, BudgetSnapshot,
        CleanupPreflightPlan, CleanupRequest, Observation, ObservedEntry, QuarantineOutcome,
        QuarantineSandboxExecutor, ReadOnlyOverrides, RestoreOutcome, RunReport,
    };
    use diff_sdk::ContentRevision;

    fn quarantine_outcome_json(item: &QuarantineOutcome) -> Value {
        json!({
            "rel_path": item.rel_path,
            "staging_rel": item.staging_rel,
            "quarantined_bytes": item.quarantined_bytes,
            "reclaimed_bytes": item.reclaimed_bytes,
            "already_quarantined": item.already_quarantined,
        })
    }

    fn restore_outcome_json(item: &RestoreOutcome) -> Value {
        json!({
            "rel_path": item.rel_path,
            "restored_to": item.restored_to,
            "restored_bytes": item.restored_bytes,
            "already_restored": item.already_restored,
            "used_alternate_path": item.used_alternate_path,
            "verified": item.verified,
        })
    }

    fn run_report_json(report: &RunReport) -> Value {
        json!({
            "quarantined": report.quarantined.iter().map(quarantine_outcome_json).collect::<Vec<_>>(),
            "quarantined_bytes": report.quarantined_bytes,
            "reclaimed_bytes": report.reclaimed_bytes,
            "restored": report.restored.iter().map(restore_outcome_json).collect::<Vec<_>>(),
            "journal_appended": report.journal_appended,
        })
    }

    let overrides_vec: Vec<String> = payload
        .get("read_only_overrides")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let ro_overrides = ReadOnlyOverrides::new(overrides_vec);

    let action = opt_str(&payload, "action").unwrap_or("preflight");
    match action {
        "digest" => {
            let request: CleanupRequest = from_payload!(
                op,
                payload.get("request").cloned().unwrap_or(Value::Null),
                CleanupRequest
            );
            let digest = canonical_manifest_digest(&request);
            serialize_result(op, Ok(json!({ "manifest_digest": digest })))
        }
        "sandbox" => {
            let cleanup_root = match req_str(&payload, "cleanup_root") {
                Ok(v) => PathBuf::from(v),
                Err(msg) => return err_envelope(op, "invalid_request", msg),
            };
            let staging_root = match req_str(&payload, "staging_root") {
                Ok(v) => PathBuf::from(v),
                Err(msg) => return err_envelope(op, "invalid_request", msg),
            };
            let budget: BudgetSnapshot = from_payload!(
                op,
                payload.get("budget").cloned().unwrap_or(Value::Null),
                BudgetSnapshot
            );
            let mut exec = match QuarantineSandboxExecutor::open(
                &cleanup_root,
                &staging_root,
                budget,
                ro_overrides,
            ) {
                Ok(ex) => ex,
                Err(err) => return err_envelope(op, "invalid_request", err),
            };
            if opt_bool(&payload, "cancel", false) {
                exec.cancel();
            }
            let plan_report = match payload.get("plan") {
                Some(v) if !v.is_null() => {
                    let plan: CleanupPreflightPlan =
                        from_payload!(op, v.clone(), CleanupPreflightPlan);
                    match exec.quarantine_plan(&plan) {
                        Ok(rep) => Some(run_report_json(&rep)),
                        Err(err) => return err_envelope(op, "invalid_request", err),
                    }
                }
                _ => None,
            };
            let mut item_outcomes = Vec::new();
            if let Some(paths) = payload
                .get("quarantine_rel_paths")
                .and_then(Value::as_array)
            {
                for p in paths.iter().filter_map(Value::as_str) {
                    match exec.quarantine_item(p) {
                        Ok(out) => item_outcomes.push(quarantine_outcome_json(&out)),
                        Err(err) => return err_envelope(op, "invalid_request", err),
                    }
                }
            }
            let mut restored_items = Vec::new();
            if let Some(restores) = payload.get("restore").and_then(Value::as_array) {
                for item in restores {
                    let Ok(rel) = req_str(item, "rel_path") else {
                        return err_envelope(
                            op,
                            "invalid_request",
                            "restore entry missing `rel_path`",
                        );
                    };
                    let alt = opt_str(item, "alternate_path").map(PathBuf::from);
                    match exec.restore_item(rel, alt.as_deref()) {
                        Ok(out) => restored_items.push(restore_outcome_json(&out)),
                        Err(err) => return err_envelope(op, "invalid_request", err),
                    }
                }
            }
            let resumed = if opt_bool(&payload, "resume_interrupted", false) {
                match exec.resume_interrupted_restores() {
                    Ok(items) => items.iter().map(restore_outcome_json).collect::<Vec<_>>(),
                    Err(err) => return err_envelope(op, "invalid_request", err),
                }
            } else {
                Vec::new()
            };
            let mut verified_restores = serde_json::Map::new();
            if let Some(paths) = payload
                .get("verify_restored_rel_paths")
                .and_then(Value::as_array)
            {
                for rel in paths.iter().filter_map(Value::as_str) {
                    let verified = exec.verify_restored_item(rel).unwrap_or(false);
                    verified_restores.insert(rel.to_string(), Value::Bool(verified));
                }
            }
            serialize_result(
                op,
                Ok(json!({
                    "cancelled": exec.is_cancelled(),
                    "protected_siblings": exec.protected_siblings(),
                    "plan_report": plan_report,
                    "quarantined_items": item_outcomes,
                    "restored_items": restored_items,
                    "resumed_restores": resumed,
                    "verified_restores": verified_restores,
                    "journal": exec.journal(),
                })),
            )
        }
        _ => {
            let request: CleanupRequest = from_payload!(
                op,
                payload.get("request").cloned().unwrap_or(Value::Null),
                CleanupRequest
            );
            let observation =
                if let Some(obs_val) = payload.get("observation").filter(|v| !v.is_null()) {
                    let mut entries = BTreeMap::new();
                    if let Some(map_obj) = obs_val.get("entries").and_then(Value::as_object) {
                        for (rel, entry_val) in map_obj {
                            let phys = from_payload!(
                                op,
                                entry_val
                                    .get("physical_identity")
                                    .cloned()
                                    .unwrap_or(Value::Null),
                                ContentRevision
                            );
                            let src = from_payload!(
                                op,
                                entry_val
                                    .get("source_revision")
                                    .cloned()
                                    .unwrap_or(Value::Null),
                                ContentRevision
                            );
                            entries.insert(
                                rel.clone(),
                                ObservedEntry {
                                    physical_identity: phys,
                                    source_revision: src,
                                    size_bytes: opt_u64(entry_val, "size_bytes", 0),
                                    is_dir: opt_bool(entry_val, "is_dir", false),
                                    read_only: opt_bool(entry_val, "read_only", false),
                                },
                            );
                        }
                    }
                    Observation { entries }
                } else {
                    match observe_entries(&request.root, &ro_overrides) {
                        Ok(obs) => obs,
                        Err(err) => return err_envelope(op, "invalid_request", err),
                    }
                };
            let manifest_digest = canonical_manifest_digest(&request);
            let plan = plan_cleanup_preflight(&request, &observation);
            let obs_json: BTreeMap<String, Value> = observation
                .entries
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        json!({
                            "physical_identity": v.physical_identity,
                            "source_revision": v.source_revision,
                            "size_bytes": v.size_bytes,
                            "is_dir": v.is_dir,
                            "read_only": v.read_only,
                        }),
                    )
                })
                .collect();
            serialize_result(
                op,
                Ok(json!({
                    "manifest_digest": manifest_digest,
                    "observation": {
                        "entry_count": observation.entries.len(),
                        "entries": obs_json,
                    },
                    "plan": plan,
                })),
            )
        }
    }
}

#[cfg(feature = "multi-device-sync")]
fn run_sync_conflict_soak(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::sync_conflict_soak::{
        default_soak_script, resolve_sync_conflicts, run_default_sync_soak, SoakScriptStep,
        SyncConflictPolicy, SyncPathObservation, SyncSoakCoordinator,
    };

    let action = opt_str(&payload, "action").unwrap_or("conflicts");
    match action {
        "default_soak" => {
            let script_len = default_soak_script().len();
            match run_default_sync_soak() {
                Ok(report) => serialize_result(
                    op,
                    Ok(json!({
                        "default_script_steps": script_len,
                        "reached_steady_state": report.reached_steady_state(),
                        "divergence_count": report.divergence_count(),
                        "report": report,
                    })),
                ),
                Err(err) => err_envelope(op, "invalid_request", format!("{err:?}")),
            }
        }
        "soak" => {
            let label_a = opt_str(&payload, "label_a").unwrap_or("endpoint-a");
            let label_b = opt_str(&payload, "label_b").unwrap_or("endpoint-b");
            let steps: Vec<SoakScriptStep> = match payload.get("steps") {
                Some(v) if !v.is_null() => from_payload!(op, v.clone(), Vec<SoakScriptStep>),
                _ => default_soak_script(),
            };
            let active_rounds = opt_u64(&payload, "active_rounds", 10);
            let quiet_rounds = opt_u64(&payload, "quiet_rounds", 2);
            let mut coord = SyncSoakCoordinator::new(label_a, label_b);

            if let Some(arr) = payload.get("disconnect").and_then(Value::as_array) {
                for lbl in arr.iter().filter_map(Value::as_str) {
                    if let Err(err) = coord.disconnect(lbl) {
                        return err_envelope(op, "invalid_request", format!("{err:?}"));
                    }
                }
            }
            if let Some(arr) = payload.get("pause").and_then(Value::as_array) {
                for lbl in arr.iter().filter_map(Value::as_str) {
                    if let Err(err) = coord.pause(lbl) {
                        return err_envelope(op, "invalid_request", format!("{err:?}"));
                    }
                }
            }
            if let Some(arr) = payload.get("reconnect").and_then(Value::as_array) {
                for lbl in arr.iter().filter_map(Value::as_str) {
                    if let Err(err) = coord.reconnect(lbl) {
                        return err_envelope(op, "invalid_request", format!("{err:?}"));
                    }
                }
            }
            if let Some(arr) = payload.get("resume").and_then(Value::as_array) {
                for lbl in arr.iter().filter_map(Value::as_str) {
                    if let Err(err) = coord.resume(lbl) {
                        return err_envelope(op, "invalid_request", format!("{err:?}"));
                    }
                }
            }
            if opt_bool(&payload, "revoke_all", false) {
                let _ = coord.revoke(None);
            } else if let Some(lbl) = opt_str(&payload, "revoke_label") {
                if let Err(err) = coord.revoke(Some(lbl)) {
                    return err_envelope(op, "invalid_request", format!("{err:?}"));
                }
            }

            match coord.run_soak(&steps, active_rounds, quiet_rounds) {
                Ok(report) => serialize_result(
                    op,
                    Ok(json!({
                        "reached_steady_state": report.reached_steady_state(),
                        "divergence_count": report.divergence_count(),
                        "report": report,
                    })),
                ),
                Err(err) => err_envelope(op, "invalid_request", format!("{err:?}")),
            }
        }
        _ => {
            let observations: BTreeMap<String, SyncPathObservation> = from_payload!(
                op,
                payload
                    .get("observations")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
                BTreeMap<String, SyncPathObservation>
            );
            let now_unix_ms = opt_u64(&payload, "now_unix_ms", 0);
            let policy: SyncConflictPolicy = match payload.get("policy") {
                Some(v) if !v.is_null() => from_payload!(op, v.clone(), SyncConflictPolicy),
                _ => SyncConflictPolicy::KeepBoth,
            };
            let report = resolve_sync_conflicts(&observations, now_unix_ms, policy);
            serialize_result(op, serde_json::to_value(report))
        }
    }
}

#[cfg(feature = "eval-lab")]
fn run_eval_thresholds(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::eval_thresholds::{
        attribute_regression, evaluate_metric, evaluate_metrics, AttributionInput,
        MetricBudgetDecl, MetricObservationPair,
    };

    let action = opt_str(&payload, "action").unwrap_or("budget");
    match action {
        "single" => {
            let decl: MetricBudgetDecl = from_payload!(
                op,
                payload.get("decl").cloned().unwrap_or(Value::Null),
                MetricBudgetDecl
            );
            let pair: MetricObservationPair = from_payload!(
                op,
                payload.get("pair").cloned().unwrap_or(Value::Null),
                MetricObservationPair
            );
            let result = evaluate_metric(&pair, &decl);
            serialize_result(op, serde_json::to_value(result))
        }
        "attribute" => {
            let input_val = payload.get("input").cloned().unwrap_or(payload);
            let input: AttributionInput = from_payload!(op, input_val, AttributionInput);
            let report = attribute_regression(&input);
            serialize_result(op, serde_json::to_value(report))
        }
        _ => {
            let decls: Vec<MetricBudgetDecl> = from_payload!(
                op,
                payload.get("decls").cloned().unwrap_or_else(|| json!([])),
                Vec<MetricBudgetDecl>
            );
            let pairs: Vec<MetricObservationPair> = from_payload!(
                op,
                payload.get("pairs").cloned().unwrap_or_else(|| json!([])),
                Vec<MetricObservationPair>
            );
            let report = evaluate_metrics(&decls, &pairs);
            serialize_result(op, serde_json::to_value(report))
        }
    }
}

fn run_action_pr_runner(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::action_pr_runner::{
        build_read_only_token, ActionRequest, ActionRunnerConfig, OfflineActionRunner,
    };

    let config: ActionRunnerConfig = from_payload!(
        op,
        payload.get("config").cloned().unwrap_or(Value::Null),
        ActionRunnerConfig
    );
    let request: ActionRequest = from_payload!(
        op,
        payload.get("request").cloned().unwrap_or(Value::Null),
        ActionRequest
    );
    let mut runner = OfflineActionRunner::new(config);
    let action = opt_str(&payload, "action").unwrap_or("compare");

    if action == "validate" {
        let base = PathBuf::from(opt_str(&payload, "workspace_base").unwrap_or(""));
        let candidate = PathBuf::from(opt_str(&payload, "workspace_candidate").unwrap_or(""));
        return match runner.validate_untrusted_inputs(&request, &base, &candidate) {
            Ok(()) => ok_envelope(op, json!({ "valid": true, "block_reasons": [] })),
            Err(reasons) => {
                serialize_result(op, Ok(json!({ "valid": false, "block_reasons": reasons })))
            }
        };
    }

    if opt_bool(&payload, "validate_first", false) {
        let base = PathBuf::from(opt_str(&payload, "workspace_base").unwrap_or(""));
        let candidate = PathBuf::from(opt_str(&payload, "workspace_candidate").unwrap_or(""));
        if let Err(reasons) = runner.validate_untrusted_inputs(&request, &base, &candidate) {
            return serialize_result(
                op,
                Ok(json!({
                    "executed": false,
                    "blocked": true,
                    "block_reasons": reasons,
                })),
            );
        }
    }

    let left_bytes: Vec<u8> = if let Some(v) = payload.get("left_bytes") {
        from_payload!(op, v.clone(), Vec<u8>)
    } else {
        opt_str(&payload, "left_text")
            .unwrap_or("")
            .as_bytes()
            .to_vec()
    };
    let right_bytes: Vec<u8> = if let Some(v) = payload.get("right_bytes") {
        from_payload!(op, v.clone(), Vec<u8>)
    } else {
        opt_str(&payload, "right_text")
            .unwrap_or("")
            .as_bytes()
            .to_vec()
    };

    match runner.execute_comparison(&request, &left_bytes, &right_bytes) {
        Ok(mut summary) => {
            if opt_bool(&payload, "redact", false) {
                runner.redact_sensitive_inputs(&mut summary);
            }
            if opt_bool(&payload, "preserve_cancel", false) {
                runner.preserve_cancellation_state(&mut summary);
            }
            if opt_bool(&payload, "preserve_truncation", false) {
                runner.preserve_truncation_status(&mut summary);
            }
            let stale = payload.get("check_stale").and_then(|v| {
                let sha = opt_str(v, "commit_sha")?;
                let rule = opt_str(v, "rule_digest")?;
                Some(runner.is_stale_result(sha, rule))
            });
            let token = build_read_only_token(&summary);
            serialize_result(
                op,
                Ok(json!({
                    "executed": true,
                    "blocked": false,
                    "summary": summary,
                    "read_only_token": token,
                    "stale": stale,
                    "summary_count": runner.adapter().summary_count(),
                })),
            )
        }
        Err(err) => serialize_result(
            op,
            Ok(json!({
                "executed": false,
                "blocked": true,
                "error": err,
            })),
        ),
    }
}

#[cfg(feature = "eval-lab")]
fn run_eval_history_replay(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::eval_history_replay::{
        replay_eval_offline, seal_manifest_digest, EvalHistoryTimeline, EvalMetricBoundary,
        EvalRunRecord, EvalTransition, OfflineReplayRequest, ReplayAuthorization,
        ReplayDatasetManifest,
    };
    use diff_sdk::eval_thresholds::MetricBudgetDecl;

    let action = opt_str(&payload, "action").unwrap_or("replay");
    match action {
        "seal_manifest" => {
            let mut manifest: ReplayDatasetManifest = from_payload!(
                op,
                payload.get("manifest").cloned().unwrap_or(Value::Null),
                ReplayDatasetManifest
            );
            let digest = seal_manifest_digest(&mut manifest);
            serialize_result(
                op,
                Ok(json!({
                    "digest": digest,
                    "manifest": manifest,
                })),
            )
        }
        "timeline" => {
            let boundaries: Vec<EvalMetricBoundary> = from_payload!(
                op,
                payload
                    .get("boundaries")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<EvalMetricBoundary>
            );
            let runs: Vec<EvalRunRecord> = from_payload!(
                op,
                payload.get("runs").cloned().unwrap_or_else(|| json!([])),
                Vec<EvalRunRecord>
            );
            let transitions: Vec<EvalTransition> = from_payload!(
                op,
                payload
                    .get("transitions")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<EvalTransition>
            );
            let mut timeline = EvalHistoryTimeline::new(boundaries);
            for run in runs {
                if let Err(err) = timeline.add_run(run) {
                    return serialize_result(
                        op,
                        Ok(json!({ "valid": false, "timeline_error": err })),
                    );
                }
            }
            for tr in transitions {
                if let Err(err) = timeline.add_transition(tr) {
                    return serialize_result(
                        op,
                        Ok(json!({ "valid": false, "timeline_error": err })),
                    );
                }
            }
            let adjacent = timeline.compare_adjacent();
            let evaluated = timeline.evaluate_transitions();
            let branches = timeline.branch_points();
            let first_crossing = timeline.first_boundary_crossing();
            serialize_result(
                op,
                Ok(json!({
                    "valid": true,
                    "run_count": timeline.runs().len(),
                    "transition_count": timeline.transitions().len(),
                    "compare_adjacent": adjacent,
                    "evaluated_transitions": evaluated,
                    "branch_points": branches,
                    "first_boundary_crossing": first_crossing,
                })),
            )
        }
        _ => {
            let isolated_dir = match req_str(&payload, "isolated_dir") {
                Ok(v) => PathBuf::from(v),
                Err(msg) => return err_envelope(op, "invalid_request", msg),
            };
            let engine_revision = opt_str(&payload, "engine_revision")
                .unwrap_or("0.1.0")
                .to_string();
            let rule_version = opt_str(&payload, "rule_version").unwrap_or("1").to_string();
            let thresholds: Vec<MetricBudgetDecl> = from_payload!(
                op,
                payload
                    .get("thresholds")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
                Vec<MetricBudgetDecl>
            );
            let authorization: Option<ReplayAuthorization> = match payload.get("authorization") {
                Some(v) if !v.is_null() => Some(from_payload!(op, v.clone(), ReplayAuthorization)),
                _ => None,
            };
            let report = replay_eval_offline(&OfflineReplayRequest {
                isolated_dir,
                engine_revision,
                rule_version,
                thresholds,
                authorization,
            });
            serialize_result(op, serde_json::to_value(report))
        }
    }
}

#[cfg(feature = "eval-lab")]
fn run_eval_ci_release(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::eval_ci_release::{
        evaluate_eval_ci_suite, verify_pre_release_revision, EvalCiCheckRecord, EvalCiRuleGroup,
        EvalCiSuiteRequest, PreReleaseVerificationRequest,
    };
    use diff_sdk::eval_thresholds::SampleMetricObservation;

    let action = opt_str(&payload, "action").unwrap_or("evaluate");
    if action == "pre_release" {
        let req_val = payload.get("request").cloned().unwrap_or(payload);
        let req: PreReleaseVerificationRequest =
            from_payload!(op, req_val, PreReleaseVerificationRequest);
        let report = verify_pre_release_revision(&req);
        return serialize_result(op, serde_json::to_value(report));
    }

    let request: EvalCiSuiteRequest = if let Some(req_val) = payload.get("request") {
        from_payload!(op, req_val.clone(), EvalCiSuiteRequest)
    } else {
        let selected_groups: Vec<String> = from_payload!(
            op,
            payload
                .get("selected_groups")
                .cloned()
                .unwrap_or_else(|| json!([])),
            Vec<String>
        );
        let groups: Vec<EvalCiRuleGroup> = from_payload!(
            op,
            payload.get("groups").cloned().unwrap_or_else(|| json!([])),
            Vec<EvalCiRuleGroup>
        );
        let samples: Vec<SampleMetricObservation> = from_payload!(
            op,
            payload.get("samples").cloned().unwrap_or_else(|| json!([])),
            Vec<SampleMetricObservation>
        );
        let checks: Vec<EvalCiCheckRecord> = from_payload!(
            op,
            payload.get("checks").cloned().unwrap_or_else(|| json!([])),
            Vec<EvalCiCheckRecord>
        );
        EvalCiSuiteRequest {
            selected_groups,
            groups,
            samples,
            checks,
        }
    };
    let report = evaluate_eval_ci_suite(&request);
    serialize_result(op, serde_json::to_value(report))
}

#[cfg(feature = "legacy-enterprise")]
fn run_audit_retention_acceptance(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::audit_retention_acceptance::{
        AuditChainEntry, AuditRetentionEngine, CleanRoomAcceptanceHarness, ClockObservation,
        LegalHold, OfflineRecomputationRequest, ProjectLogEntry, RestorePlanRequest, RestoreRecord,
        RetentionItem,
    };

    let action = opt_str(&payload, "action").unwrap_or("evaluate");
    if action == "clean_room" {
        let project_a = opt_str(&payload, "project_a").unwrap_or("project-a");
        let project_b = opt_str(&payload, "project_b").unwrap_or("project-b");
        let mut harness = CleanRoomAcceptanceHarness::new(project_a, project_b);

        let logs: Vec<ProjectLogEntry> = from_payload!(
            op,
            payload.get("logs").cloned().unwrap_or_else(|| json!([])),
            Vec<ProjectLogEntry>
        );
        for entry in logs {
            harness.record_log(entry);
        }

        let recomps: Vec<OfflineRecomputationRequest> = from_payload!(
            op,
            payload
                .get("recomputations")
                .cloned()
                .unwrap_or_else(|| json!([])),
            Vec<OfflineRecomputationRequest>
        );
        for req in recomps {
            harness.record_recomputation_request(req);
        }

        if opt_bool(&payload, "revoke_enterprise", false) {
            harness.revoke_enterprise_privileges();
        }
        let log_isolation = harness.verify_log_isolation();
        let recomputations = harness.verify_recomputations();
        let degradation = match (
            opt_str(&payload, "degrade_left_path"),
            opt_str(&payload, "degrade_right_path"),
        ) {
            (Some(l), Some(r)) => Some(harness.evaluate_graceful_degradation(l, r)),
            _ => None,
        };
        return serialize_result(
            op,
            Ok(json!({
                "enterprise_privileges_revoked": harness.enterprise_privileges_revoked(),
                "log_isolation": log_isolation,
                "recomputations": recomputations,
                "degradation": degradation,
            })),
        );
    }

    let max_skew = opt_u64(&payload, "max_clock_skew_seconds", 60);
    let mut engine = AuditRetentionEngine::new(max_skew);

    let items: Vec<RetentionItem> = from_payload!(
        op,
        payload.get("items").cloned().unwrap_or_else(|| json!([])),
        Vec<RetentionItem>
    );
    for item in items {
        engine.register_item(item);
    }

    let holds: Vec<LegalHold> = from_payload!(
        op,
        payload.get("holds").cloned().unwrap_or_else(|| json!([])),
        Vec<LegalHold>
    );
    for hold in holds {
        engine.add_legal_hold(hold);
    }

    let chain: Vec<AuditChainEntry> = from_payload!(
        op,
        payload.get("chain").cloned().unwrap_or_else(|| json!([])),
        Vec<AuditChainEntry>
    );
    for entry in chain {
        engine.add_chain_entry(entry);
    }

    let restores: Vec<RestoreRecord> = from_payload!(
        op,
        payload
            .get("restores")
            .cloned()
            .unwrap_or_else(|| json!([])),
        Vec<RestoreRecord>
    );
    for rec in restores {
        engine.record_restore(rec);
    }

    let now_unix_seconds = opt_u64(&payload, "now_unix_seconds", 1_000);
    let clocks: Vec<ClockObservation> = from_payload!(
        op,
        payload
            .get("clock_observations")
            .cloned()
            .unwrap_or_else(|| json!([])),
        Vec<ClockObservation>
    );
    let drill = engine.run_drill(now_unix_seconds, &clocks);
    let restore_plan = match payload.get("restore_request") {
        Some(v) if !v.is_null() => {
            let req: RestorePlanRequest = from_payload!(op, v.clone(), RestorePlanRequest);
            Some(engine.plan_restore(&req, now_unix_seconds, &clocks))
        }
        _ => None,
    };

    serialize_result(
        op,
        Ok(json!({
            "has_integrity_findings": drill.has_integrity_findings(),
            "drill": drill,
            "restore_plan": restore_plan,
        })),
    )
}

fn run_membership_lifecycle(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::membership_lifecycle::{
        basic_local_compare, EntitlementGrant, FileRestoreRequest, HistoricalReport,
        MembershipLifecycleOrchestrator, PremiumFeature, VerifierState,
    };
    use diff_sdk::SdkRequest;

    let mut orch = MembershipLifecycleOrchestrator::new();
    if let Some(vs_val) = payload.get("verifier_state").filter(|v| !v.is_null()) {
        let state: VerifierState = from_payload!(op, vs_val.clone(), VerifierState);
        orch.set_verifier_state(state);
    }

    let grants: Vec<EntitlementGrant> = from_payload!(
        op,
        payload.get("grants").cloned().unwrap_or_else(|| json!([])),
        Vec<EntitlementGrant>
    );
    for g in grants {
        orch.add_grant(g);
    }

    if let Some(arr) = payload.get("authorized_dirs").and_then(Value::as_array) {
        for dir in arr.iter().filter_map(Value::as_str) {
            orch.authorize_directory(dir);
        }
    }
    if let Some(arr) = payload.get("denied_dirs").and_then(Value::as_array) {
        for dir in arr.iter().filter_map(Value::as_str) {
            orch.deny_directory(dir);
        }
    }

    if let Some(plan) = opt_str(&payload, "offline_plan") {
        orch.set_offline_plan(plan);
    }
    let activated_grant =
        if let Some(act_val) = payload.get("activate_offline").filter(|v| !v.is_null()) {
            let act_now = opt_u64(act_val, "now_ms", 1_000);
            let dur_ms = opt_u64(act_val, "duration_ms", 86_400_000);
            Some(orch.activate_offline_subscription(act_now, dur_ms))
        } else {
            None
        };

    let now_ms = opt_u64(&payload, "now_ms", 1_000);
    let display = orch.evaluate_entitlement(now_ms);
    let fallback = orch.fallback_capabilities(now_ms);
    let sync = orch.sync_lifecycle(now_ms);

    let gate_dir = opt_str(&payload, "gate_dir").unwrap_or("workspace-a");
    let (gate_decision, gate_access) =
        if let Some(feat_val) = payload.get("gate_feature").filter(|v| !v.is_null()) {
            let feat: PremiumFeature = from_payload!(op, feat_val.clone(), PremiumFeature);
            let dec = orch.gate_premium_feature(feat, gate_dir, now_ms);
            let access = match orch.require_premium_access(feat, gate_dir, now_ms) {
                Ok(grant) => json!({ "ok": true, "grant": grant }),
                Err(refusal) => json!({ "ok": false, "refusal": refusal }),
            };
            (Some(dec), Some(access))
        } else {
            (None, None)
        };

    let historical_view = match payload.get("historical_report") {
        Some(v) if !v.is_null() => {
            let rep: HistoricalReport = from_payload!(op, v.clone(), HistoricalReport);
            Some(orch.view_historical_report(&rep))
        }
        _ => None,
    };

    let file_restore_decision = match payload.get("file_restore") {
        Some(v) if !v.is_null() => {
            let req: FileRestoreRequest = from_payload!(op, v.clone(), FileRestoreRequest);
            Some(orch.evaluate_file_restore(&req))
        }
        _ => None,
    };

    let basic_compare_resp = match payload.get("basic_compare") {
        Some(v) if !v.is_null() => {
            let req: SdkRequest = from_payload!(op, v.clone(), SdkRequest);
            Some(basic_local_compare(&req))
        }
        _ => None,
    };

    serialize_result(
        op,
        Ok(json!({
            "activated_grant": activated_grant,
            "display": display,
            "fallback": fallback,
            "sync": sync,
            "gate_decision": gate_decision,
            "gate_access": gate_access,
            "historical_view": historical_view,
            "file_restore_decision": file_restore_decision,
            "basic_compare": basic_compare_resp,
        })),
    )
}

fn run_draft_retain_merge(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::draft_retain_merge::{
        build_merge_preview, detect_merge_hunks, jump_to_unique_parts, retain_drafts,
        BatchRetainRequest, MergeDraftInput, MergeHunkDecision,
    };

    let action = opt_str(&payload, "action").unwrap_or("preview");
    if action == "retain" {
        let req_val = payload
            .get("request")
            .cloned()
            .unwrap_or_else(|| payload.clone());
        let request: BatchRetainRequest = from_payload!(op, req_val, BatchRetainRequest);
        let report = retain_drafts(&request);
        let jumped = match (
            opt_str(&payload, "jump_item_id"),
            opt_str(&payload, "jump_revision_id"),
        ) {
            (Some(item_id), Some(rev_id)) => request
                .items
                .iter()
                .find(|it| it.item_id == item_id)
                .map(|it| jump_to_unique_parts(it, rev_id)),
            _ => None,
        };
        return serialize_result(
            op,
            Ok(json!({
                "report": report,
                "jumped_unique_parts": jumped,
            })),
        );
    }

    let left: MergeDraftInput = if let Some(v) = payload.get("left").filter(|v| !v.is_null()) {
        from_payload!(op, v.clone(), MergeDraftInput)
    } else if let Some(txt) = opt_str(&payload, "left_text") {
        MergeDraftInput::new(
            opt_str(&payload, "left_item_id").unwrap_or("left-item"),
            opt_str(&payload, "left_revision_id").unwrap_or("rev-left"),
            opt_str(&payload, "left_path").unwrap_or("draft-left.txt"),
            txt.as_bytes(),
        )
    } else {
        return err_envelope(op, "invalid_request", "missing `left` or `left_text`");
    };

    let right: MergeDraftInput = if let Some(v) = payload.get("right").filter(|v| !v.is_null()) {
        from_payload!(op, v.clone(), MergeDraftInput)
    } else if let Some(txt) = opt_str(&payload, "right_text") {
        MergeDraftInput::new(
            opt_str(&payload, "right_item_id").unwrap_or("right-item"),
            opt_str(&payload, "right_revision_id").unwrap_or("rev-right"),
            opt_str(&payload, "right_path").unwrap_or("draft-right.txt"),
            txt.as_bytes(),
        )
    } else {
        return err_envelope(op, "invalid_request", "missing `right` or `right_text`");
    };

    let decisions: Vec<MergeHunkDecision> = from_payload!(
        op,
        payload
            .get("decisions")
            .cloned()
            .unwrap_or_else(|| json!([])),
        Vec<MergeHunkDecision>
    );

    let plan = match detect_merge_hunks(&left, &right) {
        Ok(plan) => plan,
        Err(err) => {
            let envelope = serialize_result(op, Ok(json!({ "ok_merge": false, "error": err })));
            return set_report_fields(envelope, false, Vec::new(), Vec::new());
        }
    };
    match build_merge_preview(&left, &right, &plan, &decisions) {
        Ok(preview) => {
            let halted = preview.is_halted() || !preview.unresolved_hunk_ids.is_empty();
            let ok_merge = !halted;
            let mut unresolved_paths: Vec<String> = Vec::new();
            for hunk_id in &preview.unresolved_hunk_ids {
                push_unique_path(
                    &mut unresolved_paths,
                    &format!("{hunk_id}:{}<->{}", left.path, right.path),
                );
            }
            if halted && unresolved_paths.is_empty() {
                push_unique_path(
                    &mut unresolved_paths,
                    &format!("conflict:{}<->{}", left.path, right.path),
                );
            }
            let envelope = serialize_result(
                op,
                Ok(json!({
                    "ok_merge": ok_merge,
                    "halted": halted,
                    "plan": plan,
                    "preview": preview,
                })),
            );
            set_report_fields(envelope, false, Vec::new(), unresolved_paths)
        }
        Err(err) => {
            let envelope = serialize_result(op, Ok(json!({ "ok_merge": false, "error": err })));
            set_report_fields(envelope, false, Vec::new(), Vec::new())
        }
    }
}

fn run_git_style_organizer_op(op: &str, payload: Value) -> (Value, i32) {
    let read_only = !matches!(
        payload.get("action").and_then(Value::as_str),
        Some("apply" | "undo")
    );
    let envelope = run_git_style_organizer_inner(op, payload);
    let envelope = set_read_only(envelope, read_only);
    if read_only {
        envelope
    } else {
        mark_unknown_changes(envelope)
    }
}

fn run_git_style_organizer_inner(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::git_style_organizer::{organize_workspace, undo_organize, OrganizerOptions};
    use std::path::{Path, PathBuf};

    let action = opt_str(&payload, "action").unwrap_or("plan");
    match action {
        "plan" | "apply" => {
            let read_only = action == "plan";
            let workspace_root = match req_non_empty_str(&payload, "workspace_root") {
                Ok(v) => v,
                Err(msg) => {
                    return set_read_only(err_envelope(op, "invalid_request", msg), read_only)
                }
            };
            let mut opts: OrganizerOptions =
                if let Some(v) = payload.get("options").filter(|v| !v.is_null()) {
                    from_payload!(op, v.clone(), OrganizerOptions)
                } else {
                    OrganizerOptions::default()
                };
            if let Some(v) = payload
                .get("minhash_jaccard_per_mille")
                .and_then(Value::as_u64)
            {
                opts.minhash_jaccard_per_mille = v as u32;
            }
            if let Some(v) = payload.get("max_index_bytes").and_then(Value::as_u64) {
                opts.max_index_bytes = v as usize;
            }
            if let Some(v) = payload.get("max_extract_bytes").and_then(Value::as_u64) {
                opts.max_extract_bytes = v as usize;
            }
            if let Some(v) = payload.get("image_max_hamming").and_then(Value::as_u64) {
                opts.image_max_hamming = v as u32;
            }
            if let Some(v) = payload.get("snapshot_day_index").and_then(Value::as_i64) {
                opts.snapshot_day_index = v;
            }
            if let Some(v) = payload.get("cold_drive_targets").filter(|v| !v.is_null()) {
                opts.cold_drive_targets = from_payload!(op, v.clone(), Vec<PathBuf>);
            }
            opts.apply_changes = action == "apply";
            let report = match organize_workspace(Path::new(workspace_root), &opts) {
                Ok(report) => report,
                Err(err) => return err_envelope(op, "io_error", err),
            };
            let mut changed_paths: Vec<String> = Vec::new();
            if action == "apply"
                && (report.applied
                    || report.generated_index_path.is_some()
                    || report.undo_log_path.is_some()
                    || report.auxiliary_files_written)
            {
                for receipt in &report.move_receipts {
                    push_unique_path(&mut changed_paths, &receipt.from_rel_path);
                    push_unique_path(&mut changed_paths, &receipt.to_rel_path);
                }
                if let Some(ref p) = report.generated_index_path {
                    push_unique_path(&mut changed_paths, p);
                }
                if let Some(ref p) = report.undo_log_path {
                    push_unique_path(&mut changed_paths, p);
                }
                if let Some(ref manifest) = report.undo_manifest {
                    for file in &manifest.created_files {
                        push_unique_path(&mut changed_paths, file);
                    }
                }
                for path in &report.written_auxiliary_paths {
                    push_unique_path(&mut changed_paths, path);
                }
            }
            let mut unresolved_paths: Vec<String> = Vec::new();
            for path in &report.unresolved_conflicts {
                push_unique_path(&mut unresolved_paths, path);
            }
            for path in &report.skipped_paths {
                push_unique_path(&mut unresolved_paths, path);
            }
            for path in &report.preserved_existing_files {
                push_unique_path(&mut unresolved_paths, path);
            }
            let completed = if action == "plan" {
                false
            } else {
                report.completed
            };
            let envelope = serialize_result(op, serde_json::to_value(&report));
            set_report_fields(envelope, completed, changed_paths, unresolved_paths)
        }
        "undo" => {
            let manifest_path = if let Some(p) = opt_str(&payload, "undo_manifest_path")
                .or_else(|| opt_str(&payload, "undo_log_path"))
                .filter(|p| !p.trim().is_empty())
            {
                PathBuf::from(p)
            } else if let Some(workspace_root) = opt_str(&payload, "workspace_root")
                .filter(|ws| !ws.trim().is_empty())
            {
                PathBuf::from(workspace_root).join(".diffspan-organizer/undo_manifest.json")
            } else {
                return err_envelope(
                    op,
                    "invalid_request",
                    "missing `undo_manifest_path`, `undo_log_path`, or `workspace_root`",
                );
            };
            let report = match undo_organize(&manifest_path) {
                Ok(report) => report,
                Err(err) => return err_envelope(op, "io_error", err),
            };
            let mut changed_paths: Vec<String> = Vec::new();
            for path in &report.restored_paths {
                push_unique_path(&mut changed_paths, path);
            }
            for path in &report.removed_generated_paths {
                push_unique_path(&mut changed_paths, path);
            }
            let mut unresolved_paths: Vec<String> = Vec::new();
            for path in &report.preserved_auxiliary_files {
                push_unique_path(&mut unresolved_paths, path);
            }
            for path in &report.skipped_unverified_files {
                push_unique_path(&mut unresolved_paths, path);
            }
            let completed = report.completed;
            let envelope = serialize_result(op, serde_json::to_value(&report));
            set_report_fields(envelope, completed, changed_paths, unresolved_paths)
        }
        other => err_envelope(
            op,
            "invalid_request",
            format!("unsupported git_style_organizer action `{other}`"),
        ),
    }
}

fn run_desktop_organizer_flows(op: &str, payload: Value) -> (Value, i32) {
    use diff_sdk::ai_draft_groups::{ContentDialect, NormalizationRules};
    use diff_sdk::desktop_organizer_flows::{
        drafts_offline_status, DesktopDraftsConfig, DesktopDraftsFlow, DesktopSpaceConfig,
        DesktopSpaceFlow,
    };

    let action = opt_str(&payload, "action").unwrap_or("preview");
    match action {
        "status" => {
            let status = drafts_offline_status();
            serialize_result(op, serde_json::to_value(status))
        }
        "drafts" => {
            let mut config: DesktopDraftsConfig =
                if let Some(v) = payload.get("config").filter(|v| !v.is_null()) {
                    from_payload!(op, v.clone(), DesktopDraftsConfig)
                } else {
                    let ws_root = match req_str(&payload, "workspace_root") {
                        Ok(v) => PathBuf::from(v),
                        Err(msg) => return err_envelope(op, "invalid_request", msg),
                    };
                    DesktopDraftsConfig::new(ws_root)
                };
            if let Some(b) = opt_str(&payload, "baseline_name") {
                config.baseline_name = Some(b.to_string());
            }
            if let Some(v) = payload.get("normalization").filter(|v| !v.is_null()) {
                config.normalization = from_payload!(op, v.clone(), NormalizationRules);
            }
            if let Some(v) = payload.get("dialect").filter(|v| !v.is_null()) {
                config.dialect = from_payload!(op, v.clone(), ContentDialect);
            }

            let mut flow = match DesktopDraftsFlow::open(config) {
                Ok(f) => f,
                Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
            };
            if let Some(arr) = payload.get("lock_keep").and_then(Value::as_array) {
                for name in arr.iter().filter_map(Value::as_str) {
                    if let Err(err) = flow.lock_keep(name) {
                        return err_envelope(op, "invalid_request", format!("{err:?}"));
                    }
                }
            }
            if let Some(arr) = payload.get("accept_edits").and_then(Value::as_array) {
                for name in arr.iter().filter_map(Value::as_str) {
                    if let Err(err) = flow.accept_edits(name) {
                        return err_envelope(op, "invalid_request", format!("{err:?}"));
                    }
                }
            }
            if let Some(arr) = payload.get("dismiss_edits").and_then(Value::as_array) {
                for name in arr.iter().filter_map(Value::as_str) {
                    if let Err(err) = flow.dismiss_edits(name) {
                        return err_envelope(op, "invalid_request", format!("{err:?}"));
                    }
                }
            }
            let group_focus = if let Some(gid) = opt_str(&payload, "jump_to_group") {
                match flow.jump_to_group(gid) {
                    Ok(members) => Some(members),
                    Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
                }
            } else {
                None
            };
            let draft_detail = if let Some(dname) = opt_str(&payload, "jump_to_draft") {
                match flow.jump_to_draft(dname) {
                    Ok(detail) => Some(detail),
                    Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
                }
            } else {
                None
            };
            let preview = if opt_bool(&payload, "build_preview", true) {
                match flow.build_merge_preview() {
                    Ok(p) => Some(p),
                    Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
                }
            } else {
                None
            };
            let save_plan = if let Some(target) = opt_str(&payload, "prepare_save_target") {
                match flow.prepare_save_as(Path::new(target)) {
                    Ok(sp) => Some(sp),
                    Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
                }
            } else {
                None
            };

            let mut unresolved_paths: Vec<String> = Vec::new();
            for path in flow.removal_blocked_paths() {
                push_unique_path(&mut unresolved_paths, path);
            }
            if let Some(preview_ref) = preview.as_ref().or_else(|| flow.preview()) {
                for conflict in &preview_ref.conflicts {
                    push_unique_path(&mut unresolved_paths, &conflict.first_draft);
                    push_unique_path(&mut unresolved_paths, &conflict.second_draft);
                    push_unique_path(
                        &mut unresolved_paths,
                        &format!(
                            "conflict:L{}:{}:{}",
                            conflict.left_line, conflict.first_draft, conflict.second_draft
                        ),
                    );
                }
            }
            let envelope = serialize_result(
                op,
                Ok(json!({
                    "offline_status": flow.offline_status(),
                    "baseline_name": flow.baseline_name(),
                    "draft_names": flow.draft_names(),
                    "groups": flow.groups(),
                    "substantive_edits": flow.substantive_edits(),
                    "unique_paragraphs": flow.unique_paragraphs(),
                    "keep_locked": flow.keep_locked(),
                    "group_focus": group_focus,
                    "draft_detail": draft_detail,
                    "preview": preview,
                    "save_plan": save_plan,
                    "removal_blocked_paths": flow.removal_blocked_paths(),
                })),
            );
            set_read_only(
                set_report_fields(envelope, false, Vec::new(), unresolved_paths),
                true,
            )
        }
        _ => {
            let mut config: DesktopSpaceConfig =
                if let Some(v) = payload.get("config").filter(|v| !v.is_null()) {
                    from_payload!(op, v.clone(), DesktopSpaceConfig)
                } else {
                    let root = match req_str(&payload, "root") {
                        Ok(v) => PathBuf::from(v),
                        Err(msg) => return err_envelope(op, "invalid_request", msg),
                    };
                    let quarantine_root = opt_str(&payload, "quarantine_root")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| root.join(".quarantine"));
                    let now_unix = payload
                        .get("now_unix_seconds")
                        .and_then(Value::as_i64)
                        .unwrap_or(1_700_000_000);
                    DesktopSpaceConfig::new(root, quarantine_root, now_unix)
                };
            if let Some(days) = payload.get("window_days").and_then(Value::as_u64) {
                if let Ok(d) = u32::try_from(days) {
                    config.window_days = d;
                }
            }
            if let Some(thresh) = payload
                .get("large_file_threshold_bytes")
                .and_then(Value::as_u64)
            {
                config.large_file_threshold_bytes = thresh;
            }
            if let Some(v) = payload.get("cache_dir_names").filter(|v| !v.is_null()) {
                config.cache_dir_names = from_payload!(op, v.clone(), Vec<String>);
            }
            if let Some(v) = payload.get("keep_paths").filter(|v| !v.is_null()) {
                config.keep_paths = from_payload!(op, v.clone(), Vec<String>);
            }
            if let Some(v) = payload.get("exclude_paths").filter(|v| !v.is_null()) {
                config.exclude_paths = from_payload!(op, v.clone(), Vec<String>);
            }
            if let Some(v) = payload.get("protected_prefixes").filter(|v| !v.is_null()) {
                config.protected_prefixes = from_payload!(op, v.clone(), Vec<String>);
            }

            let prior_sizes: Option<BTreeMap<String, u64>> = match payload.get("prior_sizes") {
                Some(v) if !v.is_null() => {
                    Some(from_payload!(op, v.clone(), BTreeMap<String, u64>))
                }
                _ => None,
            };

            let mut flow = match DesktopSpaceFlow::open(config) {
                Ok(f) => f,
                Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
            };
            let analysis = match flow.analyze(prior_sizes.as_ref()) {
                Ok(a) => a,
                Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
            };
            if opt_bool(&payload, "select_all_reclaimable", false) {
                if let Err(err) = flow.select_all_reclaimable() {
                    return err_envelope(op, "invalid_request", format!("{err:?}"));
                }
            } else if let Some(arr) = payload.get("select_paths").and_then(Value::as_array) {
                for rel in arr.iter().filter_map(Value::as_str) {
                    if let Err(err) = flow.select(rel) {
                        return err_envelope(op, "invalid_request", format!("{err:?}"));
                    }
                }
            }

            let plan = if opt_bool(&payload, "prepare_quarantine", false)
                && !flow.selected_paths().is_empty()
            {
                match flow.prepare_quarantine() {
                    Ok(p) => Some(p),
                    Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
                }
            } else {
                None
            };
            let quarantine_report = if opt_bool(&payload, "confirm_quarantine", false) {
                if let Some(ref p) = plan {
                    match flow.confirm_quarantine(p.manifest_digest.as_str()) {
                        Ok(rep) => Some(rep),
                        Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let undo_paths: Vec<String> = payload
                .get("undo_paths")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let undo_alternate_root = opt_str(&payload, "undo_alternate_root").map(PathBuf::from);
            let undo_report = if !undo_paths.is_empty() {
                match flow.undo_quarantine_items_with_alternate(
                    &undo_paths,
                    undo_alternate_root.as_deref(),
                ) {
                    Ok(rep) => Some(rep),
                    Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
                }
            } else if opt_bool(&payload, "undo", false) {
                match flow.undo_last_quarantine() {
                    Ok(rep) => Some(rep),
                    Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
                }
            } else {
                None
            };
            let export = match flow.export() {
                Ok(exp) => exp,
                Err(err) => return err_envelope(op, "invalid_request", format!("{err:?}")),
            };
            let mut verified_restores = serde_json::Map::new();
            if let Some(paths) = payload
                .get("verify_restored_paths")
                .and_then(Value::as_array)
            {
                for rel in paths.iter().filter_map(Value::as_str) {
                    let verified = matches!(flow.verify_restored_file_or_tree(rel), Ok(true));
                    verified_restores.insert(rel.to_string(), Value::Bool(verified));
                }
            }

            serialize_result(
                op,
                Ok(json!({
                    "offline_status": drafts_offline_status(),
                    "analysis": analysis,
                    "selected_paths": flow.selected_paths(),
                    "plan": plan,
                    "quarantine_report": quarantine_report,
                    "undo_report": undo_report,
                    "export": export,
                    "verified_restores": verified_restores,
                })),
            )
        }
    }
}

#[cfg(test)]
mod p2_2_tests {
    use super::execute_private_op_json;
    use serde_json::{json, Value};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir()
                .join(format!("diff-cli-{}-{}-{}", label, std::process::id(), n));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn call_op(op: &str, payload: Value) -> Value {
        execute_private_op_json(&json!({"op": op, "payload": payload}).to_string()).0
    }

    #[test]
    fn p2_2_merge_preview_clean_conflict_strategies_and_errors() {
        let resp = call_op(
            "merge_preview",
            json!({
                "base": "a\nb\nc\nd\ne\n",
                "left": "A\nb\nc\nd\ne\n",
                "right": "a\nb\nc\nd\nE\n"
            }),
        );
        assert_eq!(resp["ok"], json!(true));
        assert_eq!(resp["read_only"], json!(true));
        assert_eq!(resp["completed"], json!(false));
        assert_eq!(resp["result"]["can_auto_merge"], json!(true));
        assert_eq!(resp["result"]["conflicts"], json!(0));
        assert_eq!(resp["result"]["merged_text"], json!("A\nb\nc\nd\nE\n"));

        let dir = TempDir::new("merge3");
        let p = |name: &str| dir.path().join(name).display().to_string();
        let (base_path, left_path, right_path) = (p("base.txt"), p("left.txt"), p("right.txt"));
        std::fs::write(&base_path, "base\n").unwrap();
        std::fs::write(&left_path, "left\n").unwrap();
        std::fs::write(&right_path, "right\n").unwrap();
        let run = |strategy: &str| -> Value {
            call_op(
                "single_file_merge3",
                json!({
                    "base_path": base_path,
                    "left_path": left_path,
                    "right_path": right_path,
                    "strategy": strategy
                }),
            )
        };

        let marked = run("conflict_markers");
        assert_eq!(marked["ok"], json!(true));
        assert_eq!(marked["read_only"], json!(true));
        assert_eq!(marked["completed"], json!(false));
        assert!(marked["result"]["conflicts"].as_u64().unwrap() >= 1);
        assert_eq!(marked["result"]["can_auto_merge"], json!(false));
        let merged = marked["result"]["merged_text"].as_str().unwrap();
        assert!(merged.contains("<<<<<<< left"));
        assert!(merged.contains("======="));
        assert!(merged.contains(">>>>>>> right"));

        let failed = run("fail_on_conflict");
        assert_eq!(failed["ok"], json!(false));
        assert_eq!(failed["error"]["code"], json!("merge_conflict"));

        for (strategy, expected) in [("prefer_left", "left\n"), ("prefer_right", "right\n")] {
            let r = run(strategy);
            assert_eq!(r["result"]["merged_text"], json!(expected));
            assert_eq!(r["result"]["can_auto_merge"], json!(false));
        }

        let empty = call_op("merge_preview", json!({}));
        assert_eq!(empty["ok"], json!(false));
        assert_eq!(empty["error"]["code"], json!("invalid_request"));

        let io_err = call_op(
            "single_file_merge3",
            json!({
                "base_path": p("missing.txt"),
                "left_path": left_path,
                "right_path": right_path,
                "strategy": "conflict_markers"
            }),
        );
        assert_eq!(io_err["ok"], json!(false));
        assert_eq!(io_err["error"]["code"], json!("io_error"));
    }

    #[test]
    fn p2_2_tree_three_way_merge_undo_m4_and_honest_receipts() {
        use diff_sdk::tree_three_way_merge::{TreeNode, TreeSnapshot};
        use diff_sdk::ContentRevision;
        use std::collections::BTreeMap;

        fn snap(files: &[(&str, &[u8])]) -> TreeSnapshot {
            files
                .iter()
                .map(|(p, b)| {
                    (
                        (*p).to_string(),
                        TreeNode::file(ContentRevision::of_bytes(b), BTreeMap::new()),
                    )
                })
                .collect()
        }
        let roots = |dirs: &[TempDir]| -> Vec<String> {
            dirs.iter()
                .map(|d| d.path().to_string_lossy().into_owned())
                .collect()
        };
        let journal = |d: &TempDir, n: &str| d.path().join(n).to_string_lossy().into_owned();

        // (1) Empty-journal undo must refuse without executing the pending plan.
        let d1: Vec<TempDir> = (0..4).map(|_| TempDir::new("undo-empty")).collect();
        let r1 = roots(&d1);
        std::fs::write(d1[1].path().join("a.txt"), b"a1\n").unwrap();
        let j1 = journal(&d1[0], "empty.journal");
        let undo_empty = call_op(
            "tree_three_way_merge",
            json!({
                "action": "undo",
                "base": &snap(&[]),
                "left": &snap(&[("a.txt", b"a1\n")]),
                "right": &snap(&[]),
                "base_root": &r1[0],
                "left_root": &r1[1],
                "right_root": &r1[2],
                "target_root": &r1[3],
                "journal_path": &j1,
            }),
        );
        assert_eq!(undo_empty["ok"], json!(false));
        assert_eq!(undo_empty["read_only"], json!(false));
        assert_eq!(undo_empty["completed"], json!(false));
        assert_eq!(undo_empty["error"]["code"], json!("nothing_to_undo"));
        assert_eq!(std::fs::read_dir(&r1[3]).unwrap().count(), 0);

        // (2)/(3) Plan and execute on a conflicted plan.
        let d2: Vec<TempDir> = (0..4).map(|_| TempDir::new("plan")).collect();
        let r2 = roots(&d2);
        let j2 = journal(&d2[0], "conflict.journal");
        std::fs::write(d2[3].path().join("clean.txt"), b"c0\n").unwrap();
        std::fs::write(d2[3].path().join("conf.txt"), b"b\n").unwrap();
        std::fs::write(d2[1].path().join("clean.txt"), b"c1\n").unwrap();
        std::fs::write(d2[1].path().join("conf.txt"), b"l\n").unwrap();
        std::fs::write(d2[2].path().join("clean.txt"), b"c1\n").unwrap();
        std::fs::write(d2[2].path().join("conf.txt"), b"r\n").unwrap();
        let base2 = snap(&[("clean.txt", b"c0\n"), ("conf.txt", b"b\n")]);
        let left2 = snap(&[("clean.txt", b"c1\n"), ("conf.txt", b"l\n")]);
        let right2 = snap(&[("clean.txt", b"c1\n"), ("conf.txt", b"r\n")]);
        let call2 = |action: &str| {
            call_op(
                "tree_three_way_merge",
                json!({
                    "action": action,
                    "base": &base2,
                    "left": &left2,
                    "right": &right2,
                    "base_root": &r2[0],
                    "left_root": &r2[1],
                    "right_root": &r2[2],
                    "target_root": &r2[3],
                    "journal_path": &j2,
                }),
            )
        };
        let plan = call2("plan");
        assert_eq!(plan["ok"], json!(true));
        assert_eq!(plan["read_only"], json!(true));
        assert_eq!(plan["completed"], json!(false));
        assert_eq!(plan["changed_paths"], json!([]));
        assert_eq!(plan["unresolved_paths"], json!(["conf.txt"]));
        let exec = call2("execute");
        assert_eq!(exec["ok"], json!(true));
        assert_eq!(exec["read_only"], json!(false));
        assert_eq!(exec["completed"], json!(false));
        assert_eq!(exec["changed_paths"], json!(["clean.txt"]));
        assert_eq!(exec["unresolved_paths"], json!(["conf.txt"]));

        // (4) Undo after a user edit preserves the edited file and reports it.
        let d3: Vec<TempDir> = (0..4).map(|_| TempDir::new("undo-edit")).collect();
        let r3 = roots(&d3);
        let j3 = journal(&d3[0], "clean.journal");
        let base3 = snap(&[]);
        let left3 = snap(&[("a.txt", b"a1\n"), ("b.txt", b"b1\n")]);
        let right3 = snap(&[]);
        std::fs::write(d3[1].path().join("a.txt"), b"a1\n").unwrap();
        std::fs::write(d3[1].path().join("b.txt"), b"b1\n").unwrap();
        let call3 = |action: &str, left: &TreeSnapshot, j: &str| {
            call_op(
                "tree_three_way_merge",
                json!({
                    "action": action,
                    "base": &base3,
                    "left": left,
                    "right": &right3,
                    "base_root": &r3[0],
                    "left_root": &r3[1],
                    "right_root": &r3[2],
                    "target_root": &r3[3],
                    "journal_path": j,
                }),
            )
        };
        let exec3 = call3("execute", &left3, &j3);
        assert_eq!(exec3["ok"], json!(true));
        assert_eq!(exec3["read_only"], json!(false));
        assert_eq!(exec3["completed"], json!(true));
        assert_eq!(exec3["changed_paths"].as_array().unwrap().len(), 2);
        let a_path = d3[3].path().join("a.txt");
        std::fs::write(&a_path, b"user-edit\n").unwrap();
        let undo3 = call3("undo", &left3, &j3);
        assert_eq!(undo3["ok"], json!(true));
        assert_eq!(undo3["read_only"], json!(false));
        assert_eq!(undo3["completed"], json!(false));
        assert_eq!(std::fs::read(&a_path).unwrap(), b"user-edit\n");
        assert_eq!(undo3["changed_paths"], json!(["b.txt"]));
        assert_eq!(undo3["unresolved_paths"], json!(["a.txt"]));

        // (5) Executing a different plan against the same journal is rejected.
        std::fs::write(d3[1].path().join("z.txt"), b"z\n").unwrap();
        let other = snap(&[("z.txt", b"z\n")]);
        let mismatch = call3("execute", &other, &j3);
        assert_eq!(mismatch["ok"], json!(false));
        assert_eq!(mismatch["read_only"], json!(false));
        assert_eq!(mismatch["error"]["code"], json!("journal_mismatch"));
        assert_eq!(mismatch["changed_paths"], json!([]));
    }

    #[test]
    fn p2_2_tree_restore_engine_scope_guard_and_auth() {
        use diff_sdk::tree_restore_engine::{
            SnapshotEntry, SnapshotEntryKind, TreeSnapshot as RestoreSnapshot,
        };
        use diff_sdk::ContentRevision;

        let snap = RestoreSnapshot::new(
            1,
            "g1",
            100,
            true,
            vec![SnapshotEntry::new(
                "docs/a.txt",
                SnapshotEntryKind::File,
                Some(b"orig\n".to_vec()),
                Some(ContentRevision::of_bytes(b"orig\n")),
            )],
        );

        let missing = call_op(
            "tree_restore_engine",
            json!({"action": "preview", "snapshot": &snap}),
        );
        assert_eq!(missing["ok"], json!(false));
        assert_eq!(missing["error"]["code"], json!("invalid_request"));

        for scope in [
            json!({"subtree": {"prefix": ""}}),
            json!({"selected_paths": {"paths": []}}),
        ] {
            let r = call_op(
                "tree_restore_engine",
                json!({
                    "action": "preview",
                    "snapshot": &snap,
                    "scope": scope
                }),
            );
            assert_eq!(r["ok"], json!(false));
            assert_eq!(r["error"]["code"], json!("invalid_request"));
        }

        let tmp = TempDir::new("restore");
        let dest = tmp.path().join("dest");
        std::fs::create_dir_all(dest.join("docs")).unwrap();
        std::fs::write(dest.join("docs/a.txt"), b"edited\n").unwrap();

        let preview = call_op(
            "tree_restore_engine",
            json!({
                "action": "preview",
                "snapshot": &snap,
                "scope": {"subtree": {"prefix": "docs"}},
                "destination_root": dest.to_string_lossy().to_string(),
            }),
        );
        assert_eq!(preview["ok"], json!(true));
        assert_eq!(preview["read_only"], json!(true));
        assert_eq!(preview["completed"], json!(false));
        assert_eq!(preview["unresolved_paths"], json!(["docs/a.txt"]));

        let ckpt = tmp.path().join("ckpt");
        let exec = call_op(
            "tree_restore_engine",
            json!({
                "action": "execute",
                "snapshot": &snap,
                "scope": {"subtree": {"prefix": "docs"}},
                "destination_root": dest.to_string_lossy().to_string(),
                "checkpoint_dir": ckpt.to_string_lossy().to_string(),
                "authorization": {
                    "authorized_overwrites": {
                        "docs/a.txt": ContentRevision::of_bytes(b"edited\n"),
                    }
                },
            }),
        );
        assert_eq!(exec["ok"], json!(true));
        assert_eq!(exec["read_only"], json!(false));
        assert_eq!(exec["completed"], json!(true));
        assert_eq!(exec["changed_paths"], json!(["docs/a.txt"]));
        assert_eq!(std::fs::read(dest.join("docs/a.txt")).unwrap(), b"orig\n");
    }
}