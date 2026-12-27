//! Command-line JSON dispatch binary for `diff-plan`.
//!
//! Reads a single JSON command `{ "op": "...", "payload": { ... } }` from
//! standard input and writes a single structured JSON envelope
//! `{ "ok": ..., "op": ..., "read_only": ..., "applicable": ..., "result": ..., "error": ... }`
//! to standard output.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use diff_core::ContentRevision;
use diff_plan::approval::{
    build_change_plan, build_change_plan_from_merge_preview, issue_host_approval,
    recompute_plan_digest, validate_plan_approval, ApprovalBindingError, ChangePlan, PlanApproval,
    PlanConflict, PlanTargetEntry,
};
use diff_plan::commit::{
    commit_single_file, inspect_interrupted_commit, CommitConstraints, CommitJournalEntry,
};
use diff_plan::merge::{preview_merge3, MergeStrategy};
use diff_plan::patch::{preview_unified_patch, PatchPreviewPolicy};
use diff_plan::preflight::verify_preflight;
use diff_plan::reconcile::{
    build_step_reconcile_report, compute_inverse_plan, derive_step_states, ExecutionLogStep,
    InversePlanRequest, ObservedPathSnapshot,
};
use diff_plan::undo::{audit_write_module_disabled, execute_single_file_undo};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum accepted stdin payload size (64 MiB).
const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Top-level JSON request envelope accepted on stdin.
#[derive(Debug, Deserialize)]
struct CliRequest {
    op: String,
    #[serde(default)]
    payload: Value,
}

/// Structured error payload emitted when an operation fails framing, decoding,
/// or approval binding.
#[derive(Debug, Serialize)]
struct CliError {
    code: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<Value>,
}

/// Top-level JSON response envelope written to stdout.
#[derive(Debug, Serialize)]
struct CliResponse {
    ok: bool,
    op: String,
    read_only: bool,
    applicable: bool,
    result: Option<Value>,
    error: Option<Box<CliError>>,
}

impl CliResponse {
    fn success(op: &str, read_only: bool, applicable: bool, result: Value) -> Self {
        Self {
            ok: true,
            op: op.to_string(),
            read_only,
            applicable,
            result: Some(result),
            error: None,
        }
    }

    fn err(op: &str, code: &str, message: impl Into<String>, detail: Option<Value>) -> Self {
        Self {
            ok: false,
            op: op.to_string(),
            read_only: true,
            applicable: false,
            result: None,
            error: Some(Box::new(CliError {
                code: code.to_string(),
                message: message.into(),
                detail,
            })),
        }
    }
}

fn parse_payload<T: for<'de> Deserialize<'de>>(op: &str, payload: Value) -> Result<T, CliResponse> {
    serde_json::from_value(payload).map_err(|error| {
        CliResponse::err(
            op,
            "invalid_payload",
            format!("invalid payload for `{op}`: {error}"),
            None,
        )
    })
}

fn serialize_result<T: Serialize>(op: &str, value: &T) -> Result<Value, CliResponse> {
    serde_json::to_value(value).map_err(|error| {
        CliResponse::err(
            op,
            "serialization_error",
            format!("failed to serialize `{op}` response: {error}"),
            None,
        )
    })
}

fn decode_bytes(
    op: &str,
    utf8: Option<String>,
    raw: Option<Vec<u8>>,
    field: &str,
) -> Result<Vec<u8>, CliResponse> {
    match (utf8, raw) {
        (Some(text), None) => Ok(text.into_bytes()),
        (None, Some(bytes)) => Ok(bytes),
        (Some(_), Some(_)) => Err(CliResponse::err(
            op,
            "invalid_payload",
            format!("specify only one of `{field}_utf8` or `{field}_bytes`"),
            None,
        )),
        (None, None) => Err(CliResponse::err(
            op,
            "invalid_payload",
            format!("missing required `{field}_utf8` or `{field}_bytes`"),
            None,
        )),
    }
}

fn binding_error_response(op: &str, error: ApprovalBindingError) -> CliResponse {
    let detail = serde_json::to_value(error).ok();
    CliResponse::err(
        op,
        "approval_binding_error",
        format!("approval binding failed: {error:?}"),
        detail,
    )
}

#[derive(Debug, Deserialize)]
struct MergePreviewPayload {
    base: String,
    left: String,
    right: String,
    #[serde(default)]
    strategy: Option<MergeStrategy>,
}

fn handle_merge_preview(payload: Value) -> CliResponse {
    let op = "merge_preview";
    let req: MergePreviewPayload = match parse_payload(op, payload) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    let strategy = req.strategy.unwrap_or(MergeStrategy::DefaultSeparation);
    let report = preview_merge3(&req.base, &req.left, &req.right, strategy);
    match serialize_result(op, &report) {
        Ok(val) => CliResponse::success(op, true, false, val),
        Err(resp) => resp,
    }
}

#[derive(Debug, Deserialize)]
struct PatchPreviewPayload {
    original_text: String,
    patch_text: String,
    #[serde(default)]
    policy: Option<PatchPreviewPolicy>,
}

fn handle_patch_preview(payload: Value) -> CliResponse {
    let op = "patch_preview";
    let req: PatchPreviewPayload = match parse_payload(op, payload) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    let policy = req.policy.unwrap_or_default();
    match preview_unified_patch(&req.original_text, &req.patch_text, policy) {
        Ok(previews) => match serialize_result(op, &previews) {
            Ok(val) => CliResponse::success(op, true, false, val),
            Err(resp) => resp,
        },
        Err(error) => CliResponse::err(op, "patch_preview_error", error.to_string(), None),
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum PlanApprovalPayload {
    BuildFromMerge {
        plan_id: String,
        rel_path: String,
        target_scope: String,
        rule_version: String,
        #[serde(default)]
        rule_digest: Option<ContentRevision>,
        #[serde(default)]
        rule_digest_bytes: Option<String>,
        base: String,
        left: String,
        right: String,
        #[serde(default)]
        strategy: Option<MergeStrategy>,
        expires_at_epoch_secs: u64,
    },
    Build {
        plan_id: String,
        target_scope: String,
        rule_version: String,
        rule_digest: ContentRevision,
        targets: Vec<PlanTargetEntry>,
        #[serde(default)]
        conflicts: Vec<PlanConflict>,
        expires_at_epoch_secs: u64,
    },
    Issue {
        approval_id: String,
        plan: ChangePlan,
        host_signer: String,
        issued_at_epoch_secs: u64,
    },
    Validate {
        plan: ChangePlan,
        approval: PlanApproval,
        active_scope: String,
        active_rule_digest: ContentRevision,
        now_epoch_secs: u64,
    },
    RecomputeDigest {
        plan: ChangePlan,
    },
}

fn resolve_rule_digest(
    op: &str,
    digest: Option<ContentRevision>,
    bytes: Option<String>,
) -> Result<ContentRevision, CliResponse> {
    match (digest, bytes) {
        (Some(rev), None) => Ok(rev),
        (None, Some(text)) => Ok(ContentRevision::of_bytes(text.as_bytes())),
        (Some(_), Some(_)) => Err(CliResponse::err(
            op,
            "invalid_payload",
            "specify only one of `rule_digest` or `rule_digest_bytes`",
            None,
        )),
        (None, None) => Err(CliResponse::err(
            op,
            "invalid_payload",
            "missing required `rule_digest` or `rule_digest_bytes`",
            None,
        )),
    }
}

fn handle_plan_approval(payload: Value) -> CliResponse {
    let op = "plan_approval";
    let req: PlanApprovalPayload = match parse_payload(op, payload) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match req {
        PlanApprovalPayload::BuildFromMerge {
            plan_id,
            rel_path,
            target_scope,
            rule_version,
            rule_digest,
            rule_digest_bytes,
            base,
            left,
            right,
            strategy,
            expires_at_epoch_secs,
        } => {
            let resolved_digest = match resolve_rule_digest(op, rule_digest, rule_digest_bytes) {
                Ok(d) => d,
                Err(resp) => return resp,
            };
            let plan = build_change_plan_from_merge_preview(
                &plan_id,
                &rel_path,
                &target_scope,
                &rule_version,
                resolved_digest,
                &base,
                &left,
                &right,
                strategy.unwrap_or(MergeStrategy::ChangedLinesOnly),
                expires_at_epoch_secs,
            );
            match serialize_result(op, &plan) {
                Ok(val) => CliResponse::success(op, true, false, val),
                Err(resp) => resp,
            }
        }
        PlanApprovalPayload::Build {
            plan_id,
            target_scope,
            rule_version,
            rule_digest,
            targets,
            conflicts,
            expires_at_epoch_secs,
        } => {
            let plan = build_change_plan(
                &plan_id,
                &target_scope,
                &rule_version,
                rule_digest,
                targets,
                conflicts,
                expires_at_epoch_secs,
            );
            match serialize_result(op, &plan) {
                Ok(val) => CliResponse::success(op, true, false, val),
                Err(resp) => resp,
            }
        }
        PlanApprovalPayload::Issue {
            approval_id,
            plan,
            host_signer,
            issued_at_epoch_secs,
        } => match issue_host_approval(&approval_id, &plan, &host_signer, issued_at_epoch_secs) {
            Ok(approval) => match serialize_result(op, &approval) {
                Ok(val) => CliResponse::success(op, true, false, val),
                Err(resp) => resp,
            },
            Err(error) => binding_error_response(op, error),
        },
        PlanApprovalPayload::Validate {
            plan,
            approval,
            active_scope,
            active_rule_digest,
            now_epoch_secs,
        } => match validate_plan_approval(
            &plan,
            &approval,
            &active_scope,
            &active_rule_digest,
            now_epoch_secs,
        ) {
            Ok(()) => CliResponse::success(op, true, false, serde_json::json!({ "valid": true })),
            Err(error) => binding_error_response(op, error),
        },
        PlanApprovalPayload::RecomputeDigest { plan } => {
            let digest = recompute_plan_digest(&plan);
            match serialize_result(op, &digest) {
                Ok(val) => {
                    CliResponse::success(op, true, false, serde_json::json!({ "plan_digest": val }))
                }
                Err(resp) => resp,
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct PreflightPayload {
    scope_root: PathBuf,
    plan: ChangePlan,
    approval: PlanApproval,
    active_scope: String,
    active_rule_digest: ContentRevision,
    now_epoch_secs: u64,
}

fn handle_preflight(payload: Value) -> CliResponse {
    let op = "preflight";
    let req: PreflightPayload = match parse_payload(op, payload) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    let outcome = verify_preflight(
        &req.scope_root,
        &req.plan,
        &req.approval,
        &req.active_scope,
        &req.active_rule_digest,
        req.now_epoch_secs,
    );
    match serialize_result(op, &outcome) {
        Ok(val) => CliResponse::success(op, true, false, val),
        Err(resp) => resp,
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum CommitPayload {
    SingleFile {
        scope_root: PathBuf,
        plan: Box<ChangePlan>,
        approval: Box<PlanApproval>,
        active_scope: String,
        active_rule_digest: ContentRevision,
        now_epoch_secs: u64,
        #[serde(default)]
        new_utf8: Option<String>,
        #[serde(default)]
        new_bytes: Option<Vec<u8>>,
        constraints: CommitConstraints,
    },
    InspectInterrupted {
        scope_root: PathBuf,
        target_rel: String,
        expected_source_revision: ContentRevision,
        expected_target_revision: ContentRevision,
        journal: Vec<CommitJournalEntry>,
    },
}

fn handle_commit(payload: Value) -> CliResponse {
    let op = "commit";
    let req: CommitPayload = match parse_payload(op, payload) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match req {
        CommitPayload::SingleFile {
            scope_root,
            plan,
            approval,
            active_scope,
            active_rule_digest,
            now_epoch_secs,
            new_utf8,
            new_bytes,
            constraints,
        } => {
            let bytes = match decode_bytes(op, new_utf8, new_bytes, "new") {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            let report = commit_single_file(
                &scope_root,
                &plan,
                &approval,
                &active_scope,
                &active_rule_digest,
                now_epoch_secs,
                &bytes,
                &constraints,
            );
            match serialize_result(op, &report) {
                Ok(val) => CliResponse::success(op, false, true, val),
                Err(resp) => resp,
            }
        }
        CommitPayload::InspectInterrupted {
            scope_root,
            target_rel,
            expected_source_revision,
            expected_target_revision,
            journal,
        } => {
            let report = inspect_interrupted_commit(
                &scope_root,
                &target_rel,
                &expected_source_revision,
                &expected_target_revision,
                &journal,
            );
            match serialize_result(op, &report) {
                Ok(val) => CliResponse::success(op, true, false, val),
                Err(resp) => resp,
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum ReconcilePayload {
    StepStates {
        steps: Vec<ExecutionLogStep>,
        snapshots: Vec<ObservedPathSnapshot>,
        #[serde(default)]
        checked_through_step: Option<usize>,
    },
    InversePlan {
        request: Box<InversePlanRequest>,
    },
}

fn handle_reconcile(payload: Value) -> CliResponse {
    let op = "reconcile";
    let req: ReconcilePayload = match parse_payload(op, payload) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match req {
        ReconcilePayload::StepStates {
            steps,
            snapshots,
            checked_through_step,
        } => {
            let summaries = derive_step_states(&steps, &snapshots, checked_through_step);
            let report = build_step_reconcile_report(&summaries);
            match serialize_result(op, &report) {
                Ok(val) => CliResponse::success(op, true, false, val),
                Err(resp) => resp,
            }
        }
        ReconcilePayload::InversePlan { request } => {
            let outcome = compute_inverse_plan(&request);
            match serialize_result(op, &outcome) {
                Ok(val) => CliResponse::success(op, true, false, val),
                Err(resp) => resp,
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum UndoPayload {
    SingleFile {
        scope_root: PathBuf,
        inverse_plan: Box<ChangePlan>,
        fresh_approval: Box<PlanApproval>,
        active_scope: String,
        active_rule_digest: ContentRevision,
        now_epoch_secs: u64,
        #[serde(default)]
        before_image_utf8: Option<String>,
        #[serde(default)]
        before_image_bytes: Option<Vec<u8>>,
        constraints: CommitConstraints,
        #[serde(default)]
        interrupt_after_replace: bool,
    },
    AuditDisabled {
        write_module_enabled: bool,
        #[serde(default)]
        host_transaction_id: Option<String>,
        #[serde(default)]
        missing_materials: Vec<(String, String)>,
        legacy_report_valid: bool,
    },
}

fn handle_undo(payload: Value) -> CliResponse {
    let op = "undo";
    let req: UndoPayload = match parse_payload(op, payload) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    match req {
        UndoPayload::SingleFile {
            scope_root,
            inverse_plan,
            fresh_approval,
            active_scope,
            active_rule_digest,
            now_epoch_secs,
            before_image_utf8,
            before_image_bytes,
            constraints,
            interrupt_after_replace,
        } => {
            let bytes =
                match decode_bytes(op, before_image_utf8, before_image_bytes, "before_image") {
                    Ok(b) => b,
                    Err(resp) => return resp,
                };
            let report = execute_single_file_undo(
                &scope_root,
                &inverse_plan,
                &fresh_approval,
                &active_scope,
                &active_rule_digest,
                now_epoch_secs,
                &bytes,
                &constraints,
                interrupt_after_replace,
            );
            match serialize_result(op, &report) {
                Ok(val) => CliResponse::success(op, false, true, val),
                Err(resp) => resp,
            }
        }
        UndoPayload::AuditDisabled {
            write_module_enabled,
            host_transaction_id,
            missing_materials,
            legacy_report_valid,
        } => {
            let borrowed: Vec<(&str, &str)> = missing_materials
                .iter()
                .map(|(k, r)| (k.as_str(), r.as_str()))
                .collect();
            let audit = audit_write_module_disabled(
                write_module_enabled,
                host_transaction_id.as_deref(),
                &borrowed,
                legacy_report_valid,
            );
            match serialize_result(op, &audit) {
                Ok(val) => CliResponse::success(op, true, false, val),
                Err(resp) => resp,
            }
        }
    }
}

fn dispatch(input: &str) -> CliResponse {
    let req: CliRequest = match serde_json::from_str(input) {
        Ok(req) => req,
        Err(error) => {
            return CliResponse::err(
                "",
                "invalid_json",
                format!("failed to parse command JSON: {error}"),
                None,
            );
        }
    };
    match req.op.as_str() {
        "merge_preview" => handle_merge_preview(req.payload),
        "patch_preview" => handle_patch_preview(req.payload),
        "plan_approval" => handle_plan_approval(req.payload),
        "preflight" => handle_preflight(req.payload),
        "commit" => handle_commit(req.payload),
        "reconcile" => handle_reconcile(req.payload),
        "undo" => handle_undo(req.payload),
        other => CliResponse::err(
            other,
            "unknown_op",
            format!("unsupported diff-plan operation `{other}`"),
            None,
        ),
    }
}

fn main() -> ExitCode {
    let mut raw = Vec::new();
    let stdin = std::io::stdin();
    if let Err(error) = stdin.take(MAX_INPUT_BYTES + 1).read_to_end(&mut raw) {
        let resp = CliResponse::err(
            "",
            "io_error",
            format!("failed to read stdin: {error}"),
            None,
        );
        let _ = writeln!(
            std::io::stdout(),
            "{}",
            serde_json::to_string(&resp).unwrap_or_default()
        );
        return ExitCode::from(1);
    }
    if raw.len() as u64 > MAX_INPUT_BYTES {
        let resp = CliResponse::err(
            "",
            "input_too_large",
            format!("stdin input exceeds {MAX_INPUT_BYTES} byte limit"),
            None,
        );
        let _ = writeln!(
            std::io::stdout(),
            "{}",
            serde_json::to_string(&resp).unwrap_or_default()
        );
        return ExitCode::from(1);
    }
    let text = match String::from_utf8(raw) {
        Ok(text) => text,
        Err(error) => {
            let resp = CliResponse::err(
                "",
                "invalid_utf8",
                format!("stdin input must be valid UTF-8: {error}"),
                None,
            );
            let _ = writeln!(
                std::io::stdout(),
                "{}",
                serde_json::to_string(&resp).unwrap_or_default()
            );
            return ExitCode::from(1);
        }
    };

    let response = dispatch(&text);
    let encoded = match serde_json::to_string(&response) {
        Ok(line) => line,
        Err(error) => {
            eprintln!("diff-plan-cli: failed to serialize response: {error}");
            return ExitCode::from(1);
        }
    };
    if let Err(error) = writeln!(std::io::stdout(), "{encoded}") {
        eprintln!("diff-plan-cli: failed to write stdout: {error}");
        return ExitCode::from(1);
    }
    if response.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
