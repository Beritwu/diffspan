//! Wire-level integration tests for the `diff-plan-cli` binary.
//!
//! Each test spawns `env!("CARGO_BIN_EXE_diff-plan-cli")` as a real child
//! process, writes a single JSON envelope over stdin, reads stdout, and
//! verifies exit status, envelope flags (`ok`, `op`, `read_only`, `applicable`),
//! payload semantics, and on-disk side effects inside isolated temp dirs.

#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_plan::approval::PlanTargetEntry;
use diff_plan::commit::CommitConstraints;
use diff_plan::reconcile::{
    ExecutionLogStep, InversePlanOutcome, InversePlanRejection, InversePlanRequest,
    ObservedPathSnapshot, StepActionKind, StepReconcileReport,
};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const RULE_VERSION: &str = "wire-rule-v1";
const TARGET_SCOPE: &str = "repo://wire-scope";
const NOW_SECS: u64 = 2_000_000_000;
const EXPIRES_SECS: u64 = 4_000_000_000;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diff-plan-cli-wire-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn rule_digest() -> ContentRevision {
    ContentRevision::of_bytes(b"wire-test-rule-digest")
}

fn neutral_constraints() -> CommitConstraints {
    CommitConstraints {
        cancelled: false,
        simulated_locked: false,
        available_bytes: None,
        read_only_target_check: false,
    }
}

fn invoke_raw(raw_stdin: &str) -> (bool, Value) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-plan-cli"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diff-plan-cli");

    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        stdin
            .write_all(raw_stdin.as_bytes())
            .expect("write request to child stdin");
    }

    let output = child.wait_with_output().expect("wait for diff-plan-cli");
    let stdout_str = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    let parsed: Value = serde_json::from_str(&stdout_str).unwrap_or_else(|err| {
        panic!("invalid JSON on stdout: {err}\nstdout: {stdout_str}\nstderr: {stderr_str}")
    });
    (output.status.success(), parsed)
}

fn invoke_op(op: &str, payload: Value) -> (bool, Value) {
    let req = json!({
        "op": op,
        "payload": payload,
    });
    invoke_raw(&req.to_string())
}

#[test]
fn wire_merge_preview_and_patch_preview() {
    let (ok, resp) = invoke_op(
        "merge_preview",
        json!({
            "base": "alpha\nb1\nb2\nb3\nb4\ngamma\n",
            "left": "ALPHA\nb1\nb2\nb3\nb4\ngamma\n",
            "right": "alpha\nb1\nb2\nb3\nb4\nGAMMA\n",
            "strategy": "default_separation"
        }),
    );
    assert!(ok, "clean merge_preview should exit 0: {resp}");
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["op"], "merge_preview");
    assert_eq!(resp["read_only"], true);
    assert_eq!(resp["applicable"], false);
    assert_eq!(resp["result"]["is_clean"], true);
    assert_eq!(resp["result"]["can_auto_commit"], true);
    assert_eq!(resp["result"]["conflicts"], 0);
    assert_eq!(
        resp["result"]["merged_text"],
        "ALPHA\nb1\nb2\nb3\nb4\nGAMMA\n"
    );

    let (ok_conflict, conflict_resp) = invoke_op(
        "merge_preview",
        json!({
            "base": "line1\n",
            "left": "left1\n",
            "right": "right1\n"
        }),
    );
    assert!(ok_conflict);
    assert_eq!(conflict_resp["ok"], true);
    assert_eq!(conflict_resp["read_only"], true);
    assert_eq!(conflict_resp["result"]["is_clean"], false);
    assert_eq!(conflict_resp["result"]["can_auto_commit"], false);
    assert!(
        conflict_resp["result"]["conflicts"]
            .as_u64()
            .expect("conflicts count")
            > 0
    );

    let patch = "\
--- a/sample.txt
+++ b/sample.txt
@@ -1,2 +1,2 @@
 alpha
-beta
+BETA
";
    let (ok_patch, patch_resp) = invoke_op(
        "patch_preview",
        json!({
            "original_text": "alpha\nbeta\n",
            "patch_text": patch,
            "policy": {
                "allow_moved_hunks": false,
                "allow_partial_commit": false
            }
        }),
    );
    assert!(ok_patch, "valid patch_preview should succeed: {patch_resp}");
    assert_eq!(patch_resp["ok"], true);
    assert_eq!(patch_resp["read_only"], true);
    assert_eq!(patch_resp["applicable"], false);
    let previews = patch_resp["result"]
        .as_array()
        .expect("patch_preview result array");
    assert_eq!(previews.len(), 1);
    assert_eq!(previews[0]["all_hunks_clean"], true);
    assert_eq!(previews[0]["can_commit"], true);

    let (ok_bad_patch, bad_patch_resp) = invoke_op(
        "patch_preview",
        json!({
            "original_text": "alpha\n",
            "patch_text": "   \n"
        }),
    );
    assert!(!ok_bad_patch, "empty patch must exit non-zero");
    assert_eq!(bad_patch_resp["ok"], false);
    assert_eq!(bad_patch_resp["read_only"], true);
    assert_eq!(bad_patch_resp["error"]["code"], "patch_preview_error");
}

#[test]
fn wire_plan_approval_and_tamper_rejection() {
    let (ok, build_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "build_from_merge",
            "plan_id": "plan-wire-1",
            "rel_path": "notes.txt",
            "target_scope": TARGET_SCOPE,
            "rule_version": RULE_VERSION,
            "rule_digest": rule_digest(),
            "base": "a\nb\nc\n",
            "left": "A\nb\nc\n",
            "right": "a\nb\nC\n",
            "expires_at_epoch_secs": EXPIRES_SECS
        }),
    );
    assert!(ok, "clean build_from_merge failed: {build_resp}");
    let plan = build_resp["result"].clone();

    let (ok_issue, issue_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "issue",
            "approval_id": "approval-wire-1",
            "plan": plan,
            "host_signer": "host-wire-signer",
            "issued_at_epoch_secs": 1_000
        }),
    );
    assert!(ok_issue, "issue failed: {issue_resp}");
    let approval = issue_resp["result"].clone();

    let (ok_val, val_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "validate",
            "plan": plan,
            "approval": approval,
            "active_scope": TARGET_SCOPE,
            "active_rule_digest": rule_digest(),
            "now_epoch_secs": NOW_SECS
        }),
    );
    assert!(ok_val, "validate failed: {val_resp}");
    assert_eq!(val_resp["result"]["valid"], true);

    // Tampered plan digest must fail validate, while recompute_digest recovers the real digest.
    let mut tampered = plan.clone();
    tampered["plan_digest"] = serde_json::to_value(ContentRevision::of_bytes(b"tampered")).unwrap();
    let (ok_tamper, tamper_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "validate",
            "plan": tampered,
            "approval": approval,
            "active_scope": TARGET_SCOPE,
            "active_rule_digest": rule_digest(),
            "now_epoch_secs": NOW_SECS
        }),
    );
    assert!(!ok_tamper, "tampered digest must fail validate");
    assert_eq!(tamper_resp["ok"], false);
    assert_eq!(tamper_resp["error"]["code"], "approval_binding_error");

    let (ok_recomp, recomp_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "recompute_digest",
            "plan": tampered
        }),
    );
    assert!(ok_recomp);
    assert_eq!(recomp_resp["result"]["plan_digest"], plan["plan_digest"]);

    // Conflicting merge produces a non-approvable plan.
    let (ok_cbuild, cbuild_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "build_from_merge",
            "plan_id": "plan-wire-conflict",
            "rel_path": "notes.txt",
            "target_scope": TARGET_SCOPE,
            "rule_version": RULE_VERSION,
            "rule_digest": rule_digest(),
            "base": "same\n",
            "left": "left\n",
            "right": "right\n",
            "expires_at_epoch_secs": EXPIRES_SECS
        }),
    );
    assert!(ok_cbuild);
    let (ok_cissue, cissue_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "issue",
            "approval_id": "approval-wire-conflict",
            "plan": cbuild_resp["result"],
            "host_signer": "host-wire-signer",
            "issued_at_epoch_secs": 1_000
        }),
    );
    assert!(!ok_cissue, "conflicting plan must not be approvable");
    assert_eq!(cissue_resp["error"]["code"], "approval_binding_error");
    assert_eq!(cissue_resp["error"]["detail"], "HasUnresolvedConflicts");
}

#[test]
fn wire_preflight_valid_drift_and_escape_fail_closed() {
    let dir = TempDir::new("preflight");
    let scope = dir.path();
    let target = scope.join("notes.txt");
    let base_text = "line-1\nline-2\n";
    let left_text = "LINE-1\nline-2\n";
    let right_text = "line-1\nline-2\n";
    fs::write(&target, base_text).expect("seed notes.txt");

    let (_, build_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "build_from_merge",
            "plan_id": "plan-preflight",
            "rel_path": "notes.txt",
            "target_scope": TARGET_SCOPE,
            "rule_version": RULE_VERSION,
            "rule_digest": rule_digest(),
            "base": base_text,
            "left": left_text,
            "right": right_text,
            "expires_at_epoch_secs": EXPIRES_SECS
        }),
    );
    let plan = build_resp["result"].clone();
    let (_, issue_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "issue",
            "approval_id": "approval-preflight",
            "plan": plan,
            "host_signer": "host-wire-signer",
            "issued_at_epoch_secs": 1_000
        }),
    );
    let approval = issue_resp["result"].clone();

    let (ok_pre, pre_resp) = invoke_op(
        "preflight",
        json!({
            "scope_root": scope,
            "plan": plan,
            "approval": approval,
            "active_scope": TARGET_SCOPE,
            "active_rule_digest": rule_digest(),
            "now_epoch_secs": NOW_SECS
        }),
    );
    assert!(ok_pre);
    assert_eq!(pre_resp["read_only"], true);
    assert_eq!(pre_resp["applicable"], false);
    assert_eq!(pre_resp["result"]["ready_to_commit"], true);
    assert_eq!(pre_resp["result"]["disk_mutated"], false);

    // Same-length external edit must trigger ContentRevisionDrift with disk_mutated == false.
    let drifted = "line-1\nLINE-2\n";
    assert_eq!(drifted.len(), base_text.len());
    fs::write(&target, drifted).expect("write same-len drift");

    let (ok_drift, drift_resp) = invoke_op(
        "preflight",
        json!({
            "scope_root": scope,
            "plan": plan,
            "approval": approval,
            "active_scope": TARGET_SCOPE,
            "active_rule_digest": rule_digest(),
            "now_epoch_secs": NOW_SECS
        }),
    );
    assert!(ok_drift);
    assert_eq!(drift_resp["result"]["ready_to_commit"], false);
    assert_eq!(drift_resp["result"]["disk_mutated"], false);
    let drift_rej = drift_resp["result"]["rejection"]
        .as_str()
        .expect("rejection text");
    assert!(
        drift_rej.contains("ContentRevisionDrift"),
        "expected ContentRevisionDrift, got: {drift_rej}"
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), drifted);

    // Parent-traversal path must fail closed with OutsideScopeRoot.
    let (_, esc_plan_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "build",
            "plan_id": "plan-escape",
            "target_scope": TARGET_SCOPE,
            "rule_version": RULE_VERSION,
            "rule_digest": rule_digest(),
            "targets": [
                PlanTargetEntry {
                    rel_path: "../escape.txt".to_string(),
                    expected_source_revision: ContentRevision::of_bytes(b"a"),
                    expected_target_revision: ContentRevision::of_bytes(b"b"),
                    patch_bytes_digest: ContentRevision::of_bytes(b"b"),
                    net_byte_delta: 0,
                }
            ],
            "expires_at_epoch_secs": EXPIRES_SECS
        }),
    );
    let esc_plan = esc_plan_resp["result"].clone();
    let (_, esc_app_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "issue",
            "approval_id": "approval-escape",
            "plan": esc_plan,
            "host_signer": "host-wire-signer",
            "issued_at_epoch_secs": 1_000
        }),
    );
    let (ok_esc, esc_resp) = invoke_op(
        "preflight",
        json!({
            "scope_root": scope,
            "plan": esc_plan,
            "approval": esc_app_resp["result"],
            "active_scope": TARGET_SCOPE,
            "active_rule_digest": rule_digest(),
            "now_epoch_secs": NOW_SECS
        }),
    );
    assert!(ok_esc);
    assert_eq!(esc_resp["result"]["ready_to_commit"], false);
    assert_eq!(esc_resp["result"]["disk_mutated"], false);
    let esc_rej = esc_resp["result"]["rejection"]
        .as_str()
        .expect("escape rejection");
    assert!(
        esc_rej.contains("OutsideScopeRoot"),
        "expected OutsideScopeRoot, got: {esc_rej}"
    );
}

#[test]
fn wire_commit_single_file_and_inspect_interrupted() {
    let dir = TempDir::new("commit");
    let scope = dir.path();
    fs::create_dir_all(scope.join("src")).expect("create src");
    let before = b"before\n";
    let after = b"after\n";
    let target = scope.join("src/app.txt");
    fs::write(&target, before).expect("seed app.txt");

    let (_, build_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "build",
            "plan_id": "plan-commit",
            "target_scope": TARGET_SCOPE,
            "rule_version": RULE_VERSION,
            "rule_digest": rule_digest(),
            "targets": [
                PlanTargetEntry {
                    rel_path: "src/app.txt".to_string(),
                    expected_source_revision: ContentRevision::of_bytes(before),
                    expected_target_revision: ContentRevision::of_bytes(after),
                    patch_bytes_digest: ContentRevision::of_bytes(after),
                    net_byte_delta: after.len() as i64 - before.len() as i64,
                }
            ],
            "expires_at_epoch_secs": EXPIRES_SECS
        }),
    );
    let plan = build_resp["result"].clone();
    let (_, issue_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "issue",
            "approval_id": "approval-commit",
            "plan": plan,
            "host_signer": "host-wire-signer",
            "issued_at_epoch_secs": 1_000
        }),
    );
    let approval = issue_resp["result"].clone();

    // Cancelled constraint leaves target untouched.
    let mut cancelled = neutral_constraints();
    cancelled.cancelled = true;
    let (ok_cancel, cancel_resp) = invoke_op(
        "commit",
        json!({
            "action": "single_file",
            "scope_root": scope,
            "plan": plan,
            "approval": approval,
            "active_scope": TARGET_SCOPE,
            "active_rule_digest": rule_digest(),
            "now_epoch_secs": NOW_SECS,
            "new_bytes": after.to_vec(),
            "constraints": cancelled
        }),
    );
    assert!(ok_cancel);
    assert_eq!(cancel_resp["read_only"], false);
    assert_eq!(cancel_resp["applicable"], true);
    assert_eq!(cancel_resp["result"]["committed"], false);
    assert_eq!(fs::read(&target).unwrap(), before);

    // inspect_interrupted with empty journal and source bytes -> Uncommitted.
    let (ok_uncomm, uncomm_resp) = invoke_op(
        "commit",
        json!({
            "action": "inspect_interrupted",
            "scope_root": scope,
            "target_rel": "src/app.txt",
            "expected_source_revision": ContentRevision::of_bytes(before),
            "expected_target_revision": ContentRevision::of_bytes(after),
            "journal": []
        }),
    );
    assert!(ok_uncomm);
    assert_eq!(uncomm_resp["read_only"], true);
    assert_eq!(uncomm_resp["applicable"], false);
    assert_eq!(uncomm_resp["result"]["verdict"], "Uncommitted");
    assert_eq!(uncomm_resp["result"]["safe_to_retry_commit"], true);

    // Real commit succeeds and writes exact target bytes.
    let (ok_commit, commit_resp) = invoke_op(
        "commit",
        json!({
            "action": "single_file",
            "scope_root": scope,
            "plan": plan,
            "approval": approval,
            "active_scope": TARGET_SCOPE,
            "active_rule_digest": rule_digest(),
            "now_epoch_secs": NOW_SECS,
            "new_utf8": "after\n",
            "constraints": neutral_constraints()
        }),
    );
    assert!(ok_commit, "real commit failed: {commit_resp}");
    assert_eq!(commit_resp["read_only"], false);
    assert_eq!(commit_resp["applicable"], true);
    assert_eq!(commit_resp["result"]["committed"], true);
    assert_eq!(commit_resp["result"]["verified"], true);
    assert_eq!(fs::read(&target).unwrap(), after);

    // Subsequent external edit + real journal -> NeedsManualReview without clobbering.
    let external = b"concurrent external edit\n";
    fs::write(&target, external).expect("simulate external edit");
    let (ok_manual, manual_resp) = invoke_op(
        "commit",
        json!({
            "action": "inspect_interrupted",
            "scope_root": scope,
            "target_rel": "src/app.txt",
            "expected_source_revision": ContentRevision::of_bytes(before),
            "expected_target_revision": ContentRevision::of_bytes(after),
            "journal": commit_resp["result"]["journal"]
        }),
    );
    assert!(ok_manual);
    assert_eq!(manual_resp["result"]["verdict"], "NeedsManualReview");
    assert_eq!(manual_resp["result"]["safe_to_retry_commit"], false);
    assert_eq!(fs::read(&target).unwrap(), external);
}

#[test]
fn wire_reconcile_and_undo_lifecycle() {
    // 1. step_states reconciliation.
    let step = ExecutionLogStep {
        step_index: 0,
        target_path: "a.txt".to_string(),
        action: StepActionKind::OverwriteFile,
        reported_committed: true,
        reported_verified: true,
        expected_before_rev: Some(ContentRevision::of_bytes(b"before")),
        expected_after_rev: ContentRevision::of_bytes(b"after"),
    };
    let snap = ObservedPathSnapshot {
        path: "a.txt".to_string(),
        readable: true,
        present: true,
        live_rev: Some(ContentRevision::of_bytes(b"after")),
        read_error: None,
    };
    let (ok_steps, steps_resp) = invoke_op(
        "reconcile",
        json!({
            "action": "step_states",
            "steps": [step],
            "snapshots": [snap],
            "checked_through_step": 1
        }),
    );
    assert!(ok_steps, "step_states failed: {steps_resp}");
    assert_eq!(steps_resp["read_only"], true);
    assert_eq!(steps_resp["applicable"], false);
    let reconcile_report: StepReconcileReport =
        serde_json::from_value(steps_resp["result"].clone()).expect("decode StepReconcileReport");
    assert!(reconcile_report.complete);

    // 2. Commit a file, build inverse_plan via reconcile, reject reused approval, then undo with fresh approval.
    let dir = TempDir::new("undo");
    let scope = dir.path();
    fs::create_dir_all(scope.join("docs")).expect("create docs");
    let before = b"original before-image\n";
    let after = b"committed after-image\n";
    let target = scope.join("docs/readme.txt");
    fs::write(&target, before).expect("seed readme.txt");

    let (_, orig_plan_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "build",
            "plan_id": "orig-plan",
            "target_scope": TARGET_SCOPE,
            "rule_version": RULE_VERSION,
            "rule_digest": rule_digest(),
            "targets": [
                PlanTargetEntry {
                    rel_path: "docs/readme.txt".to_string(),
                    expected_source_revision: ContentRevision::of_bytes(before),
                    expected_target_revision: ContentRevision::of_bytes(after),
                    patch_bytes_digest: ContentRevision::of_bytes(after),
                    net_byte_delta: after.len() as i64 - before.len() as i64,
                }
            ],
            "expires_at_epoch_secs": EXPIRES_SECS
        }),
    );
    let orig_plan = orig_plan_resp["result"].clone();
    let (_, orig_app_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "issue",
            "approval_id": "orig-approval",
            "plan": orig_plan,
            "host_signer": "host-wire-signer",
            "issued_at_epoch_secs": 1_000
        }),
    );
    let orig_approval = orig_app_resp["result"].clone();

    let (ok_commit, _) = invoke_op(
        "commit",
        json!({
            "action": "single_file",
            "scope_root": scope,
            "plan": orig_plan,
            "approval": orig_approval,
            "active_scope": TARGET_SCOPE,
            "active_rule_digest": rule_digest(),
            "now_epoch_secs": NOW_SECS,
            "new_bytes": after.to_vec(),
            "constraints": neutral_constraints()
        }),
    );
    assert!(ok_commit);
    assert_eq!(fs::read(&target).unwrap(), after);

    // Reusing prior approval must fail closed inside inverse_plan.
    let reused_req = InversePlanRequest {
        inverse_plan_id: "inv-plan".to_string(),
        original_plan_id: "orig-plan".to_string(),
        original_approval_id: "orig-approval".to_string(),
        attempted_reuse_prior_approval: true,
        target_scope: TARGET_SCOPE.to_string(),
        rel_path: "docs/readme.txt".to_string(),
        expected_committed_after_rev: ContentRevision::of_bytes(after),
        live_target_path: target.clone(),
        target_locked: false,
        before_image_bytes: Some(before.to_vec()),
        expected_before_rev: ContentRevision::of_bytes(before),
        rule_version: RULE_VERSION.to_string(),
        rule_digest: rule_digest(),
        expires_at_epoch_secs: EXPIRES_SECS,
    };
    let (ok_reuse, reuse_resp) = invoke_op(
        "reconcile",
        json!({
            "action": "inverse_plan",
            "request": reused_req
        }),
    );
    assert!(ok_reuse);
    assert_eq!(reuse_resp["read_only"], true);
    let reuse_outcome: InversePlanOutcome =
        serde_json::from_value(reuse_resp["result"].clone()).expect("decode InversePlanOutcome");
    assert!(!reuse_outcome.reversible);
    assert_eq!(
        reuse_outcome.rejection,
        Some(InversePlanRejection::PriorApprovalNotReusable)
    );

    // Clean inverse_plan request succeeds without mutating disk.
    let clean_req = InversePlanRequest {
        attempted_reuse_prior_approval: false,
        ..reused_req
    };
    let (ok_inv, inv_resp) = invoke_op(
        "reconcile",
        json!({
            "action": "inverse_plan",
            "request": clean_req
        }),
    );
    assert!(ok_inv, "clean inverse_plan failed: {inv_resp}");
    assert_eq!(inv_resp["read_only"], true);
    assert_eq!(inv_resp["applicable"], false);
    assert_eq!(inv_resp["result"]["reversible"], true);
    assert_eq!(inv_resp["result"]["writes_performed"], 0);
    let inverse_plan = inv_resp["result"]["inverse_plan"].clone();

    let (_, fresh_app_resp) = invoke_op(
        "plan_approval",
        json!({
            "action": "issue",
            "approval_id": "fresh-undo-approval",
            "plan": inverse_plan,
            "host_signer": "host-wire-signer",
            "issued_at_epoch_secs": 1_500
        }),
    );
    let fresh_approval = fresh_app_resp["result"].clone();

    let (ok_undo, undo_resp) = invoke_op(
        "undo",
        json!({
            "action": "single_file",
            "scope_root": scope,
            "inverse_plan": inverse_plan,
            "fresh_approval": fresh_approval,
            "active_scope": TARGET_SCOPE,
            "active_rule_digest": rule_digest(),
            "now_epoch_secs": NOW_SECS,
            "before_image_bytes": before.to_vec(),
            "constraints": neutral_constraints(),
            "interrupt_after_replace": false
        }),
    );
    assert!(ok_undo, "undo single_file failed: {undo_resp}");
    assert_eq!(undo_resp["read_only"], false);
    assert_eq!(undo_resp["applicable"], true);
    assert_eq!(undo_resp["result"]["restored"], true);
    assert_eq!(undo_resp["result"]["prior_acceptance_revived"], false);
    assert_eq!(fs::read(&target).unwrap(), before);

    // 3. Disabled write-module handoff audit.
    let (ok_audit, audit_resp) = invoke_op(
        "undo",
        json!({
            "action": "audit_disabled",
            "write_module_enabled": false,
            "host_transaction_id": "tx-wire-99",
            "missing_materials": [["docs/readme.txt", "before-image expired"]],
            "legacy_report_valid": true
        }),
    );
    assert!(ok_audit, "audit_disabled failed: {audit_resp}");
    assert_eq!(audit_resp["read_only"], true);
    assert_eq!(audit_resp["applicable"], false);
    assert_eq!(audit_resp["result"]["write_entrypoints_exposed"], 0);
    assert_eq!(audit_resp["result"]["read_only_sdk_active"], true);
    assert_eq!(audit_resp["result"]["legacy_reports_consumable"], true);
    assert_eq!(audit_resp["result"]["prior_acceptances_revived"], false);
    assert!(audit_resp["result"]["returned_to_host"][0]["note"]
        .as_str()
        .expect("note")
        .contains("tx-wire-99"));
}

#[test]
fn wire_error_envelopes() {
    let (ok_json, json_resp) = invoke_raw("{not valid json");
    assert!(!ok_json);
    assert_eq!(json_resp["ok"], false);
    assert_eq!(json_resp["error"]["code"], "invalid_json");

    let (ok_unknown, unknown_resp) = invoke_op("does_not_exist", json!({}));
    assert!(!ok_unknown);
    assert_eq!(unknown_resp["ok"], false);
    assert_eq!(unknown_resp["op"], "does_not_exist");
    assert_eq!(unknown_resp["error"]["code"], "unknown_op");

    let (ok_payload, payload_resp) = invoke_op("merge_preview", json!({ "base": 123 }));
    assert!(!ok_payload);
    assert_eq!(payload_resp["ok"], false);
    assert_eq!(payload_resp["op"], "merge_preview");
    assert_eq!(payload_resp["error"]["code"], "invalid_payload");
}
