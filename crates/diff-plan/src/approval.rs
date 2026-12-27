//! Plan preview versus host approval binding for change plans.
//!
//! A [`ChangePlan`] is a read-only preview artifact: it lists the exact
//! target files a planned commit would touch, the exact expected content
//! revisions on both sides of the patch, and the exact digest of the patch
//! bytes that would be applied. It never mutates anything by itself.
//!
//! A [`PlanApproval`] is the host-side grant that binds an approval
//! identity to one specific plan by plan id, plan digest, target scope and
//! rule digest, with an explicit validity window and a revocation flag.
//! [`validate_plan_approval`] re-verifies the full binding at commit time:
//! it recomputes the plan digest from the plan's own fields, so any
//! post-construction mutation of targets, rule, scope, patch bytes, conflicts,
//! expiry window or revocation flag — even one that preserves path and net
//! byte delta — is rejected with a typed [`ApprovalBindingError`].
//!
//! Nothing in this module touches the disk.

use crate::merge::{preview_merge3, MergeKindPreview, MergePreviewResponse, MergeStrategy};
use crate::patch::{preview_unified_patch, PatchPreviewPolicy};
use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// One unresolved conflict reported by the preview that produced the plan.
///
/// A plan carrying any conflict can never be approved or committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanConflict {
    /// Repository-relative path of the file involved in the conflict.
    pub path: String,
    /// Human-readable reason why the region could not be resolved.
    pub reason: String,
}

/// One planned target file inside a [`ChangePlan`].
///
/// The digests recorded here bind the approval to the exact bytes that were
/// previewed: [`PlanTargetEntry::patch_bytes_digest`] is the content revision
/// of the patch bytes that would be applied, so replacing the patch bytes
/// while keeping the same path and the same [`PlanTargetEntry::net_byte_delta`]
/// changes the plan digest and invalidates every existing approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanTargetEntry {
    /// Repository-relative path of the target file, relative to the target
    /// scope root. Must be relative and must not contain a parent-directory
    /// component.
    pub rel_path: String,
    /// Exact content revision the source file must have at preflight time.
    pub expected_source_revision: ContentRevision,
    /// Exact content revision the file is expected to have after the patch
    /// is applied.
    pub expected_target_revision: ContentRevision,
    /// Content revision of the exact patch bytes that would be applied.
    pub patch_bytes_digest: ContentRevision,
    /// Signed byte-count difference between the patched file and the current
    /// source file.
    pub net_byte_delta: i64,
}

/// A deterministic, read-only preview of one planned commit.
///
/// Build plans only through [`build_change_plan`], which sorts the targets
/// into canonical order and computes [`ChangePlan::plan_digest`] over all
/// digest-covered fields. [`recompute_plan_digest`] recomputes the same
/// digest from the plan's current fields and is used at validation time to
/// catch any mutation performed after construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangePlan {
    /// Stable identifier of this plan.
    pub plan_id: String,
    /// Content revision over the canonical serialization of all
    /// digest-covered fields of this plan: plan id, target scope, rule
    /// version, rule digest, every [`PlanTargetEntry::patch_bytes_digest`],
    /// every conflict entry, the expiry window and the revocation flag.
    pub plan_digest: ContentRevision,
    /// Target scope (for example a repository or directory identity) this
    /// plan is allowed to apply to.
    pub target_scope: String,
    /// Version label of the rule set used to produce this plan.
    pub rule_version: String,
    /// Content revision of the rule set used to produce this plan.
    pub rule_digest: ContentRevision,
    /// Planned target files in canonical order, sorted by
    /// [`PlanTargetEntry::rel_path`].
    pub targets: Vec<PlanTargetEntry>,
    /// Conflicts reported by the preview. Any non-empty value makes the plan
    /// unapprovable and uncommittable.
    pub conflicts: Vec<PlanConflict>,
    /// Exclusive upper bound of the plan's validity, as seconds since the
    /// Unix epoch. The plan is only valid while `now < expires_at_epoch_secs`.
    pub expires_at_epoch_secs: u64,
    /// Set when the plan has been withdrawn and must no longer be committed.
    pub revoked: bool,
}

/// Typed rejection reasons of [`validate_plan_approval`].
///
/// Every variant exists so callers can react programmatically to the exact
/// binding failure without parsing strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalBindingError {
    /// The plan still carries at least one unresolved conflict.
    HasUnresolvedConflicts,
    /// The approval is bound to a different plan id.
    PlanIdMismatch,
    /// The stored plan digest no longer matches the digest recomputed from
    /// the plan's own fields, or the approval is bound to a different plan
    /// digest. This catches post-construction mutation of targets, rule,
    /// scope, patch bytes, conflicts, expiry window or revocation flag even
    /// when path and net byte delta are unchanged.
    PlanDigestMismatch,
    /// The approval or the plan is bound to a scope different from the
    /// currently active scope.
    TargetScopeMismatch,
    /// The approval or the plan is bound to a different rule digest than the
    /// currently active one.
    RuleDigestMismatch,
    /// The approval's validity window has ended.
    ApprovalExpired,
    /// The plan's validity window has ended.
    PlanExpired,
    /// The approval has been revoked.
    ApprovalRevoked,
    /// The plan has been revoked.
    PlanRevoked,
}

/// A host-issued approval bound to exactly one [`ChangePlan`].
///
/// The approval copies the plan id, plan digest, target scope and rule
/// digest at issue time; [`validate_plan_approval`] re-checks all four
/// bindings plus both validity windows and both revocation flags at commit
/// time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanApproval {
    /// Stable identifier of this approval.
    pub approval_id: String,
    /// Plan id this approval was issued for.
    pub bound_plan_id: String,
    /// Plan digest this approval was issued for.
    pub bound_plan_digest: ContentRevision,
    /// Target scope this approval was issued for.
    pub bound_scope: String,
    /// Rule digest this approval was issued for.
    pub bound_rule_digest: ContentRevision,
    /// Inclusive lower bound of the approval's validity, as seconds since
    /// the Unix epoch.
    ///
    /// Approval issuance records this for auditability; validation rejects
    /// only the upper bound (`now >= expires_at_epoch_secs`).
    pub issued_at_epoch_secs: u64,
    /// Exclusive upper bound of the approval's validity, as seconds since
    /// the Unix epoch. The approval is only valid while
    /// `now < expires_at_epoch_secs`.
    pub expires_at_epoch_secs: u64,
    /// Set when the host has withdrawn this approval.
    pub revoked: bool,
    /// Identifier of the host signer that issued this approval.
    pub host_signer: String,
}

/// Build a deterministic [`ChangePlan`].
///
/// Targets are sorted canonically by [`PlanTargetEntry::rel_path`] and the
/// digest is computed over the canonical serialization of every
/// digest-covered field: plan id, scope, rule, all
/// [`PlanTargetEntry::patch_bytes_digest`] entries, all conflicts, the expiry
/// window and the revocation flag. Building the same logical plan twice
/// therefore always yields struct-identical results, and mutating any covered
/// field afterwards makes [`recompute_plan_digest`] diverge from the stored
/// [`ChangePlan::plan_digest`].
///
/// The returned plan is never revoked and carries exactly the conflicts
/// passed in.
pub fn build_change_plan(
    plan_id: &str,
    target_scope: &str,
    rule_version: &str,
    rule_digest: ContentRevision,
    targets: Vec<PlanTargetEntry>,
    conflicts: Vec<PlanConflict>,
    expires_at_epoch_secs: u64,
) -> ChangePlan {
    let mut targets = targets;
    targets.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let plan_digest = digest_of(DigestInput {
        plan_id,
        target_scope,
        rule_version,
        rule_digest: &rule_digest,
        targets: &targets,
        conflicts: &conflicts,
        expires_at_epoch_secs,
        revoked: false,
    });
    ChangePlan {
        plan_id: plan_id.to_string(),
        plan_digest,
        target_scope: target_scope.to_string(),
        rule_version: rule_version.to_string(),
        rule_digest,
        targets,
        conflicts,
        expires_at_epoch_secs,
        revoked: false,
    }
}

/// Recompute the [`ChangePlan::plan_digest`] from the plan's current fields.
///
/// Validation compares this against the stored digest, so swapped
/// targets, rules, scopes, patch bytes, conflicts, expiry windows or
/// revocation flags are always caught even if a struct field was mutated
/// after construction.
pub fn recompute_plan_digest(plan: &ChangePlan) -> ContentRevision {
    let mut sorted = plan.targets.clone();
    sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    digest_of(DigestInput {
        plan_id: &plan.plan_id,
        target_scope: &plan.target_scope,
        rule_version: &plan.rule_version,
        rule_digest: &plan.rule_digest,
        targets: &sorted,
        conflicts: &plan.conflicts,
        expires_at_epoch_secs: plan.expires_at_epoch_secs,
        revoked: plan.revoked,
    })
}

/// Issue a host approval bound to `plan`.
///
/// # Errors
///
/// Returns [`ApprovalBindingError::HasUnresolvedConflicts`] when the plan
/// carries unresolved conflicts or has no targets at all (the binding error
/// taxonomy has no dedicated empty-target variant, so a targetless plan is
/// reported under the same rejection), and
/// [`ApprovalBindingError::PlanRevoked`] when the plan is revoked.
pub fn issue_host_approval(
    approval_id: &str,
    plan: &ChangePlan,
    host_signer: &str,
    issued_at_epoch_secs: u64,
) -> Result<PlanApproval, ApprovalBindingError> {
    if !plan.conflicts.is_empty() {
        return Err(ApprovalBindingError::HasUnresolvedConflicts);
    }
    if plan.targets.is_empty() {
        return Err(ApprovalBindingError::HasUnresolvedConflicts);
    }
    if plan.revoked {
        return Err(ApprovalBindingError::PlanRevoked);
    }
    Ok(PlanApproval {
        approval_id: approval_id.to_string(),
        bound_plan_id: plan.plan_id.clone(),
        bound_plan_digest: plan.plan_digest.clone(),
        bound_scope: plan.target_scope.clone(),
        bound_rule_digest: plan.rule_digest.clone(),
        issued_at_epoch_secs,
        expires_at_epoch_secs: plan.expires_at_epoch_secs,
        revoked: false,
        host_signer: host_signer.to_string(),
    })
}

/// Re-verify the full binding between `plan` and `approval` at commit time.
///
/// Checks, in order: unresolved conflicts; plan revocation; stored digest
/// versus digest recomputed from the plan's own fields (covering targets,
/// conflicts, expiry window and revocation flag); approval-bound plan digest;
/// plan id; target scope on both sides; rule digest on both sides; approval
/// validity window; plan validity window; approval revocation.
///
/// # Errors
///
/// Returns the first matching [`ApprovalBindingError`]. Plan revocation is
/// checked before the digest gate so a plan whose `revoked` flag was flipped
/// after construction reports [`ApprovalBindingError::PlanRevoked`] rather
/// than [`ApprovalBindingError::PlanDigestMismatch`]. The digest check runs
/// before the id, scope, rule and expiry checks, so any other post-construction
/// mutation — including tampering with `expires_at_epoch_secs` or emptying
/// `conflicts` — is reported as [`ApprovalBindingError::PlanDigestMismatch`]
/// rather than as a downstream mismatch.
pub fn validate_plan_approval(
    plan: &ChangePlan,
    approval: &PlanApproval,
    active_scope: &str,
    active_rule_digest: &ContentRevision,
    now_epoch_secs: u64,
) -> Result<(), ApprovalBindingError> {
    if !plan.conflicts.is_empty() {
        return Err(ApprovalBindingError::HasUnresolvedConflicts);
    }
    if plan.revoked {
        return Err(ApprovalBindingError::PlanRevoked);
    }
    if plan.plan_digest != recompute_plan_digest(plan) {
        return Err(ApprovalBindingError::PlanDigestMismatch);
    }
    if approval.bound_plan_digest != plan.plan_digest {
        return Err(ApprovalBindingError::PlanDigestMismatch);
    }
    if approval.bound_plan_id != plan.plan_id {
        return Err(ApprovalBindingError::PlanIdMismatch);
    }
    if approval.bound_scope != active_scope || plan.target_scope != active_scope {
        return Err(ApprovalBindingError::TargetScopeMismatch);
    }
    if approval.bound_rule_digest != *active_rule_digest || plan.rule_digest != *active_rule_digest
    {
        return Err(ApprovalBindingError::RuleDigestMismatch);
    }
    if now_epoch_secs >= approval.expires_at_epoch_secs {
        return Err(ApprovalBindingError::ApprovalExpired);
    }
    if now_epoch_secs >= plan.expires_at_epoch_secs {
        return Err(ApprovalBindingError::PlanExpired);
    }
    if approval.revoked {
        return Err(ApprovalBindingError::ApprovalRevoked);
    }
    Ok(())
}

/// Borrowed view of all fields covered by [`recompute_plan_digest`].
struct DigestInput<'a> {
    plan_id: &'a str,
    target_scope: &'a str,
    rule_version: &'a str,
    rule_digest: &'a ContentRevision,
    targets: &'a [PlanTargetEntry],
    conflicts: &'a [PlanConflict],
    expires_at_epoch_secs: u64,
    revoked: bool,
}

/// Serialize the canonical, digest-covered fields of a plan and hash them.
///
/// The payload covers plan id, target scope, rule version, rule digest, all
/// sorted targets (path, both expected revisions, patch bytes digest and net
/// byte delta), every conflict (path and reason in plan order), the expiry
/// window and the revocation flag. Object key order is deterministic, so the
/// same logical plan always hashes to the same digest. Covering conflicts,
/// expiry and revocation means post-construction tampering with any of them is
/// always visible to [`recompute_plan_digest`].
fn digest_of(input: DigestInput<'_>) -> ContentRevision {
    let target_entries: Vec<serde_json::Value> = input
        .targets
        .iter()
        .map(|target| {
            serde_json::json!({
                "rel_path": target.rel_path,
                "expected_source_revision": target.expected_source_revision.0,
                "expected_target_revision": target.expected_target_revision.0,
                "patch_bytes_digest": target.patch_bytes_digest.0,
                "net_byte_delta": target.net_byte_delta,
            })
        })
        .collect();
    let conflict_entries: Vec<serde_json::Value> = input
        .conflicts
        .iter()
        .map(|conflict| {
            serde_json::json!({
                "path": conflict.path,
                "reason": conflict.reason,
            })
        })
        .collect();
    let payload = serde_json::json!({
        "plan_id": input.plan_id,
        "target_scope": input.target_scope,
        "rule_version": input.rule_version,
        "rule_digest": input.rule_digest.0,
        "targets": target_entries,
        "conflicts": conflict_entries,
        "expires_at_epoch_secs": input.expires_at_epoch_secs,
        "revoked": input.revoked,
    });
    let bytes =
        serde_json::to_vec(&payload).expect("in-memory serialization of JSON values cannot fail");
    ContentRevision::of_bytes(&bytes)
}

/// Split `slice` into lines without trailing line endings, keeping an empty
/// trailing line only when non-empty input is represented as lines.
fn split_diff_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split_terminator('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect()
}

/// Format a unified diff patch between `base` and `merge.merged_text` using
/// the exact region alignment computed by [`preview_merge3`].
fn build_unified_patch_from_merge(
    rel_path: &str,
    base: &str,
    merge: &MergePreviewResponse,
) -> String {
    let mut old_count = 0usize;
    let mut new_count = 0usize;
    let mut body = String::new();

    for region in &merge.regions {
        let base_slice = &base[region.base_bytes.start as usize..region.base_bytes.end as usize];
        let out_slice = &merge.merged_text
            [region.output_bytes.start as usize..region.output_bytes.end as usize];
        let base_lines = split_diff_lines(base_slice);
        let out_lines = split_diff_lines(out_slice);

        match region.kind {
            MergeKindPreview::Unchanged => {
                for line in base_lines {
                    body.push(' ');
                    body.push_str(line);
                    body.push('\n');
                    old_count += 1;
                    new_count += 1;
                }
            }
            MergeKindPreview::LeftChange
            | MergeKindPreview::RightChange
            | MergeKindPreview::SameChange
            | MergeKindPreview::Conflict => {
                for line in base_lines {
                    body.push('-');
                    body.push_str(line);
                    body.push('\n');
                    old_count += 1;
                }
                for line in out_lines {
                    body.push('+');
                    body.push_str(line);
                    body.push('\n');
                    new_count += 1;
                }
            }
        }
    }

    if body.is_empty() {
        return String::new();
    }

    let old_start = usize::from(old_count > 0);
    let new_start = usize::from(new_count > 0);
    format!(
        "--- a/{rel_path}\n+++ b/{rel_path}\n@@ -{old_start},{old_count} +{new_start},{new_count} @@\n{body}"
    )
}

/// Build a digest-bound [`ChangePlan`] directly from a three-way merge preview
/// and unified patch preview over `base`, `left`, and `right`.
///
/// Calls [`preview_merge3`] to compute the merged output and conflict regions,
/// constructs and verifies the corresponding unified patch via
/// [`preview_unified_patch`], translates any unresolved [`MergeKindPreview::Conflict`]
/// regions or non-commitable patch hunks into [`PlanConflict`] entries, and
/// returns a canonical [`ChangePlan`] pinned to `base` -> `merged_text`.
///
/// Nothing in this function touches the disk.
#[allow(clippy::too_many_arguments)]
pub fn build_change_plan_from_merge_preview(
    plan_id: &str,
    rel_path: &str,
    target_scope: &str,
    rule_version: &str,
    rule_digest: ContentRevision,
    base: &str,
    left: &str,
    right: &str,
    merge_strategy: MergeStrategy,
    expires_at_epoch_secs: u64,
) -> ChangePlan {
    let merge = preview_merge3(base, left, right, merge_strategy);
    let mut conflicts: Vec<PlanConflict> = merge
        .regions
        .iter()
        .filter(|region| region.kind == MergeKindPreview::Conflict)
        .map(|region| PlanConflict {
            path: rel_path.to_string(),
            reason: format!(
                "unresolved three-way merge conflict at base bytes {}..{}, left bytes {}..{}, right bytes {}..{}",
                region.base_bytes.start,
                region.base_bytes.end,
                region.left_bytes.start,
                region.left_bytes.end,
                region.right_bytes.start,
                region.right_bytes.end,
            ),
        })
        .collect();

    if merge.conflicts > 0 && conflicts.is_empty() {
        conflicts.push(PlanConflict {
            path: rel_path.to_string(),
            reason: format!("unresolved three-way merge conflicts ({})", merge.conflicts),
        });
    }

    let expected_source_revision = ContentRevision::of_bytes(base.as_bytes());
    let expected_target_revision = ContentRevision::of_bytes(merge.merged_text.as_bytes());
    let net_byte_delta = merge.merged_text.len() as i64 - base.len() as i64;

    let patch_text = if merge.merged_text == base {
        String::new()
    } else {
        build_unified_patch_from_merge(rel_path, base, &merge)
    };
    let patch_bytes_digest = ContentRevision::of_bytes(patch_text.as_bytes());

    if !patch_text.is_empty() && conflicts.is_empty() {
        match preview_unified_patch(base, &patch_text, PatchPreviewPolicy::default()) {
            Ok(previews) => {
                if let Some(preview) = previews.first() {
                    if !preview.can_commit {
                        conflicts.push(PlanConflict {
                            path: rel_path.to_string(),
                            reason: format!(
                                "patch preview is not commit-ready (moved: {:?}, rejected: {:?})",
                                preview.moved_indices, preview.rejected_indices
                            ),
                        });
                    }
                } else {
                    conflicts.push(PlanConflict {
                        path: rel_path.to_string(),
                        reason: "patch preview produced no file previews".to_string(),
                    });
                }
            }
            Err(error) => {
                conflicts.push(PlanConflict {
                    path: rel_path.to_string(),
                    reason: format!("patch preview failed: {error}"),
                });
            }
        }
    }

    let target = PlanTargetEntry {
        rel_path: rel_path.to_string(),
        expected_source_revision,
        expected_target_revision,
        patch_bytes_digest,
        net_byte_delta,
    };

    build_change_plan(
        plan_id,
        target_scope,
        rule_version,
        rule_digest,
        vec![target],
        conflicts,
        expires_at_epoch_secs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_merge_preview_builds_approvable_and_validatable_change_plan() {
        let base = "A\nB\nC\n";
        let left = "X\nB\nC\n";
        let right = "A\nB\nZ\n";
        let rule_digest = ContentRevision::of_bytes(b"merge-plan-rule-v1");

        let plan = build_change_plan_from_merge_preview(
            "plan-clean-merge",
            "docs/notes.txt",
            "scope-merge",
            "1",
            rule_digest.clone(),
            base,
            left,
            right,
            MergeStrategy::ChangedLinesOnly,
            4_000_000_000,
        );

        assert!(plan.conflicts.is_empty(), "clean merge has no conflicts");
        assert_eq!(plan.targets.len(), 1);
        assert_eq!(plan.targets[0].rel_path, "docs/notes.txt");
        assert_eq!(
            plan.targets[0].expected_source_revision,
            ContentRevision::of_bytes(base.as_bytes())
        );
        assert_eq!(
            plan.targets[0].expected_target_revision,
            ContentRevision::of_bytes(b"X\nB\nZ\n")
        );
        assert_eq!(plan.targets[0].net_byte_delta, 0);

        let approval = issue_host_approval("appr-clean", &plan, "host-signer", 1_000)
            .expect("clean merge plan must be approvable");
        assert_eq!(
            validate_plan_approval(&plan, &approval, "scope-merge", &rule_digest, 2_000),
            Ok(())
        );
    }

    #[test]
    fn conflicting_merge_preview_records_plan_conflicts_and_blocks_approval() {
        let base = "A\nB\nC\n";
        let left = "X\nB\nC\n";
        let right = "Y\nB\nC\n";
        let rule_digest = ContentRevision::of_bytes(b"merge-plan-rule-v1");

        let plan = build_change_plan_from_merge_preview(
            "plan-conflict-merge",
            "docs/notes.txt",
            "scope-merge",
            "1",
            rule_digest.clone(),
            base,
            left,
            right,
            MergeStrategy::ChangedLinesOnly,
            4_000_000_000,
        );

        assert!(
            !plan.conflicts.is_empty(),
            "conflicting merge must record PlanConflict"
        );
        assert_eq!(plan.conflicts[0].path, "docs/notes.txt");
        assert!(plan.conflicts[0].reason.contains("conflict"));
        assert_eq!(
            issue_host_approval("appr-conflict", &plan, "host-signer", 1_000),
            Err(ApprovalBindingError::HasUnresolvedConflicts)
        );
        let dummy_approval = PlanApproval {
            approval_id: "appr-forged".to_string(),
            bound_plan_id: plan.plan_id.clone(),
            bound_plan_digest: plan.plan_digest.clone(),
            bound_scope: plan.target_scope.clone(),
            bound_rule_digest: rule_digest.clone(),
            issued_at_epoch_secs: 1_000,
            expires_at_epoch_secs: 4_000_000_000,
            revoked: false,
            host_signer: "host-signer".to_string(),
        };
        assert_eq!(
            validate_plan_approval(&plan, &dummy_approval, "scope-merge", &rule_digest, 2_000),
            Err(ApprovalBindingError::HasUnresolvedConflicts)
        );
    }

    fn digest_fixture(conflicts: Vec<PlanConflict>) -> (ChangePlan, ContentRevision) {
        let rule_digest = ContentRevision::of_bytes(b"digest-coverage-rule");
        let plan = build_change_plan(
            "plan-digest-coverage",
            "scope-digest",
            "1",
            rule_digest.clone(),
            vec![PlanTargetEntry {
                rel_path: "docs/notes.txt".to_string(),
                expected_source_revision: ContentRevision::of_bytes(b"base"),
                expected_target_revision: ContentRevision::of_bytes(b"merged"),
                patch_bytes_digest: ContentRevision::of_bytes(b"patch"),
                net_byte_delta: 2,
            }],
            conflicts,
            4_000_000_000,
        );
        (plan, rule_digest)
    }

    #[test]
    fn sealed_plan_digest_covers_conflicts_expiry_and_revocation() {
        let (plan, rule_digest) = digest_fixture(Vec::new());
        let approval = issue_host_approval("appr-digest", &plan, "host-signer", 1_000)
            .expect("clean plan is approvable");
        assert_eq!(plan.plan_digest, recompute_plan_digest(&plan));
        assert_eq!(
            validate_plan_approval(&plan, &approval, "scope-digest", &rule_digest, 2_000),
            Ok(())
        );

        // Tampering with the expiry window changes the recomputed digest and
        // fails validation with PlanDigestMismatch (not merely expiry).
        let mut expiry_tampered = plan.clone();
        expiry_tampered.expires_at_epoch_secs = plan.expires_at_epoch_secs + 1_000;
        assert_ne!(
            recompute_plan_digest(&expiry_tampered),
            plan.plan_digest,
            "expiry window must be covered by the plan digest"
        );
        assert_eq!(
            validate_plan_approval(
                &expiry_tampered,
                &approval,
                "scope-digest",
                &rule_digest,
                2_000
            ),
            Err(ApprovalBindingError::PlanDigestMismatch)
        );

        // Tampering with the revocation flag changes the recomputed digest
        // and is rejected as a revoked plan.
        let mut revocation_tampered = plan.clone();
        revocation_tampered.revoked = true;
        assert_ne!(
            recompute_plan_digest(&revocation_tampered),
            plan.plan_digest,
            "revocation flag must be covered by the plan digest"
        );
        assert_eq!(
            validate_plan_approval(
                &revocation_tampered,
                &approval,
                "scope-digest",
                &rule_digest,
                2_000
            ),
            Err(ApprovalBindingError::PlanRevoked)
        );

        // Adding a conflict to a sealed plan changes the recomputed digest.
        let mut conflict_tampered = plan.clone();
        conflict_tampered.conflicts.push(PlanConflict {
            path: "docs/notes.txt".to_string(),
            reason: "injected conflict".to_string(),
        });
        assert_ne!(
            recompute_plan_digest(&conflict_tampered),
            plan.plan_digest,
            "conflicts must be covered by the plan digest"
        );
        assert_eq!(
            validate_plan_approval(
                &conflict_tampered,
                &approval,
                "scope-digest",
                &rule_digest,
                2_000
            ),
            Err(ApprovalBindingError::HasUnresolvedConflicts)
        );

        // Clearing conflicts from a conflicting plan changes the digest too,
        // so a forged approval bound to the old digest cannot be reused.
        let (conflicting_plan, _) = digest_fixture(vec![PlanConflict {
            path: "docs/notes.txt".to_string(),
            reason: "real conflict".to_string(),
        }]);
        let mut cleared = conflicting_plan.clone();
        cleared.conflicts.clear();
        assert_ne!(
            recompute_plan_digest(&cleared),
            conflicting_plan.plan_digest,
            "removing conflicts must change the plan digest"
        );
        let forged_approval = PlanApproval {
            approval_id: "appr-forged-cleared".to_string(),
            bound_plan_id: cleared.plan_id.clone(),
            bound_plan_digest: conflicting_plan.plan_digest.clone(),
            bound_scope: cleared.target_scope.clone(),
            bound_rule_digest: cleared.rule_digest.clone(),
            issued_at_epoch_secs: 1_000,
            expires_at_epoch_secs: cleared.expires_at_epoch_secs,
            revoked: false,
            host_signer: "host-signer".to_string(),
        };
        assert_eq!(
            validate_plan_approval(
                &cleared,
                &forged_approval,
                "scope-digest",
                &rule_digest,
                2_000
            ),
            Err(ApprovalBindingError::PlanDigestMismatch)
        );
    }
}
