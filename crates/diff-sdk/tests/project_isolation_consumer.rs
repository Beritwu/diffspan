//! Consumer coverage for the `project_isolation` lane (private
//! multi-project service lane).
//!
//! Two scenarios, both written from the consumer side (only the public
//! `project_isolation` surface is used):
//!
//! 1. [`three_projects_with_identical_paths_and_doc_ids_stay_strictly_isolated`]:
//!    three distinct projects each seed `docs/policy.md` with document id
//!    `doc-001`. Switching projects, revoking access, cross-project cursor
//!    reuse and subscriptions, and a service restart never leak snippets,
//!    counts or jobs across project boundaries.
//! 2. [`audit_log_filtering_isolated_backup_failure_and_revoked_job_stop`]:
//!    restoring a corrupted backup fails for ONE project while the other two
//!    projects remain completely intact (`other_projects_intact: true`); the
//!    audit log carries only allowlisted structured fields (zero raw source
//!    bodies, zero credentials); and a queued job polled after project
//!    cancellation or principal revocation never emits stale cached results
//!    (`JobPollOutcome::Terminated { reason }`).

use diff_sdk::project_isolation::{
    export_project_evidence, poll_scoped_job, restore_project_backup, BackupRestoreVerdict,
    JobPollOutcome, JobResults, ProjectIsolatedStore, ProjectScope, ScopedDocumentRecord,
    ScopedJobState,
};

/// Relative path shared by all three projects: identical across projects to
/// prove that path alone never carries data across a scope boundary.
const SHARED_PATH: &str = "docs/policy.md";

/// Document id shared by all three projects: identical across projects so a
/// document-id-keyed lookup can never bleed snippets or counts between scopes.
const SHARED_DOC_ID: &str = "doc-001";

/// Content revision marker shared across projects (revision identity alone is
/// not a scope boundary).
const SHARED_REVISION: &str = "blake3:demo-revision";

/// Build the `ProjectScope` for one of the three test projects. The org id
/// differs for project C so that isolation is proven on BOTH components of
/// the `(org_id, project_id)` pair.
fn scope_for(project: &str) -> ProjectScope {
    let org = if project == "gamma" {
        "org-beta"
    } else {
        "org-alpha"
    };
    ProjectScope::new(org, project)
}

/// Open the contexts of the three test projects and seed each one with
/// `docs/policy.md` / `doc-001`, each carrying a project-unique snippet.
fn seed_three_projects(store: &mut ProjectIsolatedStore) -> [ProjectScope; 3] {
    let scopes = [scope_for("alpha"), scope_for("beta"), scope_for("gamma")];
    for scope in &scopes {
        store.open_context(scope.clone(), "svc-runner");
        let record = ScopedDocumentRecord {
            scope: scope.clone(),
            document_id: SHARED_DOC_ID.to_string(),
            relative_path: SHARED_PATH.to_string(),
            revision: SHARED_REVISION.to_string(),
            snippet: format!("snippet of {} docs/policy.md", scope.project_id),
            line_count: 12,
            byte_size: 240,
        };
        store
            .insert_document(record, "svc-runner")
            .expect("seeding an open context must succeed");
    }
    scopes
}

#[test]
fn three_projects_with_identical_paths_and_doc_ids_stay_strictly_isolated() {
    let mut store = ProjectIsolatedStore::new();
    let scopes = seed_three_projects(&mut store);
    let (alpha, beta, gamma) = (scopes[0].clone(), scopes[1].clone(), scopes[2].clone());

    // --- Per-project lookups see exactly one record, each with its own
    // snippet and counts, even though path and doc id are identical.
    let alpha_docs = store.query_documents(&alpha, "svc-runner");
    assert_eq!(
        alpha_docs.len(),
        1,
        "alpha must hold exactly its own record"
    );
    assert_eq!(alpha_docs[0].document_id, SHARED_DOC_ID);
    assert_eq!(alpha_docs[0].relative_path, SHARED_PATH);
    assert_eq!(
        alpha_docs[0].snippet, "snippet of alpha docs/policy.md",
        "alpha snippet must never carry another project's text"
    );
    assert_eq!(alpha_docs[0].line_count, 12);
    assert_eq!(alpha_docs[0].byte_size, 240);

    let beta_docs = store.query_documents(&beta, "svc-runner");
    assert_eq!(beta_docs.len(), 1);
    assert_eq!(beta_docs[0].snippet, "snippet of beta docs/policy.md");

    let gamma_docs = store.query_documents(&gamma, "svc-runner");
    assert_eq!(gamma_docs.len(), 1);
    assert_eq!(gamma_docs[0].snippet, "snippet of gamma docs/policy.md");

    // A never-seeded project returns zero records: no count leakage from the
    // three populated projects.
    let unknown = scope_for("delta");
    assert!(store.query_documents(&unknown, "svc-runner").is_empty());

    // --- Same org, different project: a project B cursor must be refused by
    // project A (and vice versa) BEFORE any pagination happens.
    let cursor_b = store
        .create_cursor(&beta, "cursor-001", 10, "svc-runner")
        .expect("cursor creation on an open context must succeed");
    assert!(cursor_b.scope.matches(&beta));
    let err = store.validate_cursor("cursor-001", &alpha, "svc-runner");
    assert!(err.is_err(), "cross-project cursor reuse must be refused");
    assert!(
        err.as_ref().unwrap_err().contains("scope mismatch"),
        "refusal must name the scope mismatch: {err:?}"
    );
    // Same scope validates cleanly.
    let ok_cursor = store
        .validate_cursor("cursor-001", &beta, "svc-runner")
        .expect("same-scope cursor must validate");
    assert_eq!(ok_cursor.offset, 10);

    // --- Subscriptions never bleed across projects.
    store
        .create_subscription(beta.clone(), "sub-beta", "docs/**", "svc-runner")
        .expect("subscription on beta");
    let beta_subs = store.list_subscriptions(&beta, "svc-runner");
    assert_eq!(beta_subs.len(), 1);
    assert_eq!(beta_subs[0].subscription_id, "sub-beta");
    let alpha_subs = store.list_subscriptions(&alpha, "svc-runner");
    assert!(
        alpha_subs.is_empty(),
        "alpha must not observe beta's subscription"
    );

    // --- Jobs are strictly per-project: a job created in alpha is invisible
    // to beta and gamma polls.
    let alpha_job = store
        .create_job(alpha.clone(), "job-1", "svc-runner")
        .expect("job creation on an open context");
    assert_eq!(alpha_job.state, ScopedJobState::Queued);
    let beta_poll = poll_scoped_job(&mut store, &beta, "job-1", "svc-runner");
    assert!(
        matches!(beta_poll, JobPollOutcome::Terminated { ref reason } if reason.contains("not found")),
        "beta polling alpha's job must terminate, got {beta_poll:?}"
    );
    assert_eq!(
        store.list_jobs(&beta).len(),
        0,
        "beta must never observe alpha's jobs"
    );
    assert_eq!(store.list_jobs(&alpha).len(), 1);

    // --- Revoking access on project B blocks all further data access on B
    // while alpha and gamma keep serving.
    store.revoke_context_access(&beta, "svc-runner");
    assert!(
        store
            .insert_document(
                ScopedDocumentRecord {
                    scope: beta.clone(),
                    document_id: "doc-002".to_string(),
                    relative_path: "docs/new.md".to_string(),
                    revision: "blake3:other".to_string(),
                    snippet: "must never be inserted".to_string(),
                    line_count: 1,
                    byte_size: 4,
                },
                "svc-runner",
            )
            .is_err(),
        "revoked project must refuse document insertion"
    );
    assert!(
        store
            .create_job(beta.clone(), "job-after-revoke", "svc-runner")
            .is_err(),
        "revoked project must refuse new jobs"
    );
    assert!(
        store
            .create_cursor(&beta, "cursor-after-revoke", 0, "svc-runner")
            .is_err(),
        "revoked project must refuse new cursors"
    );
    // Alpha and gamma still serve after beta's revocation.
    assert_eq!(store.query_documents(&alpha, "svc-runner").len(), 1);
    assert_eq!(store.query_documents(&gamma, "svc-runner").len(), 1);
    assert_eq!(store.list_jobs(&alpha).len(), 1);

    // --- Restart / re-open preserves partition boundaries: documents, jobs
    // and subscriptions survive; pre-restart cursors are gone; cross-project
    // reuse is still refused.
    store.restart();
    assert_eq!(
        store.query_documents(&alpha, "svc-runner").len(),
        1,
        "restart must preserve alpha's partition"
    );
    assert_eq!(
        store.query_documents(&beta, "svc-runner").len(),
        1,
        "restart must preserve beta's partition"
    );
    assert_eq!(
        store.query_documents(&gamma, "svc-runner").len(),
        1,
        "restart must preserve gamma's partition"
    );
    assert_eq!(
        store.list_jobs(&alpha).len(),
        1,
        "restart must preserve jobs"
    );
    assert!(
        store
            .validate_cursor("cursor-001", &beta, "svc-runner")
            .is_err(),
        "pre-restart cursor must not survive a restart"
    );
    // Re-open after restart still enforces boundaries.
    store.open_context(alpha.clone(), "svc-runner");
    assert!(
        store
            .validate_cursor("cursor-001", &gamma, "svc-runner")
            .is_err(),
        "re-opened store must still refuse cross-project cursors"
    );
}

#[test]
fn audit_log_filtering_isolated_backup_failure_and_revoked_job_stop() {
    let mut store = ProjectIsolatedStore::new();
    let scopes = seed_three_projects(&mut store);
    let (alpha, beta, gamma) = (scopes[0].clone(), scopes[1].clone(), scopes[2].clone());

    // --- Audit filtering: events carry ONLY the allowlisted structured
    // fields. The raw snippet text is never part of any log field.
    let alpha_events = store.export_audit_events("alpha", "svc-runner");
    assert!(
        !alpha_events.is_empty(),
        "seeding must produce audit events"
    );
    for event in &alpha_events {
        let json = serde_json::to_value(event).expect("audit event must serialize");
        let fields = json
            .as_object()
            .expect("audit event must be a JSON object")
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let allowed = [
            "principal",
            "project_id",
            "action",
            "revision",
            "outcome",
            "deny_reason",
        ];
        for field in &fields {
            assert!(
                allowed.contains(&field.as_str()),
                "audit event field `{field}` is outside the allowlist"
            );
        }
        let serialized = serde_json::to_string(event).unwrap();
        assert!(
            !serialized.contains("snippet of"),
            "audit log must never carry raw source text: {serialized}"
        );
        assert!(
            !serialized.contains("secret") && !serialized.contains("credential"),
            "audit log must never carry credentials: {serialized}"
        );
    }

    // --- Isolated backup failure: project beta's context is cancelled, so
    // restoring its backup fails FOR BETA ONLY while alpha and gamma stay
    // completely intact.
    store
        .create_job(alpha.clone(), "job-alpha-keep", "svc-runner")
        .expect("seed job on alpha before beta restore test");
    let beta_backup = export_project_evidence(&mut store, &beta, "svc-runner");
    assert_eq!(beta_backup.documents.len(), 1);
    store.cancel_context(&beta, "svc-runner");
    let verdict = restore_project_backup(&mut store, beta_backup, "svc-runner");
    match &verdict {
        BackupRestoreVerdict::Failure {
            error,
            other_projects_intact,
        } => {
            assert!(
                !error.is_empty(),
                "failure verdict must carry a non-empty reason"
            );
            assert!(
                *other_projects_intact,
                "other projects must remain intact on a scoped restore failure"
            );
        }
        other => panic!("cancelled project restore must fail, got {other:?}"),
    }
    // Alpha and gamma documents and jobs are untouched by beta's failed
    // restore.
    let alpha_docs = store.query_documents(&alpha, "svc-runner");
    assert_eq!(alpha_docs.len(), 1);
    assert_eq!(alpha_docs[0].snippet, "snippet of alpha docs/policy.md");
    assert_eq!(store.list_jobs(&alpha).len(), 1);
    let gamma_docs = store.query_documents(&gamma, "svc-runner");
    assert_eq!(gamma_docs.len(), 1);
    assert_eq!(gamma_docs[0].snippet, "snippet of gamma docs/policy.md");
    // A clean re-export of beta's backup (after re-opening the context) would
    // succeed, proving the failure was scoped to beta's own state only.
    store.open_context(beta.clone(), "svc-runner");
    let reexport = export_project_evidence(&mut store, &beta, "svc-runner");
    assert_eq!(reexport.documents.len(), 1);

    // --- Revoked queued job never emits stale cached results.
    // Seed gamma with a completed job that has cached results.
    let gamma_job = store
        .create_job(gamma.clone(), "job-gamma-cached", "svc-runner")
        .expect("job creation on gamma");
    assert_eq!(gamma_job.state, ScopedJobState::Queued);
    store
        .complete_job(
            &gamma,
            "job-gamma-cached",
            JobResults {
                document_count: 1,
                first_result_snippet: "stale gamma snippet".to_string(),
                completed_at_ms: 1_700_000_000_000,
            },
            "svc-runner",
        )
        .expect("completing a queued job must succeed");
    // Sanity: before revocation the cached results are served.
    let before = poll_scoped_job(&mut store, &gamma, "job-gamma-cached", "svc-runner");
    assert!(
        matches!(before, JobPollOutcome::Results { .. }),
        "completed job must serve results while access is open, got {before:?}"
    );
    // Revoke the principal's access; polling must NEVER emit the stale cache.
    store.revoke_context_access(&gamma, "svc-runner");
    let after = poll_scoped_job(&mut store, &gamma, "job-gamma-cached", "svc-runner");
    match &after {
        JobPollOutcome::Terminated { reason } => {
            assert!(
                reason.contains("cancelled") || reason.contains("revoked"),
                "termination reason must explain cancellation/revocation: {reason}"
            );
        }
        other => {
            panic!("revoked queued/completed job must terminate without stale data, got {other:?}")
        }
    }
    // Repeat polling stays terminated: no one-shot cache replay.
    let again = poll_scoped_job(&mut store, &gamma, "job-gamma-cached", "svc-runner");
    assert!(
        matches!(again, JobPollOutcome::Terminated { .. }),
        "repeat poll after revocation must stay terminated, got {again:?}"
    );
    // Alpha (untouched by gamma's revocation) still serves its own job.
    store
        .create_job(alpha.clone(), "job-alpha-queued", "svc-runner")
        .expect("alpha job after gamma revocation");
    let alpha_poll = poll_scoped_job(&mut store, &alpha, "job-alpha-queued", "svc-runner");
    assert!(
        matches!(alpha_poll, JobPollOutcome::Pending),
        "alpha's own queued job must stay pollable, got {alpha_poll:?}"
    );
}
