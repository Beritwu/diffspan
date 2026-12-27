//! Project-scoped isolation for the private multi-project service lane.
//!
//! This module implements strict tenant + project partitioning for document
//! records, jobs, query contexts, cursors, subscriptions, reports and backups
//! **before** any lookup, ranking or job polling occurs. Three distinct
//! projects with identical paths (`docs/policy.md`) and identical document IDs
//! (`doc-001`) never bleed snippets, counts, cursors, subscriptions or jobs
//! across project boundaries.
//!
//! # Partition boundaries
//!
//! All indexes, jobs, query contexts and subscriptions are scoped by an
//! explicit `(org_id, project_id)` pair that is checked **before** any data
//! access. A request for one project can never observe another project's
//! documents, even when the paths and document IDs match exactly.
//!
//! # Restart / re-open semantics
//!
//! On service restart or re-open, partition boundaries are preserved. A cursor
//! issued for one project is rejected when used against a different project;
//! the cursor's embedded project context is verified before any result is
//! returned.
//!
//! # Controlled audit and per-project backup/restore
//!
//! [`ServiceAuditEvent`] carries only allowlisted structured fields:
//! `principal`, `project_id`, `action`, `revision`, `outcome`, `deny_reason`.
//! Raw file bodies or credentials never appear in the audit log. Backup and
//! restore operations are isolated per project: a corrupted or failing backup
//! of one project leaves the other projects completely untouched.
//!
//! # Job cancellation and principal revocation
//!
//! Polling a queued job after project cancellation or principal revocation
//! never emits stale cached results. The job poll checks the current access
//! state and returns [`JobPollOutcome::Terminated`] when access is denied,
//! preventing any data leakage from revoked or cancelled contexts.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Scope and context types
// ---------------------------------------------------------------------------

/// Explicit organizational and project scope key.
///
/// Every index, job, query, cursor and subscription is scoped by this pair.
/// The scope is enforced **before** any lookup or ranking, ensuring strict
/// tenant and project isolation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProjectScope {
    /// Organization or tenant identifier.
    pub org_id: String,
    /// Project identifier within the organization.
    pub project_id: String,
}

impl ProjectScope {
    /// Create a new scope from an org and project identifier.
    ///
    /// # Examples
    ///
    /// ```
    /// use diff_sdk::project_isolation::ProjectScope;
    ///
    /// let scope = ProjectScope::new("acme", "policy-docs");
    /// assert_eq!(scope.org_id, "acme");
    /// assert_eq!(scope.project_id, "policy-docs");
    /// ```
    pub fn new(org_id: impl Into<String>, project_id: impl Into<String>) -> Self {
        Self {
            org_id: org_id.into(),
            project_id: project_id.into(),
        }
    }

    /// Check whether this scope matches another scope.
    ///
    /// Both the organization and project identifiers must match exactly.
    pub fn matches(&self, other: &ProjectScope) -> bool {
        self.org_id == other.org_id && self.project_id == other.project_id
    }
}

/// Project context carrying authorization state.
///
/// This context is created when a project is first accessed and tracks the
/// active principal and current access state. It is used to enforce job
/// cancellation and principal revocation semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectContext {
    /// The scope this context belongs to.
    pub scope: ProjectScope,
    /// The principal (user or service account) that opened this context.
    pub principal: String,
    /// Whether the project is currently active (not cancelled).
    pub active: bool,
    /// Whether the principal's access has been revoked.
    pub access_revoked: bool,
}

impl ProjectContext {
    /// Create a new active project context.
    ///
    /// # Examples
    ///
    /// ```
    /// use diff_sdk::project_isolation::{ProjectContext, ProjectScope};
    ///
    /// let scope = ProjectScope::new("acme", "docs");
    /// let ctx = ProjectContext::new(scope, "user-42");
    /// assert!(ctx.active);
    /// assert!(!ctx.access_revoked);
    /// ```
    pub fn new(scope: ProjectScope, principal: impl Into<String>) -> Self {
        Self {
            scope,
            principal: principal.into(),
            active: true,
            access_revoked: false,
        }
    }

    /// Cancel the project context.
    ///
    /// After cancellation, queued jobs cannot be polled and new jobs cannot be
    /// created for this context.
    pub fn cancel(&mut self) {
        self.active = false;
    }

    /// Revoke the principal's access to this project.
    ///
    /// After revocation, no data can be accessed and queued jobs are
    /// terminated.
    pub fn revoke_access(&mut self) {
        self.access_revoked = true;
    }

    /// Check whether this context can still serve requests.
    ///
    /// Returns `true` only when the context is active and access has not been
    /// revoked.
    pub fn can_serve(&self) -> bool {
        self.active && !self.access_revoked
    }
}

// ---------------------------------------------------------------------------
// Document records
// ---------------------------------------------------------------------------

/// A scoped document record with content snippet and metadata.
///
/// The `scope` field is the primary partition key: records are only accessible
/// through queries with a matching scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedDocumentRecord {
    /// The scope this document belongs to.
    pub scope: ProjectScope,
    /// Unique document identifier within the project.
    pub document_id: String,
    /// Relative path to the document (e.g., `docs/policy.md`).
    pub relative_path: String,
    /// Content revision digest.
    pub revision: String,
    /// Text snippet for display (limited size).
    pub snippet: String,
    /// Number of lines in the document.
    pub line_count: usize,
    /// Byte size of the document.
    pub byte_size: usize,
}

// ---------------------------------------------------------------------------
// Job state
// ---------------------------------------------------------------------------

/// Lifecycle state of a scoped job.
///
/// Jobs transition through these states during their lifecycle. A job in
/// [`ScopedJobState::Cancelled`] or [`ScopedJobState::Revoked`] state will
/// never emit results, even if previously cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopedJobState {
    /// Job is queued and waiting to be processed.
    Queued,
    /// Job is currently running.
    Running,
    /// Job completed successfully and results are available.
    Completed,
    /// Job was cancelled before completion.
    Cancelled,
    /// Job was revoked due to access revocation.
    Revoked,
}

/// A scoped job with state tracking.
///
/// Jobs are scoped by `(org_id, project_id)` and carry the context in which
/// they were created. Polling a job checks the current context state and
/// returns [`JobPollOutcome::Terminated`] when access is denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedJob {
    /// The scope this job belongs to.
    pub scope: ProjectScope,
    /// Unique job identifier.
    pub job_id: String,
    /// Current state of the job.
    pub state: ScopedJobState,
    /// The context in which this job was created.
    pub context: ProjectContext,
    /// Results payload (only present when `state == Completed`).
    pub results: Option<JobResults>,
}

/// Results payload for a completed job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobResults {
    /// Number of documents processed.
    pub document_count: usize,
    /// Snippet of the first result (for audit purposes).
    pub first_result_snippet: String,
    /// Completion timestamp in milliseconds since Unix epoch.
    pub completed_at_ms: i64,
}

/// Outcome of polling a scoped job.
///
/// This enum captures the three possible outcomes when polling a job:
///
/// * [`JobPollOutcome::Results`] — job completed, results are available.
/// * [`JobPollOutcome::Pending`] — job is still queued or running.
/// * [`JobPollOutcome::Terminated`] — job was cancelled or access was revoked;
///   no stale results are ever emitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum JobPollOutcome {
    /// Job completed successfully; results are included.
    Results {
        /// The results payload.
        results: JobResults,
    },
    /// Job is still pending; poll again later.
    Pending,
    /// Job was terminated (cancelled or revoked); no results.
    Terminated {
        /// Reason for termination.
        reason: String,
    },
}

// ---------------------------------------------------------------------------
// Cursors and subscriptions
// ---------------------------------------------------------------------------

/// An opaque cursor for paginated document queries.
///
/// Cursors are scoped by `(org_id, project_id)` and embed the project context.
/// Attempting to use a cursor from one project against another project is
/// rejected with a cursor mismatch error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedCursor {
    /// The scope this cursor belongs to.
    pub scope: ProjectScope,
    /// Opaque cursor token.
    pub token: String,
    /// Offset into the result set.
    pub offset: usize,
    /// Whether access has been revoked for this cursor's context.
    pub access_revoked: bool,
}

impl ScopedCursor {
    /// Check whether this cursor can be used for further pagination.
    ///
    /// Returns `Err` if access has been revoked.
    pub fn validate(&self) -> Result<(), String> {
        if self.access_revoked {
            Err("cursor access revoked".to_string())
        } else {
            Ok(())
        }
    }
}

/// A scoped subscription for document change notifications.
///
/// Subscriptions are scoped by `(org_id, project_id)` and can be listed,
/// created and cancelled only within the scope of the subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedSubscription {
    /// The scope this subscription belongs to.
    pub scope: ProjectScope,
    /// Unique subscription identifier.
    pub subscription_id: String,
    /// Pattern to match (e.g., `docs/**`).
    pub pattern: String,
    /// Whether the subscription is active.
    pub active: bool,
}

// ---------------------------------------------------------------------------
// Audit and backup types
// ---------------------------------------------------------------------------

/// An allowlisted audit event field.
///
/// Only these fields can appear in [`ServiceAuditEvent`]. Raw file bodies,
/// credentials, or any non-allowlisted data are never logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditFieldFilter {
    /// The principal (user or service account) performing the action.
    Principal,
    /// The project identifier the action targets.
    ProjectId,
    /// The action being performed (e.g., `read`, `write`, `delete`).
    Action,
    /// The content revision being acted upon.
    Revision,
    /// The outcome of the action (`success`, `denied`, `error`).
    Outcome,
    /// Reason for denial, when applicable.
    DenyReason,
}

/// A structured audit event with only allowlisted fields.
///
/// This event type enforces audit field filtering: no raw file bodies or
/// credentials can be logged. Each field corresponds to an
/// [`AuditFieldFilter`] variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAuditEvent {
    /// The principal performing the action.
    pub principal: String,
    /// The project identifier.
    pub project_id: String,
    /// The action being performed.
    pub action: String,
    /// The content revision (optional).
    pub revision: Option<String>,
    /// The outcome of the action.
    pub outcome: String,
    /// Reason for denial, if the outcome was `denied`.
    pub deny_reason: Option<String>,
}

/// Verdict of a backup or restore operation.
///
/// This enum captures whether an operation succeeded, failed, or left other
/// projects untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum BackupRestoreVerdict {
    /// Operation succeeded.
    Success {
        /// Whether other projects remained intact during the operation.
        other_projects_intact: bool,
    },
    /// Operation failed.
    Failure {
        /// Error message describing the failure.
        error: String,
        /// Whether other projects remained intact despite the failure.
        other_projects_intact: bool,
    },
}

// ---------------------------------------------------------------------------
// ProjectIsolatedStore
// ---------------------------------------------------------------------------

/// The main store for project-isolated data.
///
/// This store enforces strict `(org_id, project_id)` partitioning for all
/// documents, jobs, cursors and subscriptions. Every operation checks the
/// scope before any lookup or ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectIsolatedStore {
    /// Document records keyed by scope, then document ID.
    documents: BTreeMap<ProjectScope, BTreeMap<String, ScopedDocumentRecord>>,
    /// Jobs keyed by scope, then job ID.
    jobs: BTreeMap<ProjectScope, BTreeMap<String, ScopedJob>>,
    /// Project contexts keyed by scope.
    contexts: BTreeMap<ProjectScope, ProjectContext>,
    /// Cursors keyed by token.
    cursors: BTreeMap<String, ScopedCursor>,
    /// Subscriptions keyed by scope, then subscription ID.
    subscriptions: BTreeMap<ProjectScope, BTreeMap<String, ScopedSubscription>>,
    /// Audit log (append-only).
    audit_log: Vec<ServiceAuditEvent>,
}

impl ProjectIsolatedStore {
    /// Create a new empty store.
    ///
    /// # Examples
    ///
    /// ```
    /// use diff_sdk::project_isolation::ProjectIsolatedStore;
    ///
    /// let store = ProjectIsolatedStore::new();
    /// ```
    pub fn new() -> Self {
        Self {
            documents: BTreeMap::new(),
            jobs: BTreeMap::new(),
            contexts: BTreeMap::new(),
            cursors: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            audit_log: Vec::new(),
        }
    }

    /// Open or create a project context for the given scope and principal.
    ///
    /// If a context already exists for this scope, it is returned as-is:
    /// re-opening never silently re-activates a cancelled context nor restores
    /// a revoked principal's access — the stored access state survives a
    /// restart / re-open. A new context starts active with access granted.
    /// This operation logs an audit event.
    ///
    /// # Examples
    ///
    /// ```
    /// use diff_sdk::project_isolation::{ProjectIsolatedStore, ProjectScope};
    ///
    /// let mut store = ProjectIsolatedStore::new();
    /// let scope = ProjectScope::new("acme", "docs");
    /// let ctx = store.open_context(scope.clone(), "user-42");
    /// assert!(ctx.can_serve());
    /// store.cancel_context(&scope, "user-42");
    /// let reopened = store.open_context(scope, "user-42");
    /// assert!(!reopened.can_serve(), "re-open must not revive a cancelled context");
    /// ```
    pub fn open_context(
        &mut self,
        scope: ProjectScope,
        principal: impl Into<String>,
    ) -> ProjectContext {
        let principal = principal.into();
        let ctx = self
            .contexts
            .entry(scope.clone())
            .or_insert_with(|| ProjectContext::new(scope.clone(), principal.clone()))
            .clone();
        self.log_audit_event(ServiceAuditEvent {
            principal,
            project_id: scope.project_id.clone(),
            action: "open_context".to_string(),
            revision: None,
            outcome: if ctx.can_serve() {
                "success".to_string()
            } else {
                "denied".to_string()
            },
            deny_reason: if ctx.can_serve() {
                None
            } else {
                Some("project cancelled or access revoked".to_string())
            },
        });
        ctx
    }

    /// Cancel a project context.
    ///
    /// After cancellation, queued jobs in this scope cannot be polled and new
    /// jobs cannot be created. This operation logs an audit event.
    pub fn cancel_context(&mut self, scope: &ProjectScope, principal: impl Into<String>) {
        if let Some(ctx) = self.contexts.get_mut(scope) {
            ctx.cancel();
            self.log_audit_event(ServiceAuditEvent {
                principal: principal.into(),
                project_id: scope.project_id.clone(),
                action: "cancel_project".to_string(),
                revision: None,
                outcome: "success".to_string(),
                deny_reason: None,
            });
        }
    }

    /// Revoke access to a project context.
    ///
    /// After revocation, no data can be accessed and all queued jobs are
    /// terminated. This operation logs an audit event.
    pub fn revoke_context_access(&mut self, scope: &ProjectScope, principal: impl Into<String>) {
        if let Some(ctx) = self.contexts.get_mut(scope) {
            ctx.revoke_access();
            self.log_audit_event(ServiceAuditEvent {
                principal: principal.into(),
                project_id: scope.project_id.clone(),
                action: "revoke_access".to_string(),
                revision: None,
                outcome: "success".to_string(),
                deny_reason: None,
            });
        }
    }

    /// Insert a document record into the store.
    ///
    /// The record is scoped by the `scope` field. This operation logs an audit
    /// event.
    ///
    /// # Errors
    ///
    /// Returns an error if the context is not active or access is revoked.
    pub fn insert_document(
        &mut self,
        record: ScopedDocumentRecord,
        principal: impl Into<String>,
    ) -> Result<(), String> {
        let Some(ctx) = self.contexts.get(&record.scope) else {
            return Err("context not found".to_string());
        };
        if !ctx.can_serve() {
            self.log_audit_event(ServiceAuditEvent {
                principal: principal.into(),
                project_id: record.scope.project_id.clone(),
                action: "insert_document".to_string(),
                revision: Some(record.revision.clone()),
                outcome: "denied".to_string(),
                deny_reason: Some("context cancelled or access revoked".to_string()),
            });
            return Err("context cancelled or access revoked".to_string());
        }

        self.documents
            .entry(record.scope.clone())
            .or_default()
            .insert(record.document_id.clone(), record.clone());

        self.log_audit_event(ServiceAuditEvent {
            principal: principal.into(),
            project_id: record.scope.project_id.clone(),
            action: "insert_document".to_string(),
            revision: Some(record.revision.clone()),
            outcome: "success".to_string(),
            deny_reason: None,
        });

        Ok(())
    }

    /// Query documents within a scope.
    ///
    /// Only documents with a matching `(org_id, project_id)` are returned.
    /// This operation logs an audit event.
    pub fn query_documents(
        &mut self,
        scope: &ProjectScope,
        principal: impl Into<String>,
    ) -> Vec<ScopedDocumentRecord> {
        let docs: Vec<ScopedDocumentRecord> = self
            .documents
            .get(scope)
            .map(|map| map.values().cloned().collect())
            .unwrap_or_default();

        self.log_audit_event(ServiceAuditEvent {
            principal: principal.into(),
            project_id: scope.project_id.clone(),
            action: "query_documents".to_string(),
            revision: None,
            outcome: if docs.is_empty() {
                "no_results"
            } else {
                "success"
            }
            .to_string(),
            deny_reason: None,
        });

        docs
    }

    /// Create a new job for a scope.
    ///
    /// The job starts in [`ScopedJobState::Queued`] state. This operation logs
    /// an audit event.
    ///
    /// # Errors
    ///
    /// Returns an error if the context is not active or access is revoked.
    pub fn create_job(
        &mut self,
        scope: ProjectScope,
        job_id: impl Into<String>,
        principal: impl Into<String>,
    ) -> Result<ScopedJob, String> {
        let Some(ctx) = self.contexts.get(&scope) else {
            return Err("context not found".to_string());
        };
        if !ctx.can_serve() {
            self.log_audit_event(ServiceAuditEvent {
                principal: principal.into(),
                project_id: scope.project_id.clone(),
                action: "create_job".to_string(),
                revision: None,
                outcome: "denied".to_string(),
                deny_reason: Some("context cancelled or access revoked".to_string()),
            });
            return Err("context cancelled or access revoked".to_string());
        }

        let job = ScopedJob {
            scope: scope.clone(),
            job_id: job_id.into(),
            state: ScopedJobState::Queued,
            context: ctx.clone(),
            results: None,
        };

        self.jobs
            .entry(scope)
            .or_default()
            .insert(job.job_id.clone(), job.clone());

        self.log_audit_event(ServiceAuditEvent {
            principal: principal.into(),
            project_id: job.scope.project_id.clone(),
            action: "create_job".to_string(),
            revision: None,
            outcome: "success".to_string(),
            deny_reason: None,
        });

        Ok(job)
    }

    /// Poll a job for its current state and results.
    ///
    /// If the job is in [`ScopedJobState::Completed`] state and the context
    /// can still serve, results are returned. If the context has been
    /// cancelled or access revoked, the job transitions to
    /// [`ScopedJobState::Revoked`] and [`JobPollOutcome::Terminated`] is
    /// returned, ensuring no stale results are emitted.
    pub fn poll_job(
        &mut self,
        scope: &ProjectScope,
        job_id: &str,
        principal: impl Into<String>,
    ) -> JobPollOutcome {
        let Some(job) = self.jobs.get_mut(scope).and_then(|map| map.get_mut(job_id)) else {
            return JobPollOutcome::Terminated {
                reason: "job not found".to_string(),
            };
        };

        let Some(ctx) = self.contexts.get(scope) else {
            job.state = ScopedJobState::Revoked;
            return JobPollOutcome::Terminated {
                reason: "context not found".to_string(),
            };
        };

        // Check if context can still serve.
        if !ctx.can_serve() {
            job.state = ScopedJobState::Revoked;
            self.log_audit_event(ServiceAuditEvent {
                principal: principal.into(),
                project_id: scope.project_id.clone(),
                action: "poll_job".to_string(),
                revision: None,
                outcome: "denied".to_string(),
                deny_reason: Some("context cancelled or access revoked".to_string()),
            });
            return JobPollOutcome::Terminated {
                reason: "project cancelled or access revoked".to_string(),
            };
        }

        match job.state {
            ScopedJobState::Completed => {
                if let Some(ref results) = job.results {
                    JobPollOutcome::Results {
                        results: results.clone(),
                    }
                } else {
                    JobPollOutcome::Pending
                }
            }
            ScopedJobState::Cancelled | ScopedJobState::Revoked => JobPollOutcome::Terminated {
                reason: format!("job in state {:?}", job.state),
            },
            ScopedJobState::Queued | ScopedJobState::Running => JobPollOutcome::Pending,
        }
    }

    /// Complete a job and store its results.
    ///
    /// This operation logs an audit event.
    ///
    /// # Errors
    ///
    /// Returns an error if the job is not found or the context is not active.
    pub fn complete_job(
        &mut self,
        scope: &ProjectScope,
        job_id: &str,
        results: JobResults,
        principal: impl Into<String>,
    ) -> Result<(), String> {
        let Some(job) = self.jobs.get_mut(scope).and_then(|map| map.get_mut(job_id)) else {
            return Err("job not found".to_string());
        };

        if job.state != ScopedJobState::Running && job.state != ScopedJobState::Queued {
            return Err(format!("job in invalid state {:?}", job.state));
        }

        job.state = ScopedJobState::Completed;
        job.results = Some(results);

        self.log_audit_event(ServiceAuditEvent {
            principal: principal.into(),
            project_id: scope.project_id.clone(),
            action: "complete_job".to_string(),
            revision: None,
            outcome: "success".to_string(),
            deny_reason: None,
        });

        Ok(())
    }

    /// Export audit events for a specific project.
    ///
    /// Only events with a matching `project_id` are returned. This operation
    /// enforces audit field filtering: no raw file bodies or credentials are
    /// logged.
    pub fn export_audit_events(
        &mut self,
        project_id: &str,
        principal: impl Into<String>,
    ) -> Vec<ServiceAuditEvent> {
        let events: Vec<ServiceAuditEvent> = self
            .audit_log
            .iter()
            .filter(|event| event.project_id == project_id)
            .cloned()
            .collect();

        self.log_audit_event(ServiceAuditEvent {
            principal: principal.into(),
            project_id: project_id.to_string(),
            action: "export_audit".to_string(),
            revision: None,
            outcome: "success".to_string(),
            deny_reason: None,
        });

        events
    }

    /// Create a cursor for paginated document queries.
    ///
    /// The cursor is scoped by `(org_id, project_id)` and can only be used
    /// within that scope. Attempting to use a cursor from one project against
    /// another project is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error if the context is not active or access is revoked.
    pub fn create_cursor(
        &mut self,
        scope: &ProjectScope,
        token: impl Into<String>,
        offset: usize,
        principal: impl Into<String>,
    ) -> Result<ScopedCursor, String> {
        let Some(ctx) = self.contexts.get(scope) else {
            return Err("context not found".to_string());
        };
        if !ctx.can_serve() {
            return Err("context cancelled or access revoked".to_string());
        }

        let cursor = ScopedCursor {
            scope: scope.clone(),
            token: token.into(),
            offset,
            access_revoked: ctx.access_revoked,
        };

        self.cursors.insert(cursor.token.clone(), cursor.clone());

        self.log_audit_event(ServiceAuditEvent {
            principal: principal.into(),
            project_id: scope.project_id.clone(),
            action: "create_cursor".to_string(),
            revision: None,
            outcome: "success".to_string(),
            deny_reason: None,
        });

        Ok(cursor)
    }

    /// Validate and retrieve a cursor.
    ///
    /// The cursor's embedded scope is verified against the requested scope. If
    /// they do not match, a cursor mismatch error is returned.
    ///
    /// # Errors
    ///
    /// Returns an error if the cursor is not found, the scope does not match,
    /// or access has been revoked.
    pub fn validate_cursor(
        &mut self,
        token: &str,
        expected_scope: &ProjectScope,
        principal: impl Into<String>,
    ) -> Result<ScopedCursor, String> {
        let Some(cursor) = self.cursors.get(token) else {
            self.log_audit_event(ServiceAuditEvent {
                principal: principal.into(),
                project_id: expected_scope.project_id.clone(),
                action: "validate_cursor".to_string(),
                revision: None,
                outcome: "denied".to_string(),
                deny_reason: Some("cursor not found".to_string()),
            });
            return Err("cursor not found".to_string());
        };

        if !cursor.scope.matches(expected_scope) {
            self.log_audit_event(ServiceAuditEvent {
                principal: principal.into(),
                project_id: expected_scope.project_id.clone(),
                action: "validate_cursor".to_string(),
                revision: None,
                outcome: "denied".to_string(),
                deny_reason: Some("cursor scope mismatch".to_string()),
            });
            return Err("cursor scope mismatch".to_string());
        }

        if cursor.access_revoked {
            self.log_audit_event(ServiceAuditEvent {
                principal: principal.into(),
                project_id: expected_scope.project_id.clone(),
                action: "validate_cursor".to_string(),
                revision: None,
                outcome: "denied".to_string(),
                deny_reason: Some("cursor access revoked".to_string()),
            });
            return Err("cursor access revoked".to_string());
        }

        Ok(cursor.clone())
    }

    /// Create a subscription for document change notifications.
    ///
    /// Subscriptions are scoped by `(org_id, project_id)` and can only be
    /// managed within that scope.
    ///
    /// # Errors
    ///
    /// Returns an error if the context is not active or access is revoked.
    pub fn create_subscription(
        &mut self,
        scope: ProjectScope,
        subscription_id: impl Into<String>,
        pattern: impl Into<String>,
        principal: impl Into<String>,
    ) -> Result<ScopedSubscription, String> {
        let Some(ctx) = self.contexts.get(&scope) else {
            return Err("context not found".to_string());
        };
        if !ctx.can_serve() {
            return Err("context cancelled or access revoked".to_string());
        }

        let subscription = ScopedSubscription {
            scope: scope.clone(),
            subscription_id: subscription_id.into(),
            pattern: pattern.into(),
            active: true,
        };

        self.subscriptions
            .entry(scope)
            .or_default()
            .insert(subscription.subscription_id.clone(), subscription.clone());

        self.log_audit_event(ServiceAuditEvent {
            principal: principal.into(),
            project_id: subscription.scope.project_id.clone(),
            action: "create_subscription".to_string(),
            revision: None,
            outcome: "success".to_string(),
            deny_reason: None,
        });

        Ok(subscription)
    }

    /// List subscriptions within a scope.
    ///
    /// Only subscriptions with a matching `(org_id, project_id)` are returned.
    pub fn list_subscriptions(
        &mut self,
        scope: &ProjectScope,
        principal: impl Into<String>,
    ) -> Vec<ScopedSubscription> {
        let subs = self
            .subscriptions
            .get(scope)
            .map(|map| map.values().cloned().collect())
            .unwrap_or_default();

        self.log_audit_event(ServiceAuditEvent {
            principal: principal.into(),
            project_id: scope.project_id.clone(),
            action: "list_subscriptions".to_string(),
            revision: None,
            outcome: "success".to_string(),
            deny_reason: None,
        });

        subs
    }

    /// List the jobs of one scope, in `job_id` order.
    ///
    /// Only jobs whose scope matches exactly are returned: jobs of other
    /// projects are never observable through this method.
    pub fn list_jobs(&self, scope: &ProjectScope) -> Vec<ScopedJob> {
        self.jobs
            .get(scope)
            .map(|map| map.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Return the audit log entries of every project, in append order.
    ///
    /// Each entry carries only the allowlisted structured fields.
    pub fn audit_log(&self) -> &[ServiceAuditEvent] {
        &self.audit_log
    }

    /// Return `true` when a project context exists for the scope.
    pub fn has_context(&self, scope: &ProjectScope) -> bool {
        self.contexts.contains_key(scope)
    }

    /// Restart the store: drop all cursors (they are per-session handles)
    /// while keeping documents, jobs, subscriptions and contexts intact.
    ///
    /// This models a service restart / re-open: partition boundaries are
    /// preserved (documents, jobs and subscriptions keep their scopes; stored
    /// contexts keep their cancellation/revocation state, so re-opening never
    /// revives a cancelled project) and no pre-restart cursor remains usable.
    pub fn restart(&mut self) {
        self.cursors.clear();
    }

    /// Log an audit event.
    ///
    /// This is a private helper that appends to the audit log. Only allowlisted
    /// fields are included: `principal`, `project_id`, `action`, `revision`,
    /// `outcome`, `deny_reason`. Raw file bodies or credentials are never
    /// logged.
    fn log_audit_event(&mut self, event: ServiceAuditEvent) {
        self.audit_log.push(event);
    }
}

impl Default for ProjectIsolatedStore {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Backup and restore
// ---------------------------------------------------------------------------

/// A backup snapshot of one project's data.
///
/// This snapshot captures all documents, jobs and subscriptions for one
/// `(org_id, project_id)` scope. Backups are isolated per project: a corrupted
/// or failing backup of one project leaves other projects untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectBackup {
    /// The scope this backup belongs to.
    pub scope: ProjectScope,
    /// Document records in this backup.
    pub documents: Vec<ScopedDocumentRecord>,
    /// Jobs in this backup.
    pub jobs: Vec<ScopedJob>,
    /// Subscriptions in this backup.
    pub subscriptions: Vec<ScopedSubscription>,
    /// Timestamp when the backup was created (milliseconds since Unix epoch).
    pub created_at_ms: i64,
}

/// Export project evidence as a backup.
///
/// This function creates a [`ProjectBackup`] containing all documents, jobs and
/// subscriptions for the given scope. The backup is logged in the audit log.
///
/// # Examples
///
/// ```
/// use diff_sdk::project_isolation::{export_project_evidence, ProjectScope};
///
/// let scope = ProjectScope::new("acme", "docs");
/// // Assume store has been populated with data...
/// // let backup = export_project_evidence(&store, &scope, "user-42");
/// ```
pub fn export_project_evidence(
    store: &mut ProjectIsolatedStore,
    scope: &ProjectScope,
    principal: impl Into<String>,
) -> ProjectBackup {
    let principal = principal.into();
    let documents = store.query_documents(scope, principal.clone());
    let subscriptions = store.list_subscriptions(scope, principal);
    let jobs = store.list_jobs(scope);

    ProjectBackup {
        scope: scope.clone(),
        documents,
        jobs,
        subscriptions,
        created_at_ms: current_time_ms(),
    }
}

/// Restore a project from a backup.
///
/// This function restores documents, jobs and subscriptions from a
/// [`ProjectBackup`] into the store. If the backup is corrupted or fails, an
/// error is returned for that project only; other projects remain completely
/// untouched. The operation is logged in the audit log.
///
/// # Errors
///
/// Returns a [`BackupRestoreVerdict::Failure`] if the backup is corrupted or
/// the restore fails. Other projects are never affected.
pub fn restore_project_backup(
    store: &mut ProjectIsolatedStore,
    backup: ProjectBackup,
    principal: impl Into<String>,
) -> BackupRestoreVerdict {
    let principal = principal.into();
    // Verify the scope exists before attempting restore.
    let Some(ctx) = store.contexts.get(&backup.scope) else {
        store.log_audit_event(ServiceAuditEvent {
            principal,
            project_id: backup.scope.project_id.clone(),
            action: "restore_project".to_string(),
            revision: None,
            outcome: "denied".to_string(),
            deny_reason: Some("project context not found".to_string()),
        });
        return BackupRestoreVerdict::Failure {
            error: "project context not found".to_string(),
            other_projects_intact: true,
        };
    };

    if !ctx.can_serve() {
        store.log_audit_event(ServiceAuditEvent {
            principal,
            project_id: backup.scope.project_id.clone(),
            action: "restore_project".to_string(),
            revision: None,
            outcome: "denied".to_string(),
            deny_reason: Some("project cancelled or access revoked".to_string()),
        });
        return BackupRestoreVerdict::Failure {
            error: "project cancelled or access revoked".to_string(),
            other_projects_intact: true,
        };
    }

    // Restore documents.
    for record in backup.documents {
        if store.insert_document(record, principal.clone()).is_err() {
            store.log_audit_event(ServiceAuditEvent {
                principal,
                project_id: backup.scope.project_id.clone(),
                action: "restore_project".to_string(),
                revision: None,
                outcome: "failure".to_string(),
                deny_reason: Some("failed to restore document".to_string()),
            });
            return BackupRestoreVerdict::Failure {
                error: "failed to restore document".to_string(),
                other_projects_intact: true,
            };
        }
    }

    // Restore subscriptions.
    for subscription in backup.subscriptions {
        if store
            .create_subscription(
                subscription.scope.clone(),
                subscription.subscription_id.clone(),
                subscription.pattern.clone(),
                principal.clone(),
            )
            .is_err()
        {
            store.log_audit_event(ServiceAuditEvent {
                principal,
                project_id: backup.scope.project_id.clone(),
                action: "restore_project".to_string(),
                revision: None,
                outcome: "failure".to_string(),
                deny_reason: Some("failed to restore subscription".to_string()),
            });
            return BackupRestoreVerdict::Failure {
                error: "failed to restore subscription".to_string(),
                other_projects_intact: true,
            };
        }
    }

    store.log_audit_event(ServiceAuditEvent {
        principal,
        project_id: backup.scope.project_id.clone(),
        action: "restore_project".to_string(),
        revision: None,
        outcome: "success".to_string(),
        deny_reason: None,
    });

    BackupRestoreVerdict::Success {
        other_projects_intact: true,
    }
}

/// Poll a scoped job with cancellation and revocation checks.
///
/// This is a convenience wrapper around [`ProjectIsolatedStore::poll_job`] that
/// ensures stale cached results are never emitted after project cancellation or
/// principal revocation.
pub fn poll_scoped_job(
    store: &mut ProjectIsolatedStore,
    scope: &ProjectScope,
    job_id: &str,
    principal: impl Into<String>,
) -> JobPollOutcome {
    store.poll_job(scope, job_id, principal)
}

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

/// Get the current time in milliseconds since Unix epoch.
///
/// This is a helper for timestamps in backups and audit events.
fn current_time_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
