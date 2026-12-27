//! Dual-context private scope-isolation guard over the shared read-only SDK.
//!
//! Enforces principal identity, session token binding, authorized workspace root
//! confinement, per-context history/job/cursor partitioning, and strict
//! read-only execution before dispatching into [`crate::compare`] or
//! [`crate::job::JobRuntime`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use crate::job::{CancelReceipt, JobConfig, JobOptions, JobRuntime, ReleaseReceipt};
use crate::page::{PageRequest, PageResponse};
use crate::types::{CompareInput, CompareOutcome, CompareResponse, ResponseStatus, SdkRequest};

/// Errors raised when scope, authorization, path confinement, or read-only
/// boundaries are violated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeIsolationError {
    /// Referenced context identifier is not registered.
    UnknownContext(String),
    /// Referenced context has been revoked or deactivated.
    RevokedContext(String),
    /// Caller principal does not match the registered context principal.
    PrincipalMismatch {
        /// Context identifier.
        context_id: String,
    },
    /// Caller session token binding does not match the context token binding.
    InvalidTokenBinding {
        /// Context identifier.
        context_id: String,
    },
    /// Input path escapes the context's authorized workspace roots.
    PathEscapeDenied {
        /// Context identifier.
        context_id: String,
        /// Rejected input path text.
        path: String,
    },
    /// Caller attempted write or mutation escalation on a read-only surface.
    WriteEscalationForbidden {
        /// Context identifier.
        context_id: String,
    },
    /// Caller attempted to use a job handle owned by a different context.
    CrossContextHandleDenied {
        /// Context identifier of the caller.
        context_id: String,
        /// Foreign job identifier.
        job_id: String,
    },
    /// Caller attempted to use a pagination cursor minted for a different context.
    CrossContextCursorDenied {
        /// Context identifier of the caller.
        context_id: String,
    },
    /// Underlying SDK job runtime returned a structured error.
    RuntimeError(String),
}

impl fmt::Display for ScopeIsolationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownContext(id) => write!(f, "unknown authorization context `{id}`"),
            Self::RevokedContext(id) => write!(f, "authorization context `{id}` is revoked"),
            Self::PrincipalMismatch { context_id } => {
                write!(f, "principal mismatch for context `{context_id}`")
            }
            Self::InvalidTokenBinding { context_id } => {
                write!(f, "invalid token binding for context `{context_id}`")
            }
            Self::PathEscapeDenied { context_id, path } => {
                write!(
                    f,
                    "path `{path}` is outside authorized roots for `{context_id}`"
                )
            }
            Self::WriteEscalationForbidden { context_id } => {
                write!(f, "write escalation forbidden for context `{context_id}`")
            }
            Self::CrossContextHandleDenied { context_id, job_id } => {
                write!(
                    f,
                    "job `{job_id}` does not belong to context `{context_id}`"
                )
            }
            Self::CrossContextCursorDenied { context_id } => {
                write!(
                    f,
                    "pagination cursor does not belong to context `{context_id}`"
                )
            }
            Self::RuntimeError(msg) => write!(f, "job runtime error: {msg}"),
        }
    }
}

impl std::error::Error for ScopeIsolationError {}

/// Authorized host execution context with bound principal, token, and workspace roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedHostContext {
    /// Unique identifier for this authorization context.
    pub context_id: String,
    /// Authenticated principal operating within this context.
    pub principal_id: String,
    /// Logical account identifier associated with the context.
    pub account_id: String,
    /// Opaque session token binding secret/fingerprint.
    pub token_binding: String,
    /// Workspace root paths authorized for read-only access.
    pub allowed_roots: Vec<PathBuf>,
    /// Whether this context is currently active (`false` once revoked).
    pub active: bool,
}

impl AuthorizedHostContext {
    /// Create an active [`AuthorizedHostContext`] with no initial roots.
    pub fn new(
        context_id: impl Into<String>,
        principal_id: impl Into<String>,
        account_id: impl Into<String>,
        token_binding: impl Into<String>,
    ) -> Self {
        Self {
            context_id: context_id.into(),
            principal_id: principal_id.into(),
            account_id: account_id.into(),
            token_binding: token_binding.into(),
            allowed_roots: Vec::new(),
            active: true,
        }
    }

    /// Add an authorized workspace root path to this context.
    #[must_use]
    pub fn with_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.allowed_roots.push(root.into());
        self
    }

    /// Verify that `path` resolves strictly inside one of [`Self::allowed_roots`].
    pub fn authorizes_path(&self, path: &Path) -> Result<PathBuf, ScopeIsolationError> {
        let candidate = normalize_for_confinement(path).ok_or_else(|| {
            ScopeIsolationError::PathEscapeDenied {
                context_id: self.context_id.clone(),
                path: path.to_string_lossy().into_owned(),
            }
        })?;
        for root in &self.allowed_roots {
            if let Some(norm_root) = normalize_for_confinement(root) {
                if candidate.starts_with(&norm_root) {
                    return Ok(candidate);
                }
            }
        }
        Err(ScopeIsolationError::PathEscapeDenied {
            context_id: self.context_id.clone(),
            path: path.to_string_lossy().into_owned(),
        })
    }
}

/// Normalize a path canonically when present on disk, or by canonicalizing its
/// deepest existing ancestor after collapsing `.` and `..` components.
fn normalize_for_confinement(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in abs.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    for ancestor in normalized.ancestors() {
        if ancestor.exists() {
            if let Ok(canon_anc) = std::fs::canonicalize(ancestor) {
                if let Ok(suffix) = normalized.strip_prefix(ancestor) {
                    return Some(canon_anc.join(suffix));
                }
            }
            break;
        }
    }
    Some(normalized)
}

/// Compare or job submission request bound to one authorization context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedCompareRequest {
    /// Target context identifier.
    pub context_id: String,
    /// Caller principal identifier.
    pub principal_id: String,
    /// Caller token binding.
    pub token_binding: String,
    /// Underlying read-only SDK request.
    pub request: SdkRequest,
    /// Explicit write flag; any `true` value is rejected before SDK dispatch.
    pub requested_write: bool,
    /// Optional mutation directives; any non-empty list is rejected before SDK dispatch.
    pub mutation_flags: Vec<String>,
}

/// Per-context recorded comparison audit entry (never leaks across contexts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareHistoryRecord {
    /// Owning context identifier.
    pub context_id: String,
    /// Request identifier.
    pub request_id: String,
    /// Terminal response status.
    pub status: ResponseStatus,
    /// Effective comparison format.
    pub format: Option<String>,
    /// Read-only guarantee (`true`).
    pub read_only: bool,
    /// Apply-patch guarantee (`false`).
    pub applicable: bool,
}

/// Paged job output scoped to one [`AuthorizedHostContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedJobOutcome {
    /// Owning context identifier.
    pub context_id: String,
    /// Opaque runtime job identifier.
    pub job_id: String,
    /// Underlying SDK paged response.
    pub page: PageResponse,
    /// Read-only guarantee (`true`).
    pub read_only: bool,
    /// Apply-patch guarantee (`false`).
    pub applicable: bool,
}

/// Check whether a [`CompareOutcome`] maintains read-only/non-mutating invariants.
#[must_use]
pub fn outcome_is_read_only(outcome: &CompareOutcome) -> bool {
    match outcome {
        CompareOutcome::Pair { .. } | CompareOutcome::Error { .. } => true,
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { report } => {
            let _ = report;
            true
        }
    }
}

/// Registry enforcing strict scope, root, handle, cursor, and read-only isolation
/// across multiple [`AuthorizedHostContext`] instances sharing one SDK runtime.
pub struct ScopeIsolationRegistry {
    contexts: BTreeMap<String, AuthorizedHostContext>,
    runtime: JobRuntime,
    job_owners: BTreeMap<String, String>,
    cursor_owners: BTreeMap<String, String>,
    history: BTreeMap<String, Vec<CompareHistoryRecord>>,
}

impl ScopeIsolationRegistry {
    /// Construct a new registry with the default [`JobConfig`].
    pub fn new() -> Result<Self, ScopeIsolationError> {
        Self::with_job_config(JobConfig::default())
    }

    /// Construct a new registry with an explicit [`JobConfig`].
    pub fn with_job_config(config: JobConfig) -> Result<Self, ScopeIsolationError> {
        let runtime = JobRuntime::new(config)
            .map_err(|err| ScopeIsolationError::RuntimeError(err.message))?;
        Ok(Self {
            contexts: BTreeMap::new(),
            runtime,
            job_owners: BTreeMap::new(),
            cursor_owners: BTreeMap::new(),
            history: BTreeMap::new(),
        })
    }

    /// Register or replace an [`AuthorizedHostContext`].
    pub fn register_context(&mut self, ctx: AuthorizedHostContext) {
        self.contexts.insert(ctx.context_id.clone(), ctx);
    }

    /// Revoke an existing context so future requests and handles fail closed.
    pub fn revoke_context(&mut self, context_id: &str) -> Result<(), ScopeIsolationError> {
        let ctx = self
            .contexts
            .get_mut(context_id)
            .ok_or_else(|| ScopeIsolationError::UnknownContext(context_id.to_owned()))?;
        ctx.active = false;
        Ok(())
    }

    fn authenticate(
        &self,
        context_id: &str,
        principal_id: &str,
        token_binding: &str,
    ) -> Result<&AuthorizedHostContext, ScopeIsolationError> {
        let ctx = self
            .contexts
            .get(context_id)
            .ok_or_else(|| ScopeIsolationError::UnknownContext(context_id.to_owned()))?;
        if !ctx.active {
            return Err(ScopeIsolationError::RevokedContext(context_id.to_owned()));
        }
        if ctx.principal_id != principal_id {
            return Err(ScopeIsolationError::PrincipalMismatch {
                context_id: context_id.to_owned(),
            });
        }
        if ctx.token_binding != token_binding {
            return Err(ScopeIsolationError::InvalidTokenBinding {
                context_id: context_id.to_owned(),
            });
        }
        Ok(ctx)
    }

    fn validate_request(&self, req: &IsolatedCompareRequest) -> Result<(), ScopeIsolationError> {
        let ctx = self.authenticate(&req.context_id, &req.principal_id, &req.token_binding)?;
        if req.requested_write || !req.mutation_flags.is_empty() {
            return Err(ScopeIsolationError::WriteEscalationForbidden {
                context_id: req.context_id.clone(),
            });
        }
        match &req.request.input {
            CompareInput::Inline { .. } => Ok(()),
            CompareInput::Files {
                left_path,
                right_path,
            } => {
                ctx.authorizes_path(Path::new(left_path))?;
                ctx.authorizes_path(Path::new(right_path))?;
                Ok(())
            }
            CompareInput::LocalDirectory {
                left_root,
                right_root,
                ..
            } => {
                ctx.authorizes_path(Path::new(left_root))?;
                ctx.authorizes_path(Path::new(right_root))?;
                Ok(())
            }
        }
    }

    /// Execute a synchronous read-only comparison via [`crate::compare`] after
    /// verifying context, token, read-only guard, and path confinement.
    pub fn compare_isolated(
        &mut self,
        req: &IsolatedCompareRequest,
    ) -> Result<CompareResponse, ScopeIsolationError> {
        self.validate_request(req)?;
        let response = crate::compare(&req.request);
        self.history
            .entry(req.context_id.clone())
            .or_default()
            .push(CompareHistoryRecord {
                context_id: req.context_id.clone(),
                request_id: req.request.request.request_id.clone(),
                status: response.status,
                format: response.format.clone(),
                read_only: response.read_only,
                applicable: response.applicable,
            });
        Ok(response)
    }

    /// Return comparison history strictly belonging to the authenticated context.
    pub fn history_for(
        &self,
        context_id: &str,
        principal_id: &str,
        token_binding: &str,
    ) -> Result<&[CompareHistoryRecord], ScopeIsolationError> {
        self.authenticate(context_id, principal_id, token_binding)?;
        Ok(self
            .history
            .get(context_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]))
    }

    /// Submit a background job to the shared [`JobRuntime`] bound to `req.context_id`.
    pub fn job_create(
        &mut self,
        req: &IsolatedCompareRequest,
        options: JobOptions,
    ) -> Result<String, ScopeIsolationError> {
        self.validate_request(req)?;
        let handle = self
            .runtime
            .submit(req.request.clone(), options)
            .map_err(|err| ScopeIsolationError::RuntimeError(err.message))?;
        let job_id = handle.id().to_owned();
        self.job_owners
            .insert(job_id.clone(), req.context_id.clone());
        Ok(job_id)
    }

    fn verify_job_owner(&self, context_id: &str, job_id: &str) -> Result<(), ScopeIsolationError> {
        match self.job_owners.get(job_id) {
            Some(owner) if owner == context_id => Ok(()),
            _ => Err(ScopeIsolationError::CrossContextHandleDenied {
                context_id: context_id.to_owned(),
                job_id: job_id.to_owned(),
            }),
        }
    }

    /// Fetch one page of a context-owned job, verifying both job and cursor ownership.
    pub fn job_next_page(
        &mut self,
        context_id: &str,
        principal_id: &str,
        token_binding: &str,
        page_req: &PageRequest,
    ) -> Result<IsolatedJobOutcome, ScopeIsolationError> {
        self.authenticate(context_id, principal_id, token_binding)?;
        self.verify_job_owner(context_id, &page_req.job_id)?;
        if let Some(cursor) = &page_req.cursor {
            match self.cursor_owners.get(cursor) {
                Some(owner) if owner == context_id => {}
                _ => {
                    return Err(ScopeIsolationError::CrossContextCursorDenied {
                        context_id: context_id.to_owned(),
                    });
                }
            }
        }
        let page = self
            .runtime
            .next_page(page_req)
            .map_err(|err| ScopeIsolationError::RuntimeError(err.message))?;
        if let Some(next_cursor) = &page.page.next_cursor {
            self.cursor_owners
                .insert(next_cursor.clone(), context_id.to_owned());
        }
        Ok(IsolatedJobOutcome {
            context_id: context_id.to_owned(),
            job_id: page_req.job_id.clone(),
            read_only: page.read_only,
            applicable: page.applicable,
            page,
        })
    }

    /// Cancel a job owned by `context_id`.
    pub fn job_cancel(
        &mut self,
        context_id: &str,
        principal_id: &str,
        token_binding: &str,
        job_id: &str,
        wait_ms: u64,
    ) -> Result<CancelReceipt, ScopeIsolationError> {
        self.authenticate(context_id, principal_id, token_binding)?;
        self.verify_job_owner(context_id, job_id)?;
        self.runtime
            .cancel(job_id, wait_ms)
            .map_err(|err| ScopeIsolationError::RuntimeError(err.message))
    }

    /// Release a job owned by `context_id` and remove its ownership binding.
    pub fn job_release(
        &mut self,
        context_id: &str,
        principal_id: &str,
        token_binding: &str,
        job_id: &str,
    ) -> Result<ReleaseReceipt, ScopeIsolationError> {
        self.authenticate(context_id, principal_id, token_binding)?;
        self.verify_job_owner(context_id, job_id)?;
        let receipt = self
            .runtime
            .release(job_id)
            .map_err(|err| ScopeIsolationError::RuntimeError(err.message))?;
        self.job_owners.remove(job_id);
        Ok(receipt)
    }
}

impl Drop for ScopeIsolationRegistry {
    fn drop(&mut self) {
        let _ = self.runtime.clone().shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page::PageLimit;
    use crate::types::ByteInput;
    use diff_core::{CompareMode, CompareRequest, SourceInput};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempWorkspace {
        root: PathBuf,
    }

    impl TempWorkspace {
        fn new(label: &str) -> Self {
            let unique = format!(
                "diff-sdk-scope-iso-{}-{}-{}",
                label,
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let root = std::env::temp_dir().join(unique);
            fs::create_dir_all(&root).expect("create temp workspace");
            Self { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn file_compare_request(
        context_id: &str,
        principal_id: &str,
        token_binding: &str,
        request_id: &str,
        left: &Path,
        right: &Path,
    ) -> IsolatedCompareRequest {
        IsolatedCompareRequest {
            context_id: context_id.to_owned(),
            principal_id: principal_id.to_owned(),
            token_binding: token_binding.to_owned(),
            request: SdkRequest {
                format: None,
                request: CompareRequest::new(
                    request_id,
                    "policy.txt",
                    CompareMode::Exact,
                    SourceInput::new(left.to_string_lossy().into_owned()),
                    SourceInput::new(right.to_string_lossy().into_owned()),
                ),
                input: CompareInput::Files {
                    left_path: left.to_string_lossy().into_owned(),
                    right_path: right.to_string_lossy().into_owned(),
                },
            },
            requested_write: false,
            mutation_flags: Vec::new(),
        }
    }

    fn inline_compare_request(
        context_id: &str,
        principal_id: &str,
        token_binding: &str,
        request_id: &str,
    ) -> IsolatedCompareRequest {
        IsolatedCompareRequest {
            context_id: context_id.to_owned(),
            principal_id: principal_id.to_owned(),
            token_binding: token_binding.to_owned(),
            request: SdkRequest {
                format: None,
                request: CompareRequest::new(
                    request_id,
                    "inline.txt",
                    CompareMode::Exact,
                    SourceInput::new("left/inline.txt"),
                    SourceInput::new("right/inline.txt"),
                ),
                input: CompareInput::Inline {
                    left: ByteInput::utf8("line1\nline2\nline3\n"),
                    right: ByteInput::utf8("line1\nLINE2\nLINE3\n"),
                },
            },
            requested_write: false,
            mutation_flags: Vec::new(),
        }
    }

    #[test]
    fn dual_contexts_share_sdk_with_exact_parity_and_isolated_history() {
        let ws = TempWorkspace::new("parity");
        let root_alpha = ws.path().join("alpha");
        let root_beta = ws.path().join("beta");
        fs::create_dir_all(&root_alpha).unwrap();
        fs::create_dir_all(&root_beta).unwrap();

        let alpha_l = root_alpha.join("policy_left.txt");
        let alpha_r = root_alpha.join("policy_right.txt");
        let beta_l = root_beta.join("policy_left.txt");
        let beta_r = root_beta.join("policy_right.txt");
        fs::write(&alpha_l, "retention=30\n").unwrap();
        fs::write(&alpha_r, "retention=60\n").unwrap();
        fs::write(&beta_l, "retention=30\n").unwrap();
        fs::write(&beta_r, "retention=60\n").unwrap();

        let mut registry = ScopeIsolationRegistry::new().unwrap();
        registry.register_context(
            AuthorizedHostContext::new("ctx_alpha", "user-a", "acct-1", "tok-alpha")
                .with_root(&root_alpha),
        );
        registry.register_context(
            AuthorizedHostContext::new("ctx_beta", "user-b", "acct-2", "tok-beta")
                .with_root(&root_beta),
        );

        let resp_alpha = registry
            .compare_isolated(&file_compare_request(
                "ctx_alpha",
                "user-a",
                "tok-alpha",
                "req-a1",
                &alpha_l,
                &alpha_r,
            ))
            .unwrap();
        let resp_beta = registry
            .compare_isolated(&file_compare_request(
                "ctx_beta", "user-b", "tok-beta", "req-b1", &beta_l, &beta_r,
            ))
            .unwrap();

        assert_eq!(resp_alpha.status, resp_beta.status);
        assert!(resp_alpha.read_only && !resp_alpha.applicable);
        assert!(resp_beta.read_only && !resp_beta.applicable);
        assert!(outcome_is_read_only(&resp_alpha.outcome));
        match (&resp_alpha.outcome, &resp_beta.outcome) {
            (CompareOutcome::Pair { result: a }, CompareOutcome::Pair { result: b }) => {
                assert_eq!(a.left.revision, b.left.revision);
                assert_eq!(a.right.revision, b.right.revision);
                assert_eq!(a.bytes, b.bytes);
                assert_eq!(a.semantic, b.semantic);
                assert_eq!(a.coverage, b.coverage);
                assert_eq!(a.changes, b.changes);
                assert_eq!(a.total_changes, b.total_changes);
                assert_ne!(a.left.locator, b.left.locator);
            }
            other => panic!("expected Pair outcomes, got {other:?}"),
        }

        let hist_a = registry
            .history_for("ctx_alpha", "user-a", "tok-alpha")
            .unwrap();
        let hist_b = registry
            .history_for("ctx_beta", "user-b", "tok-beta")
            .unwrap();
        assert_eq!(hist_a.len(), 1);
        assert_eq!(hist_a[0].request_id, "req-a1");
        assert_eq!(hist_b.len(), 1);
        assert_eq!(hist_b[0].request_id, "req-b1");

        // Cross-principal read of history is rejected.
        let cross_hist = registry.history_for("ctx_beta", "user-a", "tok-alpha");
        assert!(matches!(
            cross_hist,
            Err(ScopeIsolationError::PrincipalMismatch { .. })
        ));
    }

    #[test]
    fn cross_context_handles_cursors_and_root_escapes_are_rejected() {
        let ws = TempWorkspace::new("isolation");
        let root_alpha = ws.path().join("alpha");
        let root_beta = ws.path().join("beta");
        fs::create_dir_all(&root_alpha).unwrap();
        fs::create_dir_all(&root_beta).unwrap();

        let beta_l = root_beta.join("secret_l.txt");
        let beta_r = root_beta.join("secret_r.txt");
        fs::write(&beta_l, "beta-only\n").unwrap();
        fs::write(&beta_r, "beta-only-2\n").unwrap();

        let mut registry = ScopeIsolationRegistry::new().unwrap();
        registry.register_context(
            AuthorizedHostContext::new("ctx_alpha", "user-a", "acct-1", "tok-alpha")
                .with_root(&root_alpha),
        );
        registry.register_context(
            AuthorizedHostContext::new("ctx_beta", "user-b", "acct-2", "tok-beta")
                .with_root(&root_beta),
        );

        let job_alpha = registry
            .job_create(
                &inline_compare_request("ctx_alpha", "user-a", "tok-alpha", "job-a"),
                JobOptions::default(),
            )
            .unwrap();
        let page1 = registry
            .job_next_page(
                "ctx_alpha",
                "user-a",
                "tok-alpha",
                &PageRequest {
                    job_id: job_alpha.clone(),
                    cursor: None,
                    limit: Some(PageLimit {
                        max_items: 1,
                        max_bytes: 1_048_576,
                    }),
                    wait_ms: 5_000,
                },
            )
            .unwrap();
        assert!(page1.read_only && !page1.applicable);
        let alpha_cursor = page1.page.page.next_cursor.clone();

        // ctx_beta cannot page, cancel, or release ctx_alpha's job handle.
        assert!(matches!(
            registry.job_next_page(
                "ctx_beta",
                "user-b",
                "tok-beta",
                &PageRequest {
                    job_id: job_alpha.clone(),
                    cursor: None,
                    limit: None,
                    wait_ms: 5_000,
                },
            ),
            Err(ScopeIsolationError::CrossContextHandleDenied { .. })
        ));
        assert!(matches!(
            registry.job_cancel("ctx_beta", "user-b", "tok-beta", &job_alpha, 1_000),
            Err(ScopeIsolationError::CrossContextHandleDenied { .. })
        ));
        assert!(matches!(
            registry.job_release("ctx_beta", "user-b", "tok-beta", &job_alpha),
            Err(ScopeIsolationError::CrossContextHandleDenied { .. })
        ));

        // ctx_beta cannot reuse a cursor minted under ctx_alpha on its own job.
        let job_beta = registry
            .job_create(
                &inline_compare_request("ctx_beta", "user-b", "tok-beta", "job-b"),
                JobOptions::default(),
            )
            .unwrap();
        if let Some(cursor) = alpha_cursor {
            assert!(matches!(
                registry.job_next_page(
                    "ctx_beta",
                    "user-b",
                    "tok-beta",
                    &PageRequest {
                        job_id: job_beta.clone(),
                        cursor: Some(cursor),
                        limit: None,
                        wait_ms: 5_000,
                    },
                ),
                Err(ScopeIsolationError::CrossContextCursorDenied { .. })
            ));
        }

        // Root escape via direct foreign path or traversal `..` is rejected.
        let foreign_req = file_compare_request(
            "ctx_alpha",
            "user-a",
            "tok-alpha",
            "escape-direct",
            &beta_l,
            &beta_r,
        );
        assert!(matches!(
            registry.compare_isolated(&foreign_req),
            Err(ScopeIsolationError::PathEscapeDenied { .. })
        ));
        let traversal_path = root_alpha.join("..").join("beta").join("secret_l.txt");
        let traversal_req = file_compare_request(
            "ctx_alpha",
            "user-a",
            "tok-alpha",
            "escape-traversal",
            &traversal_path,
            &beta_r,
        );
        assert!(matches!(
            registry.compare_isolated(&traversal_req),
            Err(ScopeIsolationError::PathEscapeDenied { .. })
        ));

        // Revoking ctx_alpha blocks further operations cleanly.
        registry.revoke_context("ctx_alpha").unwrap();
        assert!(matches!(
            registry.compare_isolated(&inline_compare_request(
                "ctx_alpha",
                "user-a",
                "tok-alpha",
                "after-revoke",
            )),
            Err(ScopeIsolationError::RevokedContext(_))
        ));

        registry
            .job_release("ctx_beta", "user-b", "tok-beta", &job_beta)
            .unwrap();
    }

    #[test]
    fn write_escalation_and_token_mismatch_are_rejected_before_sdk_dispatch() {
        let mut registry = ScopeIsolationRegistry::new().unwrap();
        registry.register_context(AuthorizedHostContext::new(
            "ctx_alpha",
            "user-a",
            "acct-1",
            "tok-alpha",
        ));

        let mut write_req =
            inline_compare_request("ctx_alpha", "user-a", "tok-alpha", "write-flag");
        write_req.requested_write = true;
        assert!(matches!(
            registry.compare_isolated(&write_req),
            Err(ScopeIsolationError::WriteEscalationForbidden { .. })
        ));
        assert!(matches!(
            registry.job_create(&write_req, JobOptions::default()),
            Err(ScopeIsolationError::WriteEscalationForbidden { .. })
        ));

        let mut mutation_req =
            inline_compare_request("ctx_alpha", "user-a", "tok-alpha", "mut-directive");
        mutation_req.mutation_flags = vec!["apply_patch".to_owned()];
        assert!(matches!(
            registry.compare_isolated(&mutation_req),
            Err(ScopeIsolationError::WriteEscalationForbidden { .. })
        ));

        let bad_token_req = inline_compare_request("ctx_alpha", "user-a", "wrong-token", "bad-tok");
        assert!(matches!(
            registry.compare_isolated(&bad_token_req),
            Err(ScopeIsolationError::InvalidTokenBinding { .. })
        ));

        let bad_principal_req =
            inline_compare_request("ctx_alpha", "other-user", "tok-alpha", "bad-principal");
        assert!(matches!(
            registry.compare_isolated(&bad_principal_req),
            Err(ScopeIsolationError::PrincipalMismatch { .. })
        ));

        // Rejected calls never pollute context history.
        assert!(registry
            .history_for("ctx_alpha", "user-a", "tok-alpha")
            .unwrap()
            .is_empty());
    }
}
