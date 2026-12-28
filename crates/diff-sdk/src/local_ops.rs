//! Read-only SDK dispatch for local directory, manifest, chunk, stream,
//! history, mirror, and git operations.
//!
//! All operations exposed by [`execute_local_op`] and
//! [`execute_local_op_json`] are strictly read-only with respect to compared
//! inputs (`read_only = true`, `applicable = false`). Operations backed by
//! `diff-local` require the `directory` feature; builds without that feature
//! continue to support [`manifest_delta`](diff_core::manifest_delta) and return
//! [`SdkErrorCode::UnsupportedFormat`](crate::SdkErrorCode::UnsupportedFormat)
//! for directory-backed operations.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use diff_core::manifest_delta::{
    analyze_moves, compute_set_delta, CollectionMode, ManifestSnapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::change_facts::{facts_from_compare_response, FactsInput, LocatorRef};
use crate::session_report::{
    replay_compare_session, save_compare_session, CompareSessionEnvelope, SessionBudget,
};
use crate::{
    ByteInput, CompareInput, CompareMode, CompareRequest, SdkError, SdkErrorCode, SdkRequest,
};

/// Request envelope for [`execute_local_op`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalOpRequest {
    /// Operation identifier (e.g. `"manifest_delta"`, `"space_dups"`,
    /// `"watch_poll"`).
    pub op: String,
    /// Operation-specific JSON payload.
    #[serde(default)]
    pub payload: Value,
}

/// Read-only response envelope returned by [`execute_local_op`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalOpResponse {
    /// True when the requested operation completed without error.
    pub ok: bool,
    /// Always `true`: local dispatch never modifies compared inputs.
    pub read_only: bool,
    /// Always `false`: results are never directly applicable as writes.
    pub applicable: bool,
    /// Echoed operation identifier.
    pub op: String,
    /// Operation result payload on success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Structured error details on failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<SdkError>,
}

impl LocalOpResponse {
    fn success(op: impl Into<String>, result: Value) -> Self {
        Self {
            ok: true,
            read_only: true,
            applicable: false,
            op: op.into(),
            result: Some(result),
            error: None,
        }
    }

    fn failure(op: impl Into<String>, error: SdkError) -> Self {
        Self {
            ok: false,
            read_only: true,
            applicable: false,
            op: op.into(),
            result: None,
            error: Some(error),
        }
    }
}

const KNOWN_DIRECTORY_OPS: &[&str] = &[
    "git_input",
    "index_scope",
    "index_store",
    "chunk_verify",
    "watch_poll",
    "space_dups",
    "tree_similarity",
    "space_timeline",
    "mirror_preview",
    "history_verify",
    "stream_sort",
    "identity_scan",
    "manifest_snapshot",
    "read_amplification",
    "index_watch",
];

#[derive(Debug, Deserialize)]
struct ManifestDeltaPayload {
    left: ManifestSnapshot,
    right: ManifestSnapshot,
    #[serde(default = "default_collection_mode")]
    mode: CollectionMode,
}

fn default_collection_mode() -> CollectionMode {
    CollectionMode::UniqueKey
}

fn run_manifest_delta(payload: &Value) -> Result<Value, SdkError> {
    let parsed: ManifestDeltaPayload = serde_json::from_value(payload.clone()).map_err(|e| {
        SdkError::new(
            SdkErrorCode::InvalidRequest,
            format!("invalid manifest_delta payload: {e}"),
        )
    })?;
    let delta = compute_set_delta(&parsed.left, &parsed.right, parsed.mode);
    let moves = analyze_moves(&delta, &parsed.left, &parsed.right);
    Ok(json!({
        "delta": delta,
        "moves": moves,
    }))
}

#[derive(Debug, Deserialize)]
struct SessionSavePayload {
    session_id: String,
    scope: String,
    #[serde(default)]
    left_utf8: Option<String>,
    #[serde(default)]
    left_bytes: Option<Vec<u8>>,
    #[serde(default)]
    right_utf8: Option<String>,
    #[serde(default)]
    right_bytes: Option<Vec<u8>>,
    rule_version: String,
    #[serde(default)]
    rule_utf8: Option<String>,
    #[serde(default)]
    rule_bytes: Option<Vec<u8>>,
    #[serde(default)]
    filter_expression: Option<String>,
    #[serde(default)]
    budget: Option<SessionBudget>,
    #[serde(default)]
    authorized_refs: Vec<LocatorRef>,
    #[serde(default)]
    uncovered_gaps: Vec<String>,
    #[serde(default)]
    diagnostics: Vec<String>,
    #[serde(default)]
    covered_full: Option<bool>,
    #[serde(default)]
    cancelled: bool,
    #[serde(default = "default_known_rule_version")]
    known_rule_version: bool,
    #[serde(default)]
    error_codes: Vec<String>,
    #[serde(default)]
    algorithm_version: Option<String>,
    #[serde(default)]
    verify_replay: bool,
    #[serde(default)]
    run_compare: bool,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    save_path: Option<String>,
}

fn default_known_rule_version() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct SessionReplayPayload {
    #[serde(default)]
    session: Option<CompareSessionEnvelope>,
    #[serde(default)]
    session_path: Option<String>,
    #[serde(default)]
    left_utf8: Option<String>,
    #[serde(default)]
    left_bytes: Option<Vec<u8>>,
    #[serde(default)]
    right_utf8: Option<String>,
    #[serde(default)]
    right_bytes: Option<Vec<u8>>,
    active_rule_version: String,
}

#[derive(Debug, Deserialize)]
struct SessionReportDispatch {
    #[serde(default = "default_session_action")]
    action: String,
    #[serde(flatten)]
    rest: Value,
}

fn default_session_action() -> String {
    "save".to_string()
}

fn resolve_opt_bytes(bytes: Option<Vec<u8>>, utf8: Option<String>) -> Option<Vec<u8>> {
    bytes.or_else(|| utf8.map(String::into_bytes))
}

fn run_session_report(payload: &Value) -> Result<Value, SdkError> {
    let dispatch: SessionReportDispatch = serde_json::from_value(payload.clone()).map_err(|e| {
        SdkError::new(
            SdkErrorCode::InvalidRequest,
            format!("invalid session_report payload: {e}"),
        )
        .with_field("payload")
    })?;
    match dispatch.action.as_str() {
        "save" => {
            let req: SessionSavePayload = serde_json::from_value(dispatch.rest).map_err(|e| {
                SdkError::new(
                    SdkErrorCode::InvalidRequest,
                    format!("invalid session_report save payload: {e}"),
                )
                .with_field("payload")
            })?;
            let left = resolve_opt_bytes(req.left_bytes, req.left_utf8).unwrap_or_default();
            let right = resolve_opt_bytes(req.right_bytes, req.right_utf8).unwrap_or_default();
            let rule_bytes = resolve_opt_bytes(req.rule_bytes, req.rule_utf8)
                .unwrap_or_else(|| req.rule_version.as_bytes().to_vec());
            let budget = req.budget.unwrap_or(SessionBudget {
                max_pages: None,
                max_bytes: None,
                truncated: false,
                missing_pages: 0,
            });

            let mut authorized_refs = req.authorized_refs;
            let mut compare_status: Option<crate::ResponseStatus> = None;
            let mut derived_algorithm = req.algorithm_version;
            let mut derived_covered_full = req.covered_full;
            let mut derived_cancelled = req.cancelled;
            let mut derived_error_codes = req.error_codes;

            if req.run_compare || req.format.is_some() {
                let cmp_req = SdkRequest {
                    format: req.format,
                    request: CompareRequest::new(
                        req.session_id.clone(),
                        req.scope.clone(),
                        CompareMode::Semantic,
                        diff_core::SourceInput::new(format!("left/{}", req.scope))
                            .with_metadata(left.len() as u64, None),
                        diff_core::SourceInput::new(format!("right/{}", req.scope))
                            .with_metadata(right.len() as u64, None),
                    ),
                    input: CompareInput::Inline {
                        left: ByteInput::bytes(&left),
                        right: ByteInput::bytes(&right),
                    },
                };
                let resp = crate::compare(&cmp_req);
                compare_status = Some(resp.status);
                let derived = facts_from_compare_response(&resp, &left, &right, &rule_bytes)
                    .map_err(|e| {
                        SdkError::new(SdkErrorCode::InvalidRequest, e).with_format("session_report")
                    })?;
                if authorized_refs.is_empty() {
                    authorized_refs = derived.locators;
                }
                if derived_algorithm.is_none() {
                    derived_algorithm = Some(derived.algorithm_version);
                }
                if derived_covered_full.is_none() {
                    derived_covered_full = Some(derived.covered_full);
                }
                if !derived_cancelled {
                    derived_cancelled = derived.cancelled;
                }
                if derived_error_codes.is_empty() {
                    derived_error_codes = derived.error_codes;
                }
            }

            let covered_full = derived_covered_full
                .unwrap_or(!budget.truncated && budget.missing_pages == 0 && !derived_cancelled);
            let facts_input = FactsInput {
                algorithm_version: derived_algorithm.unwrap_or_else(|| "diff-sdk/1".to_string()),
                left_bytes: left.clone(),
                right_bytes: right.clone(),
                rule_bytes,
                covered_full,
                missing_pages: budget.missing_pages,
                cancelled: derived_cancelled,
                known_rule_version: req.known_rule_version,
                locators: authorized_refs.clone(),
                diagnostics: req.diagnostics.clone(),
                error_codes: derived_error_codes,
            };
            let session = save_compare_session(
                req.session_id,
                req.scope,
                &left,
                &right,
                &req.rule_version,
                req.filter_expression,
                budget,
                authorized_refs,
                facts_input,
                req.uncovered_gaps,
                req.diagnostics,
            )
            .map_err(|e| {
                SdkError::new(SdkErrorCode::InvalidRequest, e).with_format("session_report")
            })?;

            if let Some(save_path) = &req.save_path {
                let encoded = serde_json::to_string_pretty(&session).map_err(|e| {
                    SdkError::new(
                        SdkErrorCode::InvalidJson,
                        format!("encode session failed: {e}"),
                    )
                })?;
                std::fs::write(save_path, encoded).map_err(|e| {
                    SdkError::new(
                        SdkErrorCode::ReadError,
                        format!("write session_path `{save_path}` failed: {e}"),
                    )
                })?;
            }

            let replay_verified = if req.verify_replay {
                replay_compare_session(&session, Some(&left), Some(&right), &req.rule_version)
                    .map(|()| true)
                    .map_err(|mismatch| {
                        SdkError::new(
                            SdkErrorCode::StaleRevision,
                            format!("session replay verification failed: {mismatch:?}"),
                        )
                    })?
            } else {
                false
            };

            Ok(json!({
                "action": "save",
                "session": session,
                "replay_verified": replay_verified,
                "compare_status": compare_status,
            }))
        }
        "replay" => {
            let req: SessionReplayPayload = serde_json::from_value(dispatch.rest).map_err(|e| {
                SdkError::new(
                    SdkErrorCode::InvalidRequest,
                    format!("invalid session_report replay payload: {e}"),
                )
                .with_field("payload")
            })?;
            let session = match (req.session, req.session_path) {
                (Some(s), _) => s,
                (None, Some(path)) => {
                    let raw = std::fs::read_to_string(&path).map_err(|e| {
                        SdkError::new(
                            SdkErrorCode::ReadError,
                            format!("read session_path `{path}` failed: {e}"),
                        )
                    })?;
                    serde_json::from_str(&raw).map_err(|e| {
                        SdkError::new(
                            SdkErrorCode::InvalidJson,
                            format!("decode session_path `{path}` failed: {e}"),
                        )
                    })?
                }
                (None, None) => {
                    return Err(SdkError::new(
                        SdkErrorCode::InvalidRequest,
                        "provide `session` or `session_path` for replay",
                    )
                    .with_field("payload"));
                }
            };
            let left = resolve_opt_bytes(req.left_bytes, req.left_utf8);
            let right = resolve_opt_bytes(req.right_bytes, req.right_utf8);
            match replay_compare_session(
                &session,
                left.as_deref(),
                right.as_deref(),
                &req.active_rule_version,
            ) {
                Ok(()) => Ok(json!({
                    "action": "replay",
                    "verified": true,
                    "mismatch": Value::Null,
                    "session_id": session.session_id,
                })),
                Err(mismatch) => Ok(json!({
                    "action": "replay",
                    "verified": false,
                    "mismatch": mismatch,
                    "session_id": session.session_id,
                })),
            }
        }
        other => Err(SdkError::new(
            SdkErrorCode::InvalidRequest,
            format!("unsupported session_report action `{other}`"),
        )
        .with_field("action")),
    }
}

/// Execute one read-only local operation from a structured [`LocalOpRequest`].
#[must_use]
pub fn execute_local_op(req: &LocalOpRequest) -> LocalOpResponse {
    let op = req.op.trim();
    if op == "remote" {
        return LocalOpResponse::failure(
            op,
            SdkError::new(
                SdkErrorCode::UnsupportedFormat,
                "remote object storage has been removed in offline-only builds",
            )
            .with_format("remote"),
        );
    }
    if op == "manifest_delta" {
        return match run_manifest_delta(&req.payload) {
            Ok(val) => LocalOpResponse::success(op, val),
            Err(err) => LocalOpResponse::failure(op, err),
        };
    }
    if op == "session_report" {
        return match run_session_report(&req.payload) {
            Ok(val) => LocalOpResponse::success(op, val),
            Err(err) => LocalOpResponse::failure(op, err),
        };
    }

    if !KNOWN_DIRECTORY_OPS.contains(&op) {
        return LocalOpResponse::failure(
            op,
            SdkError::new(
                SdkErrorCode::InvalidRequest,
                format!("unknown local operation `{op}`"),
            )
            .with_field("op"),
        );
    }

    dispatch_directory_op(op, &req.payload)
}

/// Parse a JSON [`LocalOpRequest`], run [`execute_local_op`], and serialize the
/// [`LocalOpResponse`] to JSON.
///
/// # Errors
///
/// Returns [`SdkErrorCode::InvalidJson`] if `input` is not valid JSON or does
/// not match [`LocalOpRequest`].
pub fn execute_local_op_json(input: &str) -> Result<String, SdkError> {
    let req: LocalOpRequest = serde_json::from_str(input).map_err(|e| {
        SdkError::new(
            SdkErrorCode::InvalidJson,
            format!("invalid request JSON: {e}"),
        )
    })?;
    let resp = execute_local_op(&req);
    serde_json::to_string(&resp).map_err(|e| {
        SdkError::new(
            SdkErrorCode::InvalidJson,
            format!("serialization failed: {e}"),
        )
    })
}

#[cfg(not(feature = "directory"))]
fn dispatch_directory_op(op: &str, _payload: &Value) -> LocalOpResponse {
    LocalOpResponse::failure(
        op,
        SdkError::new(
            SdkErrorCode::UnsupportedFormat,
            format!("local operation `{op}` requires the `directory` feature"),
        )
        .with_format(op),
    )
}

#[cfg(feature = "directory")]
fn dispatch_directory_op(op: &str, payload: &Value) -> LocalOpResponse {
    let res = match op {
        "git_input" => dir_impl::run_git_input(payload),
        "index_scope" => dir_impl::run_index_scope(payload),
        "index_store" => dir_impl::run_index_store(payload),
        "chunk_verify" => dir_impl::run_chunk_verify(payload),
        "watch_poll" => dir_impl::run_watch_poll(payload),
        "space_dups" => dir_impl::run_space_dups(payload),
        "tree_similarity" => dir_impl::run_tree_similarity(payload),
        "space_timeline" => dir_impl::run_space_timeline(payload),
        "mirror_preview" => dir_impl::run_mirror_preview(payload),
        "history_verify" => dir_impl::run_history_verify(payload),
        "stream_sort" => dir_impl::run_stream_sort(payload),
        "identity_scan" => dir_impl::run_identity_scan(payload),
        "manifest_snapshot" => dir_impl::run_manifest_snapshot(payload),
        "read_amplification" => dir_impl::run_read_amplification(payload),
        "index_watch" => dir_impl::run_index_watch(payload),
        _ => Err(SdkError::new(
            SdkErrorCode::InvalidRequest,
            format!("unknown local operation `{op}`"),
        )),
    };
    match res {
        Ok(value) => LocalOpResponse::success(op, value),
        Err(err) => LocalOpResponse::failure(op, err),
    }
}

#[cfg(feature = "directory")]
mod dir_impl {
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io::Cursor;
    use std::path::{Path, PathBuf};

    use diff_core::{CompareMode, CompareRequest, ContentRevision, SourceInput};
    use diff_local::chunks::{
        combine_chunk_revisions, verify_chunk_stream, verify_staging_copy_files, ChunkBudget,
        ChunkManifest, StagingRejectReason,
    };
    use diff_local::fingerprint::{can_treat_as_identical, fingerprint_file, FingerprintReceipt};
    use diff_local::git_input::{read_commit_tree, scan_worktree_readonly, ReadMode};
    use diff_local::history_store::{HistoryVault, RetentionPolicy, CHUNK_SIZE_DEFAULT};
    use diff_local::identity::{
        resolve_contained_identities, CasePolicy, IdentityStatus, UnicodePolicy,
    };
    use diff_local::index_scope::{execute_scoped_compare, plan_minimal_scope};
    use diff_local::index_store::{
        commit_entries_txn, lookup_verdict_checked, open_or_recover_store, IndexEntry,
        IndexStoreState,
    };
    use diff_local::index_watch::{
        evaluate_index_enablement, reconcile_trees, render_decision_markdown, BenchmarkSample,
        DirtyLedger, WatchEvent,
    };
    use diff_local::manifest::{
        build_manifest_from_scan, canonical_manifest_digest, check_window_drift,
        manifest_can_claim_identical, ManifestRules, WindowStamp,
    };
    use diff_local::mirror_preview::{plan_directional_mirror, MirrorRuleOptions};
    use diff_local::read_amplification::{
        compute_read_cost, evaluate_cache_vs_strong, CachedFileMeta, PhaseByteCounters,
        VerifyPolicy,
    };
    use diff_local::scan::DirectoryCancel;
    use diff_local::space_dups::{
        compute_space_tree, discover_exact_duplicates, scan_real_directory,
    };
    use diff_local::space_timeline::{
        classify_large_unchanged, compute_space_waterfall, TimedSnapshot,
    };
    use diff_local::stream_sort::{
        external_merge_sort, parse_records_chunked, RecordFormat, SortBudget, SortError,
    };
    use diff_local::tree_similarity::{
        confirm_duplicate_trees, explain_fragment_similarity, TreeCandidate,
    };
    use diff_local::watch_monitor::{LiveOsDirectoryWatcher, WatchVerifyMode};
    use serde::Deserialize;
    use serde_json::{json, Value};

    use crate::{SdkError, SdkErrorCode};

    fn bad_payload(op: &str, err: impl std::fmt::Display) -> SdkError {
        SdkError::new(
            SdkErrorCode::InvalidRequest,
            format!("invalid `{op}` payload: {err}"),
        )
        .with_field("payload")
    }

    fn read_err(op: &str, err: impl std::fmt::Display) -> SdkError {
        SdkError::new(SdkErrorCode::ReadError, format!("{op} failed: {err}")).with_format(op)
    }

    #[derive(Deserialize)]
    struct GitInputPayload {
        repo_root: String,
        #[serde(default = "default_head")]
        rev: String,
        #[serde(default = "default_blob_cap")]
        max_blob_bytes: usize,
        #[serde(default)]
        check_worktree: bool,
        #[serde(default)]
        ignore_prefixes: Vec<String>,
        #[serde(default = "default_blob_cap")]
        max_worktree_bytes: usize,
    }

    fn default_head() -> String {
        "HEAD".to_string()
    }

    fn default_blob_cap() -> usize {
        1_048_576
    }

    pub(super) fn run_git_input(payload: &Value) -> Result<Value, SdkError> {
        let req: GitInputPayload =
            serde_json::from_value(payload.clone()).map_err(|e| bad_payload("git_input", e))?;
        let root = Path::new(&req.repo_root);
        let tree = read_commit_tree(root, &req.rev, req.max_blob_bytes)
            .map_err(|e| read_err("git_input", e))?;
        let worktree = if req.check_worktree {
            Some(
                scan_worktree_readonly(
                    root,
                    &req.ignore_prefixes,
                    ReadMode::FullContent {
                        max_bytes: req.max_worktree_bytes,
                    },
                    None,
                    None,
                )
                .map_err(|e| read_err("git_input", e))?,
            )
        } else {
            None
        };
        Ok(json!({
            "tree": tree,
            "worktree": worktree,
        }))
    }

    fn default_true() -> bool {
        true
    }

    #[derive(Deserialize)]
    struct IndexScopeEntryInput {
        path: String,
        #[serde(default)]
        utf8: Option<String>,
        #[serde(default)]
        bytes: Option<Vec<u8>>,
    }

    impl IndexScopeEntryInput {
        fn into_pair(self) -> (String, Vec<u8>) {
            let data = self
                .bytes
                .or_else(|| self.utf8.map(String::into_bytes))
                .unwrap_or_default();
            (self.path, data)
        }
    }

    #[derive(Deserialize)]
    struct IndexScopePayload {
        #[serde(default)]
        all_paths: Vec<String>,
        #[serde(default)]
        event_hints: Vec<String>,
        #[serde(default)]
        full_scan_fallback: bool,
        #[serde(default)]
        left: Option<Vec<IndexScopeEntryInput>>,
        #[serde(default)]
        right: Option<Vec<IndexScopeEntryInput>>,
    }

    pub(super) fn run_index_scope(payload: &Value) -> Result<Value, SdkError> {
        let req: IndexScopePayload =
            serde_json::from_value(payload.clone()).map_err(|e| bad_payload("index_scope", e))?;
        if let (Some(left), Some(right)) = (req.left, req.right) {
            let left_pairs: Vec<(String, Vec<u8>)> = left
                .into_iter()
                .map(IndexScopeEntryInput::into_pair)
                .collect();
            let right_pairs: Vec<(String, Vec<u8>)> = right
                .into_iter()
                .map(IndexScopeEntryInput::into_pair)
                .collect();
            let (changed_paths, scope) = execute_scoped_compare(
                &left_pairs,
                &right_pairs,
                &req.event_hints,
                req.full_scan_fallback,
            );
            return Ok(json!({
                "scope": scope,
                "changed_paths": changed_paths,
            }));
        }
        let scope = plan_minimal_scope(&req.all_paths, &req.event_hints, req.full_scan_fallback);
        Ok(json!({
            "scope": scope,
            "changed_paths": Value::Null,
        }))
    }

    #[derive(Deserialize)]
    struct IndexLookupInput {
        #[serde(default)]
        left_utf8: Option<String>,
        #[serde(default)]
        right_utf8: Option<String>,
        #[serde(default)]
        left_bytes: Option<Vec<u8>>,
        #[serde(default)]
        right_bytes: Option<Vec<u8>>,
        rule_version: String,
        #[serde(default)]
        same_stamp_only: bool,
        #[serde(default = "default_true")]
        strong_verify: bool,
    }

    #[derive(Deserialize)]
    struct IndexStorePayload {
        store_dir: String,
        root_label: String,
        #[serde(default)]
        updates: Vec<IndexEntry>,
        #[serde(default)]
        simulate_crash_before_commit: bool,
        #[serde(default)]
        lookup: Option<IndexLookupInput>,
    }

    pub(super) fn run_index_store(payload: &Value) -> Result<Value, SdkError> {
        let req: IndexStorePayload =
            serde_json::from_value(payload.clone()).map_err(|e| bad_payload("index_store", e))?;
        let dir = Path::new(&req.store_dir);
        let (mut state, mode) = open_or_recover_store(dir, &req.root_label);
        if !req.updates.is_empty() || req.simulate_crash_before_commit {
            commit_entries_txn(
                dir,
                &mut state,
                req.updates,
                req.simulate_crash_before_commit,
            )
            .map_err(|e| read_err("index_store", e))?;
        }
        let lookup = req.lookup.map(|lk| {
            let left = lk
                .left_bytes
                .or_else(|| lk.left_utf8.map(String::into_bytes))
                .unwrap_or_default();
            let right = lk
                .right_bytes
                .or_else(|| lk.right_utf8.map(String::into_bytes))
                .unwrap_or_default();
            let (verdict, tag) = lookup_verdict_checked(
                &state,
                &left,
                &right,
                &lk.rule_version,
                lk.same_stamp_only,
                lk.strong_verify,
            );
            json!({
                "verdict": verdict,
                "status": tag,
            })
        });
        Ok(json!({
            "recovery_mode": mode,
            "state": state,
            "lookup": lookup,
        }))
    }

    #[derive(Deserialize)]
    struct ChunkVerifyPayload {
        manifest: ChunkManifest,
        budget: ChunkBudget,
        #[serde(default)]
        data_bytes: Option<Vec<u8>>,
        #[serde(default)]
        data_utf8: Option<String>,
        #[serde(default)]
        source_path: Option<String>,
        #[serde(default)]
        staging_path: Option<String>,
        #[serde(default)]
        space_limit_bytes: Option<u64>,
        #[serde(default)]
        digest_only: bool,
    }

    fn staging_reason_json(reason: Option<StagingRejectReason>) -> Value {
        match reason {
            None => Value::Null,
            Some(StagingRejectReason::DigestOnlyNoBytes) => {
                json!({ "kind": "digest_only_no_bytes" })
            }
            Some(StagingRejectReason::SourceDriftedMidCheck) => {
                json!({ "kind": "source_drifted_mid_check" })
            }
            Some(StagingRejectReason::CorruptedChunk) => json!({ "kind": "corrupted_chunk" }),
            Some(StagingRejectReason::InsufficientSpace {
                required_bytes,
                limit_bytes,
            }) => json!({
                "kind": "insufficient_space",
                "required_bytes": required_bytes,
                "limit_bytes": limit_bytes,
            }),
            Some(StagingRejectReason::UnreadableStaging) => json!({ "kind": "unreadable_staging" }),
        }
    }

    pub(super) fn run_chunk_verify(payload: &Value) -> Result<Value, SdkError> {
        let req: ChunkVerifyPayload =
            serde_json::from_value(payload.clone()).map_err(|e| bad_payload("chunk_verify", e))?;
        if let (Some(src), Some(stg)) = (&req.source_path, &req.staging_path) {
            let limit = req.space_limit_bytes.unwrap_or(req.manifest.total_bytes);
            let rep = verify_staging_copy_files(
                Path::new(src),
                Path::new(stg),
                &req.manifest,
                &req.budget,
                limit,
                req.digest_only,
            );
            return Ok(json!({
                "mode": "staging_files",
                "usable_intervals": rep.usable_intervals,
                "digest_gaps": rep.digest_gaps,
                "required_space_bytes": rep.required_space_bytes,
                "rejected_reason": staging_reason_json(rep.rejected_reason),
                "recoverable": rep.recoverable,
            }));
        }

        let data = req
            .data_bytes
            .or_else(|| req.data_utf8.map(String::into_bytes))
            .ok_or_else(|| {
                bad_payload(
                    "chunk_verify",
                    "provide either (source_path, staging_path) or (data_bytes/data_utf8)",
                )
            })?;
        let chunk_revs: Vec<ContentRevision> = req
            .manifest
            .chunks
            .iter()
            .map(|c| c.expected_digest.clone())
            .collect();
        let combined_expected = combine_chunk_revisions(&chunk_revs);
        let rep = verify_chunk_stream(&req.manifest, &req.budget, |spec, sub_off, sub_len| {
            let start = (spec.offset + sub_off) as usize;
            let end = start.saturating_add(sub_len);
            if end > data.len() {
                return Err("chunk read past end of buffer".to_string());
            }
            Ok(data[start..end].to_vec())
        });
        Ok(json!({
            "mode": "chunk_stream",
            "verified_bytes": rep.verified_bytes,
            "verified_intervals": rep.verified_intervals,
            "peak_buffer_bytes": rep.peak_buffer_bytes,
            "whole_digest": rep.whole_digest,
            "expected_combined_digest": combined_expected,
            "first_failure_offset": rep.first_failure_offset,
            "first_error": rep.first_error,
            "tail_unverified": rep.tail_unverified,
            "complete": rep.complete,
            "verified_equal": rep.verified_equal,
        }))
    }

    #[derive(Deserialize)]
    struct WatchPollPayload {
        root: String,
        #[serde(default)]
        exclude_prefixes: Vec<String>,
        #[serde(default)]
        checkpoint_path: Option<String>,
        #[serde(default = "default_watch_action")]
        action: String,
        #[serde(default)]
        gap_note: Option<String>,
        #[serde(default)]
        verify_mode: Option<String>,
    }

    fn default_watch_action() -> String {
        "poll".to_string()
    }

    pub(super) fn run_watch_poll(payload: &Value) -> Result<Value, SdkError> {
        let req: WatchPollPayload =
            serde_json::from_value(payload.clone()).map_err(|e| bad_payload("watch_poll", e))?;
        let (verify_mode, verify_mode_str) = match req.verify_mode.as_deref() {
            None | Some("incremental_stamp") => {
                (WatchVerifyMode::IncrementalStamp, "incremental_stamp")
            }
            Some("force_hash_verify") => (WatchVerifyMode::ForceHashVerify, "force_hash_verify"),
            Some(other) => {
                return Err(bad_payload(
                    "watch_poll",
                    format!(
                        "unsupported verify_mode `{other}`; expected `incremental_stamp` or `force_hash_verify`"
                    ),
                ));
            }
        };
        let root = Path::new(&req.root);
        let cp = req.checkpoint_path.as_ref().map(PathBuf::from);
        let mut watcher = match &cp {
            Some(cp_path) if cp_path.exists() && req.action != "init" => {
                LiveOsDirectoryWatcher::open_from_checkpoint(root, cp_path)
                    .map_err(|e| read_err("watch_poll", e))?
            }
            _ => LiveOsDirectoryWatcher::new(root, req.exclude_prefixes.clone(), cp.clone())
                .map_err(|e| read_err("watch_poll", e))?,
        };

        let changes = match req.action.as_str() {
            "init" => {
                if cp.is_some() {
                    watcher
                        .save_checkpoint()
                        .map_err(|e| read_err("watch_poll", e))?;
                }
                Vec::new()
            }
            "poll" => {
                let c = watcher
                    .poll_once_with_mode(verify_mode)
                    .map_err(|e| read_err("watch_poll", e))?;
                if cp.is_some() {
                    watcher
                        .save_checkpoint()
                        .map_err(|e| read_err("watch_poll", e))?;
                }
                c
            }
            "pause_resume" => {
                watcher.pause();
                let c = match &req.gap_note {
                    Some(note) => watcher.resume_with_note(note),
                    None => watcher.resume(),
                }
                .map_err(|e| read_err("watch_poll", e))?;
                if cp.is_some() {
                    watcher
                        .save_checkpoint()
                        .map_err(|e| read_err("watch_poll", e))?;
                }
                c
            }
            "stop" => {
                watcher.stop().map_err(|e| read_err("watch_poll", e))?;
                Vec::new()
            }
            other => {
                return Err(bad_payload(
                    "watch_poll",
                    format!("unsupported watch action `{other}`"),
                ));
            }
        };

        Ok(json!({
            "action": req.action,
            "state": watcher.state(),
            "changes": changes,
            "verify_mode": verify_mode_str,
            "known_revisions": watcher.known_revisions(),
            "gap_markers": watcher.gap_markers(),
            "next_seq": watcher.next_seq(),
        }))
    }

    #[derive(Deserialize)]
    struct SpaceDupsPayload {
        root: String,
        #[serde(default = "default_true")]
        verify_duplicates: bool,
    }

    pub(super) fn run_space_dups(payload: &Value) -> Result<Value, SdkError> {
        let req: SpaceDupsPayload =
            serde_json::from_value(payload.clone()).map_err(|e| bad_payload("space_dups", e))?;
        let root = Path::new(&req.root);
        let (records, complete) = scan_real_directory(root);
        let tree = compute_space_tree(&records);
        let duplicates = if req.verify_duplicates {
            Some(discover_exact_duplicates(&records, |rel| {
                fs::read(root.join(rel)).map_err(|e| e.to_string())
            }))
        } else {
            None
        };
        Ok(json!({
            "scan_complete": complete,
            "record_count": records.len(),
            "tree": tree,
            "duplicates": duplicates,
        }))
    }

    #[derive(Deserialize)]
    struct FragmentPairInput {
        left_id: String,
        left_utf8: String,
        right_id: String,
        right_utf8: String,
        #[serde(default)]
        min_score_per_mille: u32,
    }

    #[derive(Deserialize)]
    struct TreeSimilarityPayload {
        #[serde(default)]
        trees: Vec<TreeCandidate>,
        #[serde(default)]
        fragment_pair: Option<FragmentPairInput>,
    }

    pub(super) fn run_tree_similarity(payload: &Value) -> Result<Value, SdkError> {
        let req: TreeSimilarityPayload = serde_json::from_value(payload.clone())
            .map_err(|e| bad_payload("tree_similarity", e))?;
        let (groups, statuses) = if req.trees.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            confirm_duplicate_trees(&req.trees)
        };
        let similarity = req.fragment_pair.map(|fp| {
            explain_fragment_similarity(
                &fp.left_id,
                fp.left_utf8.as_bytes(),
                &fp.right_id,
                fp.right_utf8.as_bytes(),
                fp.min_score_per_mille,
            )
        });
        Ok(json!({
            "groups": groups,
            "statuses": statuses,
            "similarity": similarity,
        }))
    }

    #[derive(Deserialize)]
    struct SpaceTimelinePayload {
        snapshots: Vec<TimedSnapshot>,
        #[serde(default)]
        min_bytes: u64,
        #[serde(default = "default_one_day")]
        min_stable_days: i64,
    }

    fn default_one_day() -> i64 {
        1
    }

    pub(super) fn run_space_timeline(payload: &Value) -> Result<Value, SdkError> {
        let req: SpaceTimelinePayload = serde_json::from_value(payload.clone())
            .map_err(|e| bad_payload("space_timeline", e))?;
        if req.snapshots.is_empty() {
            return Err(bad_payload("space_timeline", "snapshots must not be empty"));
        }
        let waterfall = if req.snapshots.len() >= 2 {
            Some(compute_space_waterfall(
                &req.snapshots[0],
                req.snapshots.last().expect("non-empty"),
            ))
        } else {
            None
        };
        let aged_large =
            classify_large_unchanged(&req.snapshots, req.min_bytes, req.min_stable_days);
        Ok(json!({
            "waterfall": waterfall,
            "aged_large": aged_large,
        }))
    }

    #[derive(Deserialize)]
    struct MirrorPreviewPayload {
        source_root: String,
        dest_root: String,
        options: MirrorRuleOptions,
    }

    pub(super) fn run_mirror_preview(payload: &Value) -> Result<Value, SdkError> {
        let req: MirrorPreviewPayload = serde_json::from_value(payload.clone())
            .map_err(|e| bad_payload("mirror_preview", e))?;
        let report = plan_directional_mirror(
            Path::new(&req.source_root),
            Path::new(&req.dest_root),
            &req.options,
        )
        .map_err(|e| read_err("mirror_preview", e))?;
        Ok(json!({ "report": report }))
    }

    #[derive(Deserialize)]
    struct HistoryVerifyPayload {
        vault_dir: String,
        #[serde(default)]
        chunk_size: Option<usize>,
        action: String,
        #[serde(default)]
        snapshot_id: Option<String>,
        #[serde(default)]
        source_root: Option<String>,
        #[serde(default)]
        target_dir: Option<String>,
        #[serde(default)]
        epoch_secs: Option<u64>,
        #[serde(default = "default_true")]
        complete: bool,
        #[serde(default)]
        policy: Option<RetentionPolicy>,
        #[serde(default)]
        execute_authorized: bool,
    }

    pub(super) fn run_history_verify(payload: &Value) -> Result<Value, SdkError> {
        let req: HistoryVerifyPayload = serde_json::from_value(payload.clone())
            .map_err(|e| bad_payload("history_verify", e))?;
        let vault =
            HistoryVault::open(&req.vault_dir, req.chunk_size.unwrap_or(CHUNK_SIZE_DEFAULT))
                .map_err(|e| read_err("history_verify", e))?;
        match req.action.as_str() {
            "snapshot" => {
                let id = req
                    .snapshot_id
                    .as_deref()
                    .ok_or_else(|| bad_payload("history_verify", "snapshot_id required"))?;
                let src = req
                    .source_root
                    .as_deref()
                    .ok_or_else(|| bad_payload("history_verify", "source_root required"))?;
                let point = vault
                    .create_full_snapshot(
                        id,
                        req.epoch_secs.unwrap_or(1),
                        Path::new(src),
                        req.complete,
                    )
                    .map_err(|e| read_err("history_verify", e))?;
                Ok(json!({ "snapshot": point }))
            }
            "inspect" => {
                let id = req
                    .snapshot_id
                    .as_deref()
                    .ok_or_else(|| bad_payload("history_verify", "snapshot_id required"))?;
                let restorable = vault
                    .is_restorable(id)
                    .map_err(|e| read_err("history_verify", e))?;
                Ok(json!({ "snapshot_id": id, "restorable": restorable }))
            }
            "restore" => {
                let id = req
                    .snapshot_id
                    .as_deref()
                    .ok_or_else(|| bad_payload("history_verify", "snapshot_id required"))?;
                let target = req
                    .target_dir
                    .as_deref()
                    .ok_or_else(|| bad_payload("history_verify", "target_dir required"))?;
                let written = vault
                    .restore_snapshot_to(id, Path::new(target))
                    .map_err(|e| read_err("history_verify", e))?;
                Ok(json!({ "snapshot_id": id, "entries_written": written }))
            }
            "gc" => {
                let policy = req.policy.ok_or_else(|| {
                    bad_payload("history_verify", "policy required for gc action")
                })?;
                let plan = vault
                    .plan_or_run_gc(req.epoch_secs.unwrap_or(0), &policy, req.execute_authorized)
                    .map_err(|e| read_err("history_verify", e))?;
                Ok(json!({ "gc": plan }))
            }
            other => Err(bad_payload(
                "history_verify",
                format!("unsupported history_verify action `{other}`"),
            )),
        }
    }

    #[derive(Deserialize)]
    struct StreamSortPayload {
        format: RecordFormat,
        key_fields: Vec<String>,
        budget: SortBudget,
        #[serde(default)]
        input_path: Option<String>,
        #[serde(default)]
        input_utf8: Option<String>,
        #[serde(default)]
        temp_dir: Option<String>,
    }

    fn map_sort_err(err: SortError) -> SdkError {
        match err {
            SortError::LineTooLong { limit } => SdkError::new(
                SdkErrorCode::LimitExceeded,
                format!("record exceeded max_line_bytes ({limit})"),
            )
            .with_format("stream_sort"),
            SortError::TempBudgetExceeded { used, limit } => SdkError::new(
                SdkErrorCode::LimitExceeded,
                format!("temp spill budget exceeded ({used} > {limit})"),
            )
            .with_format("stream_sort"),
            SortError::MalformedRecord { offset, detail } => SdkError::new(
                SdkErrorCode::DecodeError,
                format!("malformed record at offset {offset}: {detail}"),
            )
            .with_format("stream_sort"),
            SortError::Io(msg) => {
                SdkError::new(SdkErrorCode::ReadError, msg).with_format("stream_sort")
            }
        }
    }

    pub(super) fn run_stream_sort(payload: &Value) -> Result<Value, SdkError> {
        let req: StreamSortPayload =
            serde_json::from_value(payload.clone()).map_err(|e| bad_payload("stream_sort", e))?;
        if let Some(temp_dir) = &req.temp_dir {
            let temp_path = Path::new(temp_dir);
            let (records, stats) = if let Some(path) = &req.input_path {
                let mut file = File::open(path).map_err(|e| read_err("stream_sort", e))?;
                external_merge_sort(
                    &mut file,
                    req.format,
                    &req.key_fields,
                    &req.budget,
                    temp_path,
                )
                .map_err(map_sort_err)?
            } else if let Some(text) = &req.input_utf8 {
                let mut cursor = Cursor::new(text.as_bytes());
                external_merge_sort(
                    &mut cursor,
                    req.format,
                    &req.key_fields,
                    &req.budget,
                    temp_path,
                )
                .map_err(map_sort_err)?
            } else {
                return Err(bad_payload(
                    "stream_sort",
                    "provide input_path or input_utf8",
                ));
            };
            return Ok(json!({
                "records": records,
                "stats": stats,
            }));
        }

        let records = if let Some(path) = &req.input_path {
            let mut file = File::open(path).map_err(|e| read_err("stream_sort", e))?;
            parse_records_chunked(&mut file, req.format, &req.key_fields, &req.budget)
                .map_err(map_sort_err)?
        } else if let Some(text) = &req.input_utf8 {
            let mut cursor = Cursor::new(text.as_bytes());
            parse_records_chunked(&mut cursor, req.format, &req.key_fields, &req.budget)
                .map_err(map_sort_err)?
        } else {
            return Err(bad_payload(
                "stream_sort",
                "provide input_path or input_utf8",
            ));
        };
        Ok(json!({
            "records": records,
            "stats": BTreeMap::<String, u64>::new(),
        }))
    }

    #[derive(Deserialize)]
    struct IdentityScanPayload {
        root: String,
        #[serde(default = "default_case_policy")]
        case_policy: CasePolicy,
        #[serde(default = "default_unicode_policy")]
        unicode_policy: UnicodePolicy,
        #[serde(default = "default_fp_chunk_size")]
        chunk_size: usize,
        #[serde(default)]
        max_bytes_per_file: Option<u64>,
        #[serde(default = "default_true")]
        fingerprint_files: bool,
        #[serde(default)]
        compare_pair: Option<(String, String)>,
    }

    fn default_case_policy() -> CasePolicy {
        CasePolicy::Sensitive
    }

    fn default_unicode_policy() -> UnicodePolicy {
        UnicodePolicy::ExactCodepoints
    }

    fn default_fp_chunk_size() -> usize {
        65_536
    }

    pub(super) fn run_identity_scan(payload: &Value) -> Result<Value, SdkError> {
        let req: IdentityScanPayload =
            serde_json::from_value(payload.clone()).map_err(|e| bad_payload("identity_scan", e))?;
        if req.chunk_size == 0 {
            return Err(bad_payload("identity_scan", "chunk_size must be positive"));
        }
        let root = Path::new(&req.root);
        let report = resolve_contained_identities(root, req.case_policy, req.unicode_policy)
            .map_err(|e| read_err("identity_scan", e))?;

        let mut fingerprints: BTreeMap<String, FingerprintReceipt> = BTreeMap::new();
        if req.fingerprint_files {
            let cancel = DirectoryCancel::new();
            for entry in &report.entries {
                if entry.status == IdentityStatus::Resolved && !entry.is_link {
                    let full = root.join(&entry.raw_rel);
                    if let Ok(meta) = fs::symlink_metadata(&full) {
                        if meta.is_file() {
                            let receipt = fingerprint_file(
                                &full,
                                req.chunk_size,
                                &cancel,
                                req.max_bytes_per_file,
                            );
                            fingerprints.insert(entry.raw_rel.clone(), receipt);
                        }
                    }
                }
            }
        }

        let identical_pair = req.compare_pair.as_ref().and_then(|(a, b)| {
            let ra = fingerprints.get(a)?;
            let rb = fingerprints.get(b)?;
            Some(can_treat_as_identical(ra, rb))
        });

        Ok(json!({
            "report": report,
            "fingerprints": fingerprints,
            "identical_pair": identical_pair,
        }))
    }

    #[derive(Deserialize)]
    struct ManifestSnapshotPayload {
        left_root: String,
        #[serde(default)]
        right_root: Option<String>,
        #[serde(default)]
        rules: ManifestRules,
        #[serde(default)]
        before_window: Option<Vec<(String, WindowStamp)>>,
        #[serde(default)]
        after_window: Option<Vec<(String, WindowStamp)>>,
    }

    pub(super) fn run_manifest_snapshot(payload: &Value) -> Result<Value, SdkError> {
        let req: ManifestSnapshotPayload = serde_json::from_value(payload.clone())
            .map_err(|e| bad_payload("manifest_snapshot", e))?;
        let left = build_manifest_from_scan(Path::new(&req.left_root), &req.rules)
            .map_err(|e| read_err("manifest_snapshot", e))?;
        let left_canonical =
            canonical_manifest_digest(left.format_version, &left.rules, &left.entries);
        let right = match &req.right_root {
            Some(path) => Some(
                build_manifest_from_scan(Path::new(path), &req.rules)
                    .map_err(|e| read_err("manifest_snapshot", e))?,
            ),
            None => None,
        };
        let can_claim_identical = right
            .as_ref()
            .map(|r| manifest_can_claim_identical(&left, r));
        let window_drift = match (&req.before_window, &req.after_window) {
            (Some(before), Some(after)) => Some(check_window_drift(before, after)),
            _ => None,
        };
        Ok(json!({
            "left": left,
            "left_canonical_digest": left_canonical,
            "right": right,
            "can_claim_identical": can_claim_identical,
            "window_drift": window_drift,
        }))
    }

    #[derive(Deserialize)]
    struct ReadCostInput {
        file_count: usize,
        change_density_bps: u32,
        warm_cache: bool,
        counters: PhaseByteCounters,
    }

    #[derive(Deserialize)]
    struct ReadAmplificationPayload {
        #[serde(default)]
        left_path: Option<String>,
        #[serde(default)]
        right_path: Option<String>,
        #[serde(default)]
        left_utf8: Option<String>,
        #[serde(default)]
        right_utf8: Option<String>,
        #[serde(default = "default_rel_path")]
        rel_path: String,
        #[serde(default = "default_verify_policy")]
        policy: VerifyPolicy,
        #[serde(default)]
        cached_left: Option<CachedFileMeta>,
        #[serde(default)]
        cached_right: Option<CachedFileMeta>,
        #[serde(default)]
        same_stamp_observed: bool,
        #[serde(default)]
        mid_walk_drifted: bool,
        #[serde(default)]
        permission_gap: bool,
        #[serde(default)]
        cost: Option<ReadCostInput>,
    }

    fn default_rel_path() -> String {
        "item.bin".to_string()
    }

    fn default_verify_policy() -> VerifyPolicy {
        VerifyPolicy::StrongReVerify
    }

    pub(super) fn run_read_amplification(payload: &Value) -> Result<Value, SdkError> {
        let req: ReadAmplificationPayload = serde_json::from_value(payload.clone())
            .map_err(|e| bad_payload("read_amplification", e))?;

        let left_bytes = match (req.left_path, req.left_utf8) {
            (Some(p), _) => Some(fs::read(&p).map_err(|e| read_err("read_amplification", e))?),
            (None, Some(s)) => Some(s.into_bytes()),
            (None, None) => None,
        };
        let right_bytes = match (req.right_path, req.right_utf8) {
            (Some(p), _) => Some(fs::read(&p).map_err(|e| read_err("read_amplification", e))?),
            (None, Some(s)) => Some(s.into_bytes()),
            (None, None) => None,
        };

        let (drift_check, sdk_compare, measured_cost) = match (&left_bytes, &right_bytes) {
            (Some(lb), Some(rb)) => {
                let drift = evaluate_cache_vs_strong(
                    lb,
                    rb,
                    &req.rel_path,
                    req.cached_left.as_ref(),
                    req.cached_right.as_ref(),
                    req.same_stamp_observed,
                    req.mid_walk_drifted,
                    req.permission_gap,
                    req.policy.clone(),
                );
                let sdk_req = crate::SdkRequest {
                    format: None,
                    request: CompareRequest::new(
                        "read-amp-compare",
                        &req.rel_path,
                        CompareMode::Exact,
                        SourceInput::new(format!("left/{}", req.rel_path))
                            .with_metadata(lb.len() as u64, None),
                        SourceInput::new(format!("right/{}", req.rel_path))
                            .with_metadata(rb.len() as u64, None),
                    ),
                    input: crate::CompareInput::Inline {
                        left: crate::ByteInput::bytes(lb),
                        right: crate::ByteInput::bytes(rb),
                    },
                };
                let resp = crate::compare(&sdk_req);
                let bytes_verdict = match &resp.outcome {
                    crate::CompareOutcome::Pair { result } => Some(result.bytes.verdict),
                    _ => None,
                };
                let sdk_summary = json!({
                    "status": resp.status,
                    "bytes_verdict": bytes_verdict,
                });
                let total_pair_bytes = (lb.len() as u64).saturating_add(rb.len() as u64);
                let auto_cost = compute_read_cost(
                    1,
                    u32::from(lb != rb) * 10_000,
                    matches!(req.policy, VerifyPolicy::DigestReuseIfClean),
                    PhaseByteCounters {
                        scan_bytes: 0,
                        prehash_bytes: 0,
                        pair_bytes: drift.read_bytes.max(total_pair_bytes),
                        post_verify_bytes: 0,
                        page_bytes: 0,
                        logical_tree_bytes: lb.len().max(rb.len()) as u64,
                    },
                );
                (Some(drift), Some(sdk_summary), Some(auto_cost))
            }
            _ => (None, None, None),
        };

        let read_cost = match req.cost {
            Some(c) => Some(compute_read_cost(
                c.file_count,
                c.change_density_bps,
                c.warm_cache,
                c.counters,
            )),
            None => measured_cost,
        };

        if read_cost.is_none() && drift_check.is_none() {
            return Err(bad_payload(
                "read_amplification",
                "provide left/right inputs or `cost` counters",
            ));
        }

        Ok(json!({
            "read_cost": read_cost,
            "drift_check": drift_check,
            "sdk_compare": sdk_compare,
        }))
    }

    #[derive(Deserialize)]
    struct IndexWatchPayload {
        #[serde(default)]
        left_root: Option<String>,
        #[serde(default)]
        right_root: Option<String>,
        #[serde(default)]
        store_dir: Option<String>,
        #[serde(default = "default_watch_root_label")]
        root_label: String,
        #[serde(default = "default_rule_version")]
        rule_version: String,
        #[serde(default = "default_epoch")]
        epoch: u64,
        #[serde(default)]
        events: Vec<WatchEvent>,
        #[serde(default)]
        inject_drop: bool,
        #[serde(default)]
        restart_detected: bool,
        #[serde(default)]
        samples: Vec<BenchmarkSample>,
    }

    fn default_watch_root_label() -> String {
        "watch-root".to_string()
    }

    fn default_rule_version() -> String {
        "rules/v1".to_string()
    }

    fn default_epoch() -> u64 {
        1
    }

    pub(super) fn run_index_watch(payload: &Value) -> Result<Value, SdkError> {
        let req: IndexWatchPayload =
            serde_json::from_value(payload.clone()).map_err(|e| bad_payload("index_watch", e))?;
        let mut ledger = if let Some(store_dir) = &req.store_dir {
            let (mut existing, _clean) = DirtyLedger::load_from_dir(Path::new(store_dir));
            if existing.checkpoint_epoch == 0 {
                existing = DirtyLedger::new(req.epoch);
            }
            existing
        } else {
            DirtyLedger::new(req.epoch)
        };

        for ev in req.events {
            ledger.record_event(ev);
        }
        if req.inject_drop {
            ledger.inject_drop();
        }

        let reconcile = match (&req.left_root, &req.right_root, &req.store_dir) {
            (Some(l), Some(r), Some(s)) => {
                let store_path = Path::new(s);
                let (mut state, _mode) = open_or_recover_store(store_path, &req.root_label);
                let out = reconcile_trees(
                    Path::new(l),
                    Path::new(r),
                    store_path,
                    &mut state,
                    &mut ledger,
                    req.restart_detected,
                    &req.rule_version,
                )
                .map_err(|e| read_err("index_watch", e))?;
                Some(out)
            }
            _ => {
                if let Some(store_dir) = &req.store_dir {
                    ledger
                        .save_to_dir(Path::new(store_dir))
                        .map_err(|e| read_err("index_watch", e))?;
                }
                None
            }
        };

        let enablement = evaluate_index_enablement(&req.samples);
        let decision_markdown = render_decision_markdown(&enablement, &req.samples);
        let _: IndexStoreState = IndexStoreState::new(&req.root_label);

        Ok(json!({
            "ledger": ledger,
            "reconcile": reconcile,
            "enablement": enablement,
            "decision_markdown": decision_markdown,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_delta_runs_without_directory_feature_and_unknown_op_fails() {
        let req_json = serde_json::json!({
            "op": "manifest_delta",
            "payload": {
                "left": {
                    "revision_label": "r1",
                    "entries": [
                        {
                            "path": "old.txt",
                            "kind": "File",
                            "size_bytes": 5,
                            "revision": "blake3:1111",
                            "conflict_key": "old.txt",
                            "reason": null
                        }
                    ],
                    "excluded_prefixes": [],
                    "unreadable_prefixes": [],
                    "incomplete_prefixes": []
                },
                "right": {
                    "revision_label": "r2",
                    "entries": [
                        {
                            "path": "new.txt",
                            "kind": "File",
                            "size_bytes": 5,
                            "revision": "blake3:1111",
                            "conflict_key": "new.txt",
                            "reason": null
                        }
                    ],
                    "excluded_prefixes": [],
                    "unreadable_prefixes": [],
                    "incomplete_prefixes": []
                }
            }
        });
        let raw_resp = execute_local_op_json(&req_json.to_string()).expect("valid JSON");
        let resp: LocalOpResponse = serde_json::from_str(&raw_resp).expect("decode response");
        assert!(resp.ok);
        assert!(resp.read_only);
        assert!(!resp.applicable);
        let result = resp.result.expect("result payload");
        assert_eq!(
            result["moves"]["deterministic_moves"][0]["left_path"],
            "old.txt"
        );
        assert_eq!(
            result["moves"]["deterministic_moves"][0]["right_path"],
            "new.txt"
        );

        let bad = execute_local_op(&LocalOpRequest {
            op: "nonexistent_op".to_string(),
            payload: Value::Null,
        });
        assert!(!bad.ok);
        assert!(bad.read_only);
        assert!(!bad.applicable);
        assert_eq!(bad.error.expect("error").code, SdkErrorCode::InvalidRequest);
    }

    #[test]
    fn session_report_runs_without_directory_feature() {
        let save_resp = execute_local_op(&LocalOpRequest {
            op: "session_report".to_string(),
            payload: json!({
                "action": "save",
                "session_id": "sess-local-op-1",
                "scope": "data/sample.csv",
                "left_utf8": "id,v\n1,a\n",
                "right_utf8": "id,v\n1,b\n",
                "rule_version": "rules-v1",
                "diagnostics": ["API_KEY=sk-secret-123"],
                "run_compare": true,
                "verify_replay": true
            }),
        });
        assert!(save_resp.ok, "{save_resp:?}");
        assert!(save_resp.read_only);
        assert!(!save_resp.applicable);
        let save_val = save_resp.result.expect("save result");
        assert_eq!(save_val["replay_verified"], true);
        assert_eq!(save_val["compare_status"], "completed");
        assert!(!save_val["session"]["authorized_refs"]
            .as_array()
            .unwrap()
            .is_empty());
        let session_val = save_val["session"].clone();
        assert!(!session_val.to_string().contains("sk-secret-123"));

        let replay_ok = execute_local_op(&LocalOpRequest {
            op: "session_report".to_string(),
            payload: json!({
                "action": "replay",
                "session": session_val.clone(),
                "left_utf8": "id,v\n1,a\n",
                "right_utf8": "id,v\n1,b\n",
                "active_rule_version": "rules-v1"
            }),
        });
        assert!(replay_ok.ok, "{replay_ok:?}");
        assert_eq!(replay_ok.result.expect("replay")["verified"], true);

        let replay_swap = execute_local_op(&LocalOpRequest {
            op: "session_report".to_string(),
            payload: json!({
                "action": "replay",
                "session": session_val,
                "left_utf8": "id,v\n1,CHANGED\n",
                "right_utf8": "id,v\n1,b\n",
                "active_rule_version": "rules-v1"
            }),
        });
        assert!(replay_swap.ok, "{replay_swap:?}");
        let swap_val = replay_swap.result.expect("swap replay");
        assert_eq!(swap_val["verified"], false);
        assert_eq!(swap_val["mismatch"], "replaced_original_content");
    }

    #[cfg(not(feature = "directory"))]
    #[test]
    fn directory_ops_report_unsupported_when_feature_disabled() {
        for op in [
            "watch_poll",
            "space_dups",
            "remote",
            "git_input",
            "identity_scan",
            "manifest_snapshot",
            "read_amplification",
            "index_watch",
        ] {
            let resp = execute_local_op(&LocalOpRequest {
                op: op.to_string(),
                payload: Value::Null,
            });
            assert!(!resp.ok);
            assert!(resp.read_only);
            assert!(!resp.applicable);
            assert_eq!(
                resp.error.expect("unsupported error").code,
                SdkErrorCode::UnsupportedFormat
            );
        }
    }

    #[cfg(feature = "directory")]
    #[test]
    fn directory_ops_watch_poll_space_dups_and_remote_fail_closed() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "diffspan_local_ops_test_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let watch_dir = root.join("watch");
        let cp_file = root.join("watch_cp.json");
        std::fs::create_dir_all(&watch_dir).expect("create watch dir");
        std::fs::write(watch_dir.join("a.txt"), b"alpha").expect("write a.txt");
        std::fs::write(watch_dir.join("b.txt"), b"alpha").expect("write b.txt");

        // 1. Real watch_poll init -> modify -> poll -> stop.
        let init_resp = execute_local_op(&LocalOpRequest {
            op: "watch_poll".to_string(),
            payload: json!({
                "root": watch_dir.to_string_lossy(),
                "checkpoint_path": cp_file.to_string_lossy(),
                "action": "init"
            }),
        });
        assert!(init_resp.ok, "{init_resp:?}");

        std::fs::write(watch_dir.join("a.txt"), b"alpha-v2").expect("modify a.txt");
        let poll_resp = execute_local_op(&LocalOpRequest {
            op: "watch_poll".to_string(),
            payload: json!({
                "root": watch_dir.to_string_lossy(),
                "checkpoint_path": cp_file.to_string_lossy(),
                "action": "poll"
            }),
        });
        assert!(poll_resp.ok, "{poll_resp:?}");
        let changes = poll_resp.result.expect("watch result")["changes"]
            .as_array()
            .expect("changes array")
            .clone();
        assert!(changes.iter().any(|c| c["rel_path"] == "a.txt"));

        // 2. Real space_dups on watch_dir (b.txt vs modified a.txt).
        std::fs::write(watch_dir.join("c.txt"), b"alpha").expect("write duplicate c.txt");
        let dups_resp = execute_local_op(&LocalOpRequest {
            op: "space_dups".to_string(),
            payload: json!({
                "root": watch_dir.to_string_lossy(),
                "verify_duplicates": true
            }),
        });
        assert!(dups_resp.ok, "{dups_resp:?}");
        let dups_val = dups_resp.result.expect("dups result");
        assert_eq!(dups_val["scan_complete"], true);
        assert_eq!(
            dups_val["duplicates"]["groups"].as_array().unwrap().len(),
            1
        );

        // 3. Removed `remote` object-store operation fails closed even with
        // the `directory` feature enabled.
        let remote_resp = execute_local_op(&LocalOpRequest {
            op: "remote".to_string(),
            payload: json!({
                "base_url": "http://127.0.0.1:1",
                "key": "item.txt"
            }),
        });
        assert!(!remote_resp.ok, "{remote_resp:?}");
        assert!(remote_resp.read_only);
        assert!(!remote_resp.applicable);
        assert!(remote_resp.result.is_none());
        let remote_err = remote_resp.error.expect("remote error");
        assert_eq!(remote_err.code, SdkErrorCode::UnsupportedFormat);
        assert_eq!(remote_err.format.as_deref(), Some("remote"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(feature = "directory")]
    #[test]
    fn directory_ops_identity_manifest_read_amp_and_index_watch() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "diffspan_local_ops_extra_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let left_dir = root.join("left");
        let right_dir = root.join("right");
        let store_dir = root.join("store");
        std::fs::create_dir_all(&left_dir).expect("create left dir");
        std::fs::create_dir_all(&right_dir).expect("create right dir");
        std::fs::create_dir_all(&store_dir).expect("create store dir");
        std::fs::write(left_dir.join("alpha.txt"), b"same-content").expect("write left alpha");
        std::fs::write(left_dir.join("beta.txt"), b"same-content").expect("write left beta");
        std::fs::write(right_dir.join("alpha.txt"), b"same-content").expect("write right alpha");
        std::fs::write(right_dir.join("beta.txt"), b"diff-content").expect("write right beta");

        // 1. identity_scan + fingerprint pair check.
        let id_resp = execute_local_op(&LocalOpRequest {
            op: "identity_scan".to_string(),
            payload: json!({
                "root": left_dir.to_string_lossy(),
                "case_policy": "sensitive",
                "unicode_policy": "exact_codepoints",
                "fingerprint_files": true,
                "compare_pair": ["alpha.txt", "beta.txt"]
            }),
        });
        assert!(id_resp.ok, "{id_resp:?}");
        let id_val = id_resp.result.expect("identity result");
        assert_eq!(id_val["identical_pair"], true);
        assert_eq!(id_val["report"]["entries"].as_array().unwrap().len(), 2);

        // 2. manifest_snapshot across identical vs differing trees.
        let man_same = execute_local_op(&LocalOpRequest {
            op: "manifest_snapshot".to_string(),
            payload: json!({
                "left_root": left_dir.to_string_lossy(),
                "right_root": left_dir.to_string_lossy()
            }),
        });
        assert!(man_same.ok, "{man_same:?}");
        assert_eq!(
            man_same.result.expect("manifest same")["can_claim_identical"],
            true
        );

        let man_diff = execute_local_op(&LocalOpRequest {
            op: "manifest_snapshot".to_string(),
            payload: json!({
                "left_root": left_dir.to_string_lossy(),
                "right_root": right_dir.to_string_lossy()
            }),
        });
        assert!(man_diff.ok, "{man_diff:?}");
        assert_eq!(
            man_diff.result.expect("manifest diff")["can_claim_identical"],
            false
        );

        // 3. read_amplification with real file pair + zero-denominator cost check.
        let ra_resp = execute_local_op(&LocalOpRequest {
            op: "read_amplification".to_string(),
            payload: json!({
                "left_path": left_dir.join("beta.txt").to_string_lossy(),
                "right_path": right_dir.join("beta.txt").to_string_lossy(),
                "rel_path": "beta.txt",
                "policy": "StrongReVerify",
                "same_stamp_observed": true
            }),
        });
        assert!(ra_resp.ok, "{ra_resp:?}");
        let ra_val = ra_resp.result.expect("read_amp result");
        assert_eq!(ra_val["drift_check"]["outcome"], "VerifiedDifferent");
        assert_eq!(ra_val["sdk_compare"]["bytes_verdict"], "different");

        let zero_den = execute_local_op(&LocalOpRequest {
            op: "read_amplification".to_string(),
            payload: json!({
                "cost": {
                    "file_count": 0,
                    "change_density_bps": 0,
                    "warm_cache": false,
                    "counters": {
                        "scan_bytes": 0,
                        "prehash_bytes": 0,
                        "pair_bytes": 0,
                        "post_verify_bytes": 0,
                        "page_bytes": 0,
                        "logical_tree_bytes": 0
                    }
                }
            }),
        });
        assert!(zero_den.ok, "{zero_den:?}");
        assert_eq!(
            zero_den.result.expect("zero den")["read_cost"]["amplification"],
            "ZeroDenominatorNotApplicable"
        );

        // 4. index_watch with WatchEvent + reconcile_trees + enablement evaluation.
        let iw_resp = execute_local_op(&LocalOpRequest {
            op: "index_watch".to_string(),
            payload: json!({
                "left_root": left_dir.to_string_lossy(),
                "right_root": right_dir.to_string_lossy(),
                "store_dir": store_dir.to_string_lossy(),
                "root_label": "extra-root",
                "rule_version": "rules/v1",
                "events": [
                    { "Modify": { "rel_path": "beta.txt" } }
                ],
                "samples": [
                    {
                        "label": "warm-1pct",
                        "density_label": "1-percent",
                        "cold": false,
                        "baseline_median_ms": 20.0,
                        "baseline_p95_ms": 25.0,
                        "candidate_median_ms": 5.0,
                        "candidate_p95_ms": 7.0,
                        "bytes_read_baseline": 1000,
                        "bytes_read_candidate": 100,
                        "first_result_ms": 2.0,
                        "fallback_cost_ms": 1.0
                    }
                ]
            }),
        });
        assert!(iw_resp.ok, "{iw_resp:?}");
        let iw_val = iw_resp.result.expect("index_watch result");
        assert_eq!(iw_val["enablement"]["decision"], "OnDemandOnly");
        assert!(iw_val["decision_markdown"]
            .as_str()
            .unwrap()
            .contains("# Index enablement decision"));
        assert_eq!(iw_val["reconcile"]["entries"].as_array().unwrap().len(), 2);

        let _ = std::fs::remove_dir_all(&root);
    }
}
