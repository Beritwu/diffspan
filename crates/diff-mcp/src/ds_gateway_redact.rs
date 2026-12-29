//! `@ds` MCP Gateway session-anchor registry, durable hunk receipts, and the
//! redacted `handle_ds_redact_context` tool backed by SDK impact and pack builders.
#![forbid(unsafe_code)]
#![warn(missing_docs)]
use diff_core::{ByteSpan, ContentRevision};
use diff_sdk::agent_context_guard::{
    extract_redacted_agent_text, redact_host_paths, validate_no_symlink_or_reparse_in_chain,
    verify_live_file_authorization_and_freshness_under_root, AgentRedactionOptions,
    LiveFileGuardOptions, NormalizedExpectedRevisions, StaleRevisionPolicy,
};
use diff_sdk::context_pack::{
    build_task_context_pack, ContextBudget, ContextCandidate, ContextCandidateKind, ContextSeed,
};
use diff_sdk::leak_text_scan::{scan_text_for_leaks, scan_with_redact_core};
use diff_sdk::multi_hop_impact::{
    verify_impact_with_reread, BridgeEdge, ImpactBudget, ImpactCandidate, ImpactHitStatus,
    ImpactObject, ImpactReviewRequest, ImpactVerifyBudget, IMPACT_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{fs, io::Write as _};
/// JSON-RPC failure tuple: code, message, optional structured data.
pub type RpcErr = (i64, String, Option<Value>);
const RECEIPTS_FILE: &str = "ds_hunk_receipts.json";
const SCAN_FILES: usize = 128;
const SCAN_FILE_BYTES: u64 = 256 * 1024;
const SCAN_RICH_DOC_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TOTAL_CORPUS_BYTES: usize = 32 * 1024 * 1024;
const MAX_WALK_DEPTH: usize = 32;
const SCAN_SKIP_DIRS: [&str; 10] = [
    ".git",
    "target",
    "_clean_export",
    "sanitized_exports",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
];
static RECEIPT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static GLOBAL_RECEIPT_SEQ: AtomicU64 = AtomicU64::new(0);

fn is_rich_doc_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "docx" | "xlsx" | "xlsm" | "pptx" | "pptm" | "pdf"
            )
        })
}

fn max_scan_bytes_for_path(path: &Path) -> u64 {
    if is_rich_doc_path(path) {
        SCAN_RICH_DOC_BYTES
    } else {
        SCAN_FILE_BYTES
    }
}

fn is_ooxml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "docx" | "xlsx" | "xlsm" | "pptx" | "pptm"
            )
        })
}

fn parse_receipt_artifact_pid(name: &str) -> Option<u32> {
    let prefix = format!(".{RECEIPTS_FILE}.");
    let rest = name.strip_prefix(prefix.as_str())?;
    let rest = rest
        .strip_suffix(".tmp")
        .or_else(|| rest.strip_suffix(".bak"))?;
    let (pid_text, seq_text) = rest.split_once('.')?;
    let pid = pid_text.parse::<u32>().ok()?;
    let _seq = seq_text.parse::<u64>().ok()?;
    Some(pid)
}

fn rel_posix(canon_root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(canon_root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn collect_candidate_paths(
    canon_root: &Path,
    start: &Path,
    limit: usize,
    skipped_files: &mut Vec<String>,
    coverage_incomplete: &mut bool,
) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    if limit == 0 {
        *coverage_incomplete = true;
        if let Some(rel) = rel_posix(canon_root, start) {
            skipped_files.push(rel);
        }
        return out;
    }
    if start != canon_root
        && validate_no_symlink_or_reparse_in_chain(start, Some(canon_root)).is_err()
    {
        *coverage_incomplete = true;
        if let Some(rel) = rel_posix(canon_root, start) {
            skipped_files.push(rel);
        }
        return out;
    }
    let Ok(meta) = fs::symlink_metadata(start) else {
        *coverage_incomplete = true;
        if let Some(rel) = rel_posix(canon_root, start) {
            skipped_files.push(rel);
        }
        return out;
    };
    if meta.file_type().is_symlink() {
        *coverage_incomplete = true;
        if let Some(rel) = rel_posix(canon_root, start) {
            skipped_files.push(rel);
        }
        return out;
    }
    if meta.file_type().is_file() {
        if let Some(rel) = rel_posix(canon_root, start) {
            out.push((rel, start.to_path_buf()));
        }
        return out;
    }
    if meta.file_type().is_dir() {
        walk_candidate_dir(
            canon_root,
            start,
            limit,
            0,
            skipped_files,
            coverage_incomplete,
            &mut out,
        );
    } else {
        *coverage_incomplete = true;
        if let Some(rel) = rel_posix(canon_root, start) {
            skipped_files.push(rel);
        }
    }
    out
}

fn walk_candidate_dir(
    canon_root: &Path,
    dir: &Path,
    limit: usize,
    depth: usize,
    skipped_files: &mut Vec<String>,
    coverage_incomplete: &mut bool,
    out: &mut Vec<(String, PathBuf)>,
) {
    if depth > MAX_WALK_DEPTH {
        *coverage_incomplete = true;
        if let Some(rel) = rel_posix(canon_root, dir) {
            skipped_files.push(rel);
        }
        return;
    }
    if out.len() >= limit {
        *coverage_incomplete = true;
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => {
            *coverage_incomplete = true;
            if let Some(rel) = rel_posix(canon_root, dir) {
                skipped_files.push(rel);
            }
            return;
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => paths.push(entry.path()),
            Err(_) => *coverage_incomplete = true,
        }
    }
    paths.sort();
    let mut more_entries = false;
    for path in paths {
        if out.len() >= limit {
            more_entries = true;
            break;
        }
        if validate_no_symlink_or_reparse_in_chain(&path, Some(canon_root)).is_err() {
            *coverage_incomplete = true;
            if let Some(rel) = rel_posix(canon_root, &path) {
                skipped_files.push(rel);
            }
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            *coverage_incomplete = true;
            if let Some(rel) = rel_posix(canon_root, &path) {
                skipped_files.push(rel);
            }
            continue;
        };
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            *coverage_incomplete = true;
            if let Some(rel) = rel_posix(canon_root, &path) {
                skipped_files.push(rel);
            }
            continue;
        }
        if file_type.is_dir() {
            let skip_dir = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| SCAN_SKIP_DIRS.contains(&name));
            if skip_dir {
                continue;
            }
            walk_candidate_dir(
                canon_root,
                &path,
                limit,
                depth + 1,
                skipped_files,
                coverage_incomplete,
                out,
            );
        } else if file_type.is_file() {
            if let Some(rel) = rel_posix(canon_root, &path) {
                out.push((rel, path));
            }
        } else {
            *coverage_incomplete = true;
            if let Some(rel) = rel_posix(canon_root, &path) {
                skipped_files.push(rel);
            }
        }
    }
    if more_entries {
        *coverage_incomplete = true;
    }
}
/// Classification of a session anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorKind {
    /// Redacted secret material (credentials, tokens, paths).
    Secret,
    /// Redacted sensitive entity (business or personal identifier).
    Entity,
}
/// One committed hunk tracked by a write-rehydration receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedHunkRecord {
    /// Stable hunk identifier.
    pub hunk_id: String,
    /// Start line in the before text.
    pub old_start: usize,
    /// End line in the before text.
    pub old_end: usize,
    /// Start line in the after text.
    pub new_start: usize,
    /// End line in the after text.
    pub new_end: usize,
    /// Lines removed from the before text.
    pub before_lines: Vec<String>,
    /// Lines inserted into the after text.
    pub after_lines: Vec<String>,
    /// Whether this hunk was later reverted.
    pub reverted: bool,
}
/// Durable receipt describing one write rehydrated from session anchors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteRehydratedReceipt {
    /// Stable receipt identifier.
    pub receipt_id: String,
    /// Repository-relative path of the written file.
    pub rel_path: String,
    /// Plan identifier that produced the write.
    pub plan_id: String,
    /// Digest of the plan that produced the write.
    pub plan_digest: String,
    /// File text before the write.
    pub before_text: String,
    /// File text after the write.
    pub after_text: String,
    /// File text observed at receipt time.
    pub current_text: String,
    /// Committed hunks recorded for the write.
    pub hunks: Vec<CommittedHunkRecord>,
    /// Whether the write was committed.
    pub committed: bool,
    /// Content revision digest of the raw before text (empty for legacy receipts).
    #[serde(default)]
    pub before_digest: String,
    /// Content revision digest of the raw after text (empty for legacy receipts).
    #[serde(default)]
    pub after_digest: String,
    /// Content revision digest of the current raw text (empty for legacy receipts).
    #[serde(default)]
    pub current_digest: String,
    /// Optional pre-commit `HistoryVault` snapshot identifier.
    #[serde(default)]
    pub history_snapshot_id: Option<String>,
}
#[derive(Default, Serialize, Deserialize)]
struct ReceiptFile {
    next_receipt_seq: u64,
    receipts: BTreeMap<String, WriteRehydratedReceipt>,
}
/// Single-use host approval grant bound to one plan digest and host signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostApprovalGrant {
    /// Plan digest this grant authorizes.
    pub(crate) plan_digest: String,
    /// Host signer recorded when the grant was issued.
    pub(crate) host_signer: String,
}
/// Per-session `@ds` Gateway state: anchors, receipts and optional state dir.
#[derive(Debug, Clone, Default)]
pub struct DsGatewayState {
    /// Raw secret/entity to deterministic anchor map.
    pub secret_to_anchor: BTreeMap<String, String>,
    /// Deterministic anchor to raw secret/entity map (engine memory only).
    pub anchor_to_secret: BTreeMap<String, String>,
    /// Kind of every allocated anchor.
    pub anchor_kinds: BTreeMap<String, AnchorKind>,
    /// Next numeric secret sequence value.
    pub next_secret_seq: u64,
    /// Next numeric entity sequence value.
    pub next_entity_seq: u64,
    /// Next numeric receipt sequence value.
    pub next_receipt_seq: u64,
    /// Durable receipts keyed by receipt id.
    pub receipts: BTreeMap<String, WriteRehydratedReceipt>,
    /// Optional state directory for receipt persistence.
    pub state_dir: Option<PathBuf>,
    /// Single-use host approval grants keyed by CSPRNG token (runtime only).
    pub(crate) pending_host_approvals: BTreeMap<String, HostApprovalGrant>,
    /// Non-fatal warning from the most recent receipt persist (for example, a
    /// post-commit backup cleanup failure that must not fail a committed write).
    pub last_persist_warning: Option<String>,
}
fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}
fn rpc_err(code: i64, message: impl Into<String>) -> RpcErr {
    (code, message.into(), None)
}
impl DsGatewayState {
    /// Load state with receipts from `<state_dir>/ds_hunk_receipts.json` when present, regular (non-symlink) and valid JSON.
    pub fn load(state_dir: Option<PathBuf>) -> Self {
        let mut state = Self {
            state_dir,
            ..Self::default()
        };
        let Some(dir) = state.state_dir.clone() else {
            return state;
        };
        if !is_symlink(&dir) {
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                        continue;
                    };
                    let Some(pid) = parse_receipt_artifact_pid(name) else {
                        continue;
                    };
                    if diff_sdk::dsvault_container::is_process_pid_alive(pid) {
                        continue;
                    }
                    if let Ok(meta) = fs::symlink_metadata(&path) {
                        if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                            let _ = fs::remove_file(&path);
                        }
                    }
                }
            }
        }
        if !is_symlink(&dir) && !is_symlink(&dir.join(RECEIPTS_FILE)) {
            if let Ok(text) = fs::read_to_string(dir.join(RECEIPTS_FILE)) {
                if let Ok(saved) = serde_json::from_str::<ReceiptFile>(&text) {
                    state.next_receipt_seq =
                        saved.next_receipt_seq.max(saved.receipts.len() as u64);
                    state.receipts = saved.receipts;
                    let (mut next_secret, mut next_entity, mut kinds) =
                        (0u64, 0u64, BTreeMap::new());
                    for receipt in state.receipts.values() {
                        for anchor_text in [
                            receipt.before_text.as_str(),
                            receipt.after_text.as_str(),
                            receipt.current_text.as_str(),
                        ] {
                            scan_anchor_sequence(
                                anchor_text,
                                &mut next_secret,
                                &mut next_entity,
                                &mut kinds,
                            );
                        }
                        for hunk in &receipt.hunks {
                            for line in hunk.before_lines.iter().chain(hunk.after_lines.iter()) {
                                scan_anchor_sequence(
                                    line,
                                    &mut next_secret,
                                    &mut next_entity,
                                    &mut kinds,
                                );
                            }
                        }
                    }
                    state.next_secret_seq = state.next_secret_seq.max(next_secret);
                    state.next_entity_seq = state.next_entity_seq.max(next_entity);
                    for (anchor, kind) in kinds {
                        state.anchor_kinds.entry(anchor).or_insert(kind);
                    }
                }
            }
        }
        state
    }
    /// Persist receipts atomically with owner-only permissions and zero-raw-leak scrubbing.
    pub fn persist_receipts(&self) -> Result<(), RpcErr> {
        let mut state = self.clone();
        state.persist_receipts_in_place()
    }
    /// In-place variant of [`Self::persist_receipts`] so newly discovered anchors stay registered.
    pub(crate) fn persist_receipts_in_place(&mut self) -> Result<(), RpcErr> {
        let pid = std::process::id();
        let seq = RECEIPT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        self.persist_receipts_with_ops(
            pid,
            seq,
            diff_sdk::dsvault_container::restrict_owner_only_permissions,
            |bak, target| fs::rename(bak, target),
        )
    }

    fn persist_receipts_with_ops<FRestrict, FRollback>(
        &mut self,
        pid: u32,
        seq: u64,
        post_rename_restrict: FRestrict,
        rollback_rename: FRollback,
    ) -> Result<(), RpcErr>
    where
        FRestrict: Fn(&Path) -> std::io::Result<()>,
        FRollback: Fn(&Path, &Path) -> std::io::Result<()>,
    {
        let Some(dir) = self.state_dir.clone() else {
            return Ok(());
        };
        let fail = |what: &str, e: std::io::Error| {
            let message = format!("{what}: {e}");
            rpc_err(-32603, redact_host_paths(&message))
        };
        if is_symlink(&dir) {
            return Err(rpc_err(-32603, "refusing symlinked state_dir"));
        }
        fs::create_dir_all(&dir).map_err(|e| fail("create state_dir failed", e))?;
        validate_no_symlink_or_reparse_in_chain(&dir, None).map_err(|e| {
            rpc_err(
                -32603,
                redact_host_paths(&format!("refusing reparse state_dir: {}", e.message)),
            )
        })?;
        let target = dir.join(RECEIPTS_FILE);
        let tmp = dir.join(format!(".{RECEIPTS_FILE}.{pid}.{seq}.tmp"));
        let bak = dir.join(format!(".{RECEIPTS_FILE}.{pid}.{seq}.bak"));
        for (path, label) in [
            (&target, "receipt path"),
            (&tmp, "tmp receipt path"),
            (&bak, "backup receipt path"),
        ] {
            validate_no_symlink_or_reparse_in_chain(path, Some(&dir)).map_err(|e| {
                rpc_err(
                    -32603,
                    redact_host_paths(&format!("refusing reparse {label}: {}", e.message)),
                )
            })?;
        }
        let json_text = serde_json::to_string(&ReceiptFile {
            next_receipt_seq: self.next_receipt_seq,
            receipts: self.receipts.clone(),
        })
        .map_err(|e| rpc_err(-32603, format!("serialize receipts failed: {e}")))?;
        let scrubbed = self.ensure_zero_raw_leak(&json_text)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| fail("create tmp failed", e))?;
        if let Err(e) = diff_sdk::dsvault_container::restrict_owner_only_permissions(&tmp) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(fail("restrict tmp permissions failed", e));
        }
        let write_result = file
            .write_all(scrubbed.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(fail("write tmp failed", e));
        }
        let target_meta = fs::symlink_metadata(&target).ok();
        let target_is_regular = matches!(
            target_meta.as_ref(),
            Some(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file()
        );
        let mut bak_created = false;
        if target_is_regular {
            if let Err(e) =
                diff_sdk::dsvault_container::copy_file_to_new_restricted_backup(&target, &bak)
            {
                let _ = fs::remove_file(&tmp);
                return Err(rpc_err(
                    -32603,
                    redact_host_paths(&format!("backup target failed: {e}")),
                ));
            }
            bak_created = true;
        }
        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            if bak_created {
                let _ = fs::remove_file(&bak);
            }
            return Err(fail("rename tmp failed", e));
        }
        if let Err(e) = post_rename_restrict(&target) {
            if bak_created {
                return match rollback_rename(&bak, &target) {
                    Ok(()) => Err(rpc_err(
                        -32603,
                        redact_host_paths(&format!(
                            "restrict receipt permissions failed (restored backup): {e}"
                        )),
                    )),
                    Err(rb_err) => Err(rpc_err(
                        -32603,
                        redact_host_paths(&format!(
                            "restrict receipt permissions failed: {e}; backup rollback failed (backup preserved): {rb_err}"
                        )),
                    )),
                };
            }
            return Err(fail("restrict receipt permissions failed", e));
        }
        self.last_persist_warning = None;
        if bak_created {
            if let Err(e) = fs::remove_file(&bak) {
                self.last_persist_warning = Some(redact_host_paths(&format!(
                    "post-commit backup cleanup failed (will be swept on load): {e}"
                )));
            }
        }
        Ok(())
    }
    /// Issue an unforgeable single-use host approval token bound to `plan_digest`.
    pub fn issue_host_approval(&mut self, plan_digest: &str, host_signer: &str) -> String {
        let token = diff_sdk::dsvault_container::generate_random_token_hex();
        self.pending_host_approvals.insert(
            token.clone(),
            HostApprovalGrant {
                plan_digest: plan_digest.to_string(),
                host_signer: host_signer.to_string(),
            },
        );
        token
    }
    /// Consume a single-use host approval token, returning the bound host signer only on exact plan-digest match.
    pub(crate) fn consume_host_approval(
        &mut self,
        token: &str,
        expected_plan_digest: &str,
    ) -> Option<String> {
        let grant = self.pending_host_approvals.remove(token)?;
        (grant.plan_digest == expected_plan_digest).then_some(grant.host_signer)
    }
    /// Learn a recovered anchor-to-raw mapping in memory, failing closed on conflicts.
    pub(crate) fn learn_anchor(&mut self, anchor: &str, raw: &str) -> Result<(), RpcErr> {
        if !is_ds_anchor_token(anchor) || raw.is_empty() {
            return Err(rpc_err(-32603, "invalid recovered anchor mapping"));
        }
        if self.anchor_to_secret.contains_key(anchor) {
            return match self.anchor_to_secret.get(anchor) {
                Some(existing) if existing == raw => Ok(()),
                _ => Err(rpc_err(-32603, "conflicting recovered anchor value")),
            };
        }
        self.anchor_to_secret
            .insert(anchor.to_string(), raw.to_string());
        self.secret_to_anchor
            .entry(raw.to_string())
            .or_insert_with(|| anchor.to_string());
        let mut next_secret = self.next_secret_seq;
        let mut next_entity = self.next_entity_seq;
        let mut kinds = BTreeMap::new();
        scan_anchor_sequence(anchor, &mut next_secret, &mut next_entity, &mut kinds);
        self.next_secret_seq = self.next_secret_seq.max(next_secret);
        self.next_entity_seq = self.next_entity_seq.max(next_entity);
        let kind = if anchor.starts_with("<<DS:ENTITY_") {
            AnchorKind::Entity
        } else {
            AnchorKind::Secret
        };
        self.anchor_kinds.entry(anchor.to_string()).or_insert(kind);
        Ok(())
    }
    /// Register `raw` under `kind`, returning its deterministic anchor; empty input returns an empty string.
    pub fn register_anchor(&mut self, kind: AnchorKind, raw: &str) -> String {
        if raw.is_empty() {
            return String::new();
        }
        if let Some(anchor) = self.secret_to_anchor.get(raw) {
            return anchor.clone();
        }
        let (seq, label) = match kind {
            AnchorKind::Secret => (&mut self.next_secret_seq, "SECRET"),
            AnchorKind::Entity => (&mut self.next_entity_seq, "ENTITY"),
        };
        *seq += 1;
        let anchor = format!("<<DS:{label}_{:03}>>", *seq);
        self.secret_to_anchor
            .insert(raw.to_string(), anchor.clone());
        self.anchor_to_secret
            .insert(anchor.clone(), raw.to_string());
        self.anchor_kinds.insert(anchor.clone(), kind);
        anchor
    }
    /// Redact scan leaks, quoted env/token secrets, extra secrets and entities in one pass; replacements are never rescanned.
    pub fn redact_text(
        &mut self,
        text: &str,
        extra_secrets: &[String],
        extra_entities: &[String],
    ) -> String {
        let mut found = Vec::new();
        scan_gateway_leaks("ds_gateway", text, &mut found);
        detect_quoted_secrets(text, &mut found);
        normalize_gateway_leaks(&mut found);
        for raw in &found {
            self.register_anchor(AnchorKind::Secret, raw);
        }
        for raw in extra_secrets {
            self.register_anchor(AnchorKind::Secret, raw);
        }
        for raw in extra_entities {
            self.register_anchor(AnchorKind::Entity, raw);
        }
        self.replace_known_anchors(text)
    }
    fn replace_known_anchors(&self, text: &str) -> String {
        let mut pairs: Vec<_> = self
            .secret_to_anchor
            .iter()
            .filter(|(raw, _)| !raw.is_empty())
            .collect();
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
        let (mut out, mut i) = (String::with_capacity(text.len()), 0usize);
        while i < text.len() {
            if let Some((raw, anchor)) = pairs
                .iter()
                .find(|(raw, _)| text[i..].starts_with(raw.as_str()))
            {
                out.push_str(anchor);
                i += raw.len();
            } else {
                let ch = text[i..].chars().next().unwrap_or('\u{fffd}');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }
    /// Rehydrate `<<DS:[A-Z0-9_]+>>` anchors from engine memory; unknown anchors fail closed with `-32602`.
    pub fn rehydrate_text(&self, anchored: &str) -> Result<String, RpcErr> {
        let (mut out, mut rest) = (String::with_capacity(anchored.len()), anchored);
        while let Some(start) = rest.find("<<DS:") {
            out.push_str(&rest[..start]);
            let after = &rest[start..];
            let Some(end) = after.find(">>") else {
                out.push_str(after);
                return Ok(out);
            };
            let token = &after[..end + 2];
            let inner = &token[5..token.len() - 2];
            if !inner.is_empty()
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                let Some(secret) = self.anchor_to_secret.get(token) else {
                    return Err(rpc_err(-32602, format!("Unknown session anchor: {token}")));
                };
                out.push_str(secret);
            } else {
                out.push_str(token);
            }
            rest = &after[end + 2..];
        }
        out.push_str(rest);
        Ok(out)
    }
    /// Fail closed unless outbound text carries zero raw registered secrets and zero scan leaks.
    ///
    /// JSON input is scrubbed structurally through [`Self::ensure_zero_raw_leak_value`]
    /// and re-serialized, preserving valid JSON syntax. Non-JSON input is checked
    /// line by line with session anchors masked before scanning.
    pub fn ensure_zero_raw_leak(&mut self, serialized_out: &str) -> Result<String, RpcErr> {
        if let Ok(mut value) = serde_json::from_str::<Value>(serialized_out) {
            self.ensure_zero_raw_leak_value(&mut value)?;
            let serialized = serde_json::to_string(&value)
                .map_err(|e| rpc_err(-32603, format!("serialize gateway output failed: {e}")))?;
            if self.contains_registered_secret(&serialized) {
                return Err(rpc_err(-32603, "Raw secret leak blocked by @ds gateway"));
            }
            return Ok(serialized);
        }
        let mut out = String::with_capacity(serialized_out.len());
        for segment in serialized_out.split_inclusive('\n') {
            let (line, newline) = match segment.strip_suffix('\n') {
                Some(line) => (line, "\n"),
                None => (segment, ""),
            };
            out.push_str(&self.scrub_plain_line(line)?);
            out.push_str(newline);
        }
        if self.contains_registered_secret(&out) {
            return Err(rpc_err(-32603, "Raw secret leak blocked by @ds gateway"));
        }
        Ok(out)
    }
    /// Recursively scrub and verify every string value and object key inside `value`, failing closed with `-32603` if a raw registered secret or genuine scan leak remains.
    pub fn ensure_zero_raw_leak_value(&mut self, value: &mut Value) -> Result<(), RpcErr> {
        self.ensure_zero_raw_leak_value_at(value, None)
    }
    fn ensure_zero_raw_leak_value_at(
        &mut self,
        value: &mut Value,
        parent_key: Option<&str>,
    ) -> Result<(), RpcErr> {
        match value {
            Value::String(text) => {
                if is_cryptographic_digest_literal(text) {
                    Ok(())
                } else {
                    self.scrub_output_string(text)
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.ensure_zero_raw_leak_value_at(item, None)?;
                }
                Ok(())
            }
            Value::Object(map) => {
                let original = std::mem::take(map);
                let mut rebuilt = serde_json::Map::new();
                let receipts_map = parent_key == Some("receipts");
                for (mut key, mut entry) in original {
                    if receipts_map {
                        if self.contains_registered_secret(&key) {
                            return Err(rpc_err(-32603, "Raw secret leak blocked by @ds gateway"));
                        }
                        if !is_valid_opaque_integrity_value("receipt_id", &key) {
                            self.scrub_output_string(&mut key)?;
                        }
                    } else {
                        self.scrub_output_string(&mut key)?;
                    }
                    let mut opaque_checked = false;
                    if is_opaque_integrity_field(&key) {
                        if let Some(text) = entry.as_str() {
                            if self.contains_registered_secret(text) {
                                return Err(rpc_err(
                                    -32603,
                                    "Raw secret leak blocked by @ds gateway",
                                ));
                            }
                            if is_valid_opaque_integrity_value(&key, text) {
                                opaque_checked = true;
                            }
                        }
                    }
                    if !opaque_checked {
                        self.ensure_zero_raw_leak_value_at(&mut entry, Some(&key))?;
                    }
                    if rebuilt.insert(key, entry).is_some() {
                        return Err(rpc_err(
                            -32603,
                            "duplicate object key after gateway scrubbing",
                        ));
                    }
                }
                *map = rebuilt;
                Ok(())
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        }
    }
    fn contains_registered_secret(&self, text: &str) -> bool {
        self.anchor_to_secret
            .values()
            .any(|secret| !secret.is_empty() && text.contains(secret.as_str()))
    }
    fn scrub_output_string(&mut self, text: &mut String) -> Result<(), RpcErr> {
        if text.is_empty() {
            return Ok(());
        }
        let known = self.contains_registered_secret(text);
        let mut leftover = Vec::new();
        scan_gateway_leaks("ds_gateway_out", text, &mut leftover);
        if known || !leftover.is_empty() {
            for token in &leftover {
                if !self.anchor_to_secret.values().any(|s| s == token) {
                    self.register_anchor(AnchorKind::Secret, token);
                }
            }
            let redacted = self.redact_text(text, &[], &[]);
            *text = redacted;
        }
        let mut residual = Vec::new();
        scan_gateway_leaks("ds_gateway_out", text, &mut residual);
        if self.contains_registered_secret(text) || !residual.is_empty() {
            return Err(rpc_err(-32603, "Raw secret leak blocked by @ds gateway"));
        }
        Ok(())
    }
    fn scrub_plain_line(&mut self, line: &str) -> Result<String, RpcErr> {
        let known = self.contains_registered_secret(line);
        let mut leftover = Vec::new();
        scan_gateway_leaks("ds_gateway_out", line, &mut leftover);
        let mut scrubbed = line.to_string();
        if known || !leftover.is_empty() {
            for token in &leftover {
                if !self.anchor_to_secret.values().any(|s| s == token) {
                    self.register_anchor(AnchorKind::Secret, token);
                }
            }
            scrubbed = self.replace_known_anchors(&scrubbed);
        }
        let mut residual = Vec::new();
        scan_gateway_leaks("ds_gateway_out", &scrubbed, &mut residual);
        if self.contains_registered_secret(&scrubbed) || !residual.is_empty() {
            return Err(rpc_err(-32603, "Raw secret leak blocked by @ds gateway"));
        }
        Ok(scrubbed)
    }
    /// Allocate the next durable receipt identifier (`ds_rcpt_000001`, ...).
    pub fn next_receipt_id(&mut self) -> String {
        let mut observed = GLOBAL_RECEIPT_SEQ.load(std::sync::atomic::Ordering::Relaxed);
        loop {
            let next = observed.max(self.next_receipt_seq).saturating_add(1);
            match GLOBAL_RECEIPT_SEQ.compare_exchange_weak(
                observed,
                next,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.next_receipt_seq = next;
                    return format!("ds_rcpt_{next:06}");
                }
                Err(current) => observed = current,
            }
        }
    }
}
/// Whether `token` is a syntactically valid `<<DS:[A-Z0-9_]+>>` session anchor.
pub(crate) fn is_ds_anchor_token(token: &str) -> bool {
    let Some(inner) = token
        .strip_prefix("<<DS:")
        .and_then(|t| t.strip_suffix(">>"))
    else {
        return false;
    };
    !inner.is_empty()
        && inner
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}
fn is_opaque_integrity_field(key: &str) -> bool {
    key.ends_with("_digest")
        || key == "history_snapshot_id"
        || key == "receipt_id"
        || key == "approval_id"
}

fn is_valid_opaque_integrity_value(key: &str, value: &str) -> bool {
    if key.ends_with("_digest") {
        return is_cryptographic_digest_literal(value);
    }
    if key == "receipt_id" {
        return value.strip_prefix("ds_rcpt_").is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
        });
    }
    if key == "approval_id" {
        return value.strip_prefix("ds_appr_").is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        });
    }
    if key == "history_snapshot_id" {
        if let Some(rest) = value.strip_prefix("anchor-") {
            return has_two_ascii_segments(rest, b'-', |b| b.is_ascii_digit());
        }
        if let Some(rest) = value.strip_prefix("ds_gw_") {
            return has_two_ascii_segments(rest, b'_', |b| b.is_ascii_hexdigit());
        }
        return false;
    }
    false
}

fn has_two_ascii_segments(rest: &str, separator: u8, predicate: fn(u8) -> bool) -> bool {
    let Some((left, right)) = rest.split_once(separator as char) else {
        return false;
    };
    !left.is_empty()
        && !right.is_empty()
        && left.bytes().all(predicate)
        && right.bytes().all(predicate)
}
fn scan_anchor_sequence(
    text: &str,
    next_secret_seq: &mut u64,
    next_entity_seq: &mut u64,
    anchor_kinds: &mut BTreeMap<String, AnchorKind>,
) {
    for anchor in extract_anchors(text) {
        let Some(inner) = anchor
            .strip_prefix("<<DS:")
            .and_then(|value| value.strip_suffix(">>"))
        else {
            continue;
        };
        let Some((label, number)) = inner.rsplit_once('_') else {
            continue;
        };
        let Ok(sequence) = number.parse::<u64>() else {
            continue;
        };
        match label {
            "SECRET" => *next_secret_seq = (*next_secret_seq).max(sequence),
            "ENTITY" => *next_entity_seq = (*next_entity_seq).max(sequence),
            _ => continue,
        }
        let kind = if label == "ENTITY" {
            AnchorKind::Entity
        } else {
            AnchorKind::Secret
        };
        anchor_kinds.entry(anchor).or_insert(kind);
    }
}

fn is_ds_anchor_value(value: &str) -> bool {
    if value.starts_with("<<DS:") && value.ends_with(">>") {
        return true;
    }
    let trimmed = value.trim();
    !trimmed.is_empty() && trimmed.split_whitespace().all(is_ds_anchor_token)
}
fn mask_anchors_for_scan(text: &str) -> String {
    let (mut out, mut rest) = (String::with_capacity(text.len()), text);
    while let Some(start) = rest.find("<<DS:") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let Some(end) = after.find(">>") else {
            out.push_str(after);
            return out;
        };
        let token = &after[..end + 2];
        out.push_str(if is_ds_anchor_token(token) {
            "<DS>"
        } else {
            token
        });
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}
fn is_genuine_leak_token(token: &str) -> bool {
    let trimmed = token.trim();
    !trimmed.is_empty()
        && !trimmed.contains("<<DS:")
        && !trimmed.contains("<DS>")
        && !trimmed.contains("<REDACTED>")
        && !trimmed.contains("[REDACTED]")
}

fn scan_gateway_leaks(location: &str, text: &str, out: &mut Vec<String>) {
    let masked = mask_anchors_for_scan(text);
    let _ = scan_text_for_leaks(location, &masked, out);
    for hit in scan_with_redact_core(&masked) {
        let normalized = hit
            .matched
            .trim()
            .trim_matches(|ch| ch == '"' || ch == '\'');
        if !normalized.is_empty() && !is_placeholder_leak(normalized) {
            out.push(normalized.to_string());
        }
    }
    normalize_gateway_leaks(out);
}

fn is_placeholder_leak(token: &str) -> bool {
    let trimmed = token.trim();
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "<ds>" | "<redacted>" | "[redacted]" | "redacted" | "none" | "null"
    ) || trimmed.contains("<<DS:")
        || trimmed.contains("<DS>")
        || trimmed.contains("<REDACTED>")
        || trimmed.contains("[REDACTED]")
}

fn normalize_gateway_leaks(tokens: &mut Vec<String>) {
    let mut normalized: Vec<String> = Vec::new();
    for token in tokens.drain(..) {
        let token = token
            .trim()
            .trim_matches(|ch| ch == '"' || ch == '\'')
            .to_string();
        if !is_genuine_leak_token(&token) || is_placeholder_leak(&token) {
            continue;
        }
        if normalized.iter().any(|existing| {
            existing == &token
                || existing.contains(token.as_str())
                || token.contains(existing.as_str())
        }) {
            continue;
        }
        normalized.push(token);
    }
    *tokens = normalized;
}

fn detect_quoted_secrets(text: &str, out: &mut Vec<String>) {
    const MARKERS: [&str; 4] = ["PASSWORD", "SECRET", "API_KEY", "TOKEN"];
    for line in text.lines() {
        if let Some((lhs, rhs)) = line.split_once('=') {
            if MARKERS
                .iter()
                .any(|m| lhs.to_ascii_uppercase().contains(*m))
            {
                for q in ['"', '\''] {
                    if let Some((inner, _)) =
                        rhs.trim().strip_prefix(q).and_then(|v| v.split_once(q))
                    {
                        if !inner.is_empty() && !is_ds_anchor_value(inner) {
                            out.push(inner.to_string());
                        }
                    }
                }
            }
        }
        for prefix in ["sk_", "ghp_"] {
            let mut rest = line;
            while let Some(pos) = rest.find(prefix) {
                let after = &rest[pos..];
                let len = after
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-'))
                    .count();
                if len > prefix.len() {
                    let token = &after[..len];
                    if !is_ds_anchor_value(token) {
                        out.push(token.to_string());
                    }
                }
                rest = &after[if len > prefix.len() {
                    len
                } else {
                    prefix.len()
                }..];
            }
        }
    }
}
/// Resolve a relative path under `canon_root`, rejecting empty paths, `..`, root/prefix components, symlinks and canonical escapes with `-32602`.
pub fn resolve_within_root(canon_root: &Path, raw: &str) -> Result<PathBuf, RpcErr> {
    if raw.trim().is_empty() {
        return Err(rpc_err(-32602, "invalid path: empty"));
    }
    let mut cur = canon_root.to_path_buf();
    for comp in Path::new(raw).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                cur.push(part);
                if is_symlink(&cur) {
                    return Err(rpc_err(
                        -32602,
                        redact_host_paths(&format!("invalid path: symlink `{raw}`")),
                    ));
                }
                if validate_no_symlink_or_reparse_in_chain(&cur, Some(canon_root)).is_err() {
                    return Err(rpc_err(
                        -32602,
                        redact_host_paths(&format!("invalid path: reparse point in `{raw}`")),
                    ));
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(rpc_err(
                    -32602,
                    redact_host_paths(&format!("invalid path: `{raw}` escapes root")),
                ))
            }
        }
    }
    let canon = fs::canonicalize(&cur).map_err(|e| {
        rpc_err(
            -32602,
            redact_host_paths(&format!("invalid path `{raw}`: {e}")),
        )
    })?;
    if !canon.starts_with(canon_root) {
        return Err(rpc_err(
            -32602,
            redact_host_paths(&format!("invalid path: `{raw}` escapes root")),
        ));
    }
    Ok(canon)
}
fn read_utf8_file(
    canon_root: &Path,
    path: &Path,
    meta: &fs::Metadata,
    max_bytes: u64,
) -> Option<(String, String)> {
    if meta.len() > max_bytes {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if bytes.len() as u64 > max_bytes {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    let rel = path
        .strip_prefix(canon_root)
        .ok()?
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    (!rel.is_empty()).then_some((rel, text))
}
/// Collect bounded UTF-8 files under `start`, skipping `.git`, `target`, symlinks, oversized and binary files; sorted by relative POSIX path.
pub fn collect_utf8_files(
    canon_root: &Path,
    start: &Path,
    max_files: usize,
    max_bytes: u64,
) -> Vec<(String, String)> {
    let (mut out, mut stack): (BTreeMap<String, String>, Vec<PathBuf>) =
        (BTreeMap::new(), Vec::new());
    if max_files == 0 || is_symlink(start) {
        return Vec::new();
    }
    let Ok(meta) = fs::symlink_metadata(start) else {
        return Vec::new();
    };
    if meta.file_type().is_file() {
        if let Some((rel, text)) = read_utf8_file(canon_root, start, &meta, max_bytes) {
            out.insert(rel, text);
        }
        return out.into_iter().collect();
    }
    if !meta.is_dir() {
        return Vec::new();
    }
    stack.push(start.to_path_buf());
    while let Some(dir) = stack.pop() {
        if out.len() >= max_files {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if out.len() >= max_files {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name != ".git" && name != "target" {
                    stack.push(path);
                }
            } else if ft.is_file() {
                if let Ok(meta) = entry.metadata() {
                    if let Some((rel, text)) = read_utf8_file(canon_root, &path, &meta, max_bytes) {
                        out.insert(rel, text);
                    }
                }
            }
        }
    }
    let mut files: Vec<_> = out.into_iter().collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.truncate(max_files);
    files
}
fn str_param(params: &Value, key: &str) -> Option<String> {
    params.get(key).and_then(Value::as_str).map(str::to_string)
}
fn str_array(params: &Value, key: &str) -> Vec<String> {
    params
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
fn uint_param(params: &Value, key: &str, default: u64) -> u64 {
    params.get(key).and_then(Value::as_u64).unwrap_or(default)
}
fn extract_anchors(text: &str) -> BTreeSet<String> {
    let (mut set, mut rest) = (BTreeSet::new(), text);
    while let Some(start) = rest.find("<<DS:") {
        let after = &rest[start..];
        let Some(end) = after.find(">>") else {
            break;
        };
        set.insert(after[..end + 2].to_string());
        rest = &after[end + 2..];
    }
    set
}
fn extract_tokens(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| {
            t.len() >= 4
                && !t.bytes().all(|b| b.is_ascii_digit())
                && !matches!(
                    t.to_ascii_lowercase().as_str(),
                    "true" | "false" | "null" | "self" | "that" | "this" | "with" | "from" | "line"
                )
        })
        .map(|t| t.to_ascii_lowercase())
        .collect()
}
fn diff_span(before: &str, after: &str) -> Option<ByteSpan> {
    if before == after {
        return None;
    }
    let (a, b) = (before.as_bytes(), after.as_bytes());
    let mut pre = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    while pre > 0 && (!before.is_char_boundary(pre) || !after.is_char_boundary(pre)) {
        pre -= 1;
    }
    let mut suf = a[pre..]
        .iter()
        .rev()
        .zip(b[pre..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    while suf > 0
        && (!before.is_char_boundary(a.len() - suf) || !after.is_char_boundary(b.len() - suf))
    {
        suf -= 1;
    }
    Some(ByteSpan::new(pre as u64, (a.len() - suf).max(pre) as u64))
}
fn ctx_candidate(
    ref_id: &str,
    locator: &str,
    source_location: &str,
    body: String,
    critical: bool,
    kind: ContextCandidateKind,
) -> ContextCandidate {
    let revision = ContentRevision::of_bytes(body.as_bytes());
    ContextCandidate {
        ref_id: ref_id.to_string(),
        locator: locator.to_string(),
        source_location: source_location.to_string(),
        critical,
        body,
        revision,
        origin: format!("ds_gateway:{ref_id}"),
        kind,
    }
}
/// Maximum number of context-pack fragments returned in one response.
const OPEN_CORE_MAX_FRAGMENTS: usize = 64;

/// Clamp requested `context_pack` byte and fragment budgets to
/// `max_response_bytes` and `OPEN_CORE_MAX_FRAGMENTS`.
pub(crate) fn clamp_context_pack_budget(
    max_response_bytes: usize,
    requested_bytes: Option<usize>,
    requested_fragments: Option<usize>,
) -> (usize, usize) {
    let max_bytes = requested_bytes
        .unwrap_or(max_response_bytes)
        .min(max_response_bytes);
    let max_fragments = requested_fragments
        .unwrap_or(OPEN_CORE_MAX_FRAGMENTS)
        .min(OPEN_CORE_MAX_FRAGMENTS);
    (max_bytes, max_fragments)
}
/// Handle the `@ds` redacted context tool: read bounded files under `canon_root`, redact before building impact objects/candidates, verify impact with re-read, build a context pack, and verify zero raw leaks on the wire payload.
pub fn handle_ds_redact_context(
    state: &mut DsGatewayState,
    canon_root: &Path,
    max_response_bytes: usize,
    params: &Value,
) -> Result<Value, RpcErr> {
    let seed_raw = str_param(params, "seed_path").or_else(|| str_param(params, "changed_path"));
    let query = str_param(params, "query")
        .unwrap_or_default()
        .trim()
        .to_string();
    let (extra_secrets, extra_entities) = (
        str_array(params, "sensitive_secrets"),
        str_array(params, "sensitive_entities"),
    );
    let (max_bytes, max_fragments) = clamp_context_pack_budget(
        max_response_bytes,
        params
            .get("max_bytes")
            .and_then(Value::as_u64)
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
        params
            .get("budget_fragments")
            .and_then(Value::as_u64)
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
    );
    let max_hops = uint_param(params, "max_hops", 3).min(u32::MAX as u64) as u32;
    let max_fanout = uint_param(params, "max_fanout", 8).min(u32::MAX as u64) as u32;
    let max_reads = uint_param(params, "max_reads", 32).min(u32::MAX as u64) as u32;
    let time_budget_ms = uint_param(params, "time_budget_ms", 2000);
    let (before_text, after_text) = (
        str_param(params, "before_text"),
        str_param(params, "after_text"),
    );
    let mut raw_expected_revisions: BTreeMap<String, String> = BTreeMap::new();
    match params.get("expected_revisions") {
        None | Some(Value::Null) => {}
        Some(value) => {
            let Some(obj) = value.as_object() else {
                return Err(rpc_err(
                    -32602,
                    "invalid params: expected_revisions must be an object",
                ));
            };
            for (rel, rev) in obj {
                let Some(rev) = rev.as_str() else {
                    return Err(rpc_err(
                        -32602,
                        redact_host_paths(&format!(
                            "invalid params: expected revision for {rel} must be a string"
                        )),
                    ));
                };
                raw_expected_revisions.insert(rel.clone(), rev.to_string());
            }
        }
    }
    let expected_revisions = NormalizedExpectedRevisions::from_raw_map(&raw_expected_revisions)
        .map_err(|e| rpc_err(-32602, redact_host_paths(&e.message)))?;
    let stale_policy_raw = match params.get("stale_policy") {
        None | Some(Value::Null) => "reject",
        Some(value) => match value.as_str() {
            Some("reject") => "reject",
            Some("refresh") => "refresh",
            _ => {
                return Err(rpc_err(
                    -32602,
                    "invalid params: stale_policy must be 'reject' or 'refresh'",
                ));
            }
        },
    };
    let roots = str_array(params, "candidate_roots");
    let starts: Vec<PathBuf> = if roots.is_empty() {
        vec![canon_root.to_path_buf()]
    } else {
        roots
            .iter()
            .map(|raw| {
                resolve_within_root(canon_root, raw)
                    .map_err(|(code, message, data)| (code, redact_host_paths(&message), data))
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let mut skipped_files: Vec<String> = Vec::new();
    let mut coverage_incomplete = false;
    let mut candidate_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    for start in &starts {
        let found = collect_candidate_paths(
            canon_root,
            start,
            SCAN_FILES,
            &mut skipped_files,
            &mut coverage_incomplete,
        );
        for (rel, path) in found {
            if candidate_paths.len() >= SCAN_FILES {
                coverage_incomplete = true;
                break;
            }
            candidate_paths.entry(rel).or_insert(path);
        }
    }
    let seed_target = if let Some(raw) = &seed_raw {
        let canon = resolve_within_root(canon_root, raw)
            .map_err(|(code, message, data)| (code, redact_host_paths(&message), data))?;
        validate_no_symlink_or_reparse_in_chain(&canon, Some(canon_root))
            .map_err(|_| rpc_err(-32602, "invalid params: seed_path is not a regular file"))?;
        let meta = fs::symlink_metadata(&canon).map_err(|e| {
            let message = format!("invalid seed_path: {e}");
            rpc_err(-32602, redact_host_paths(&message))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(rpc_err(-32602, "invalid params: seed_path is not a file"));
        }
        let rel = rel_posix(canon_root, &canon)
            .ok_or_else(|| rpc_err(-32602, "invalid params: seed_path is outside root"))?;
        Some((rel, canon))
    } else {
        None
    };
    if let Some((rel, path)) = &seed_target {
        candidate_paths.insert(rel.clone(), path.clone());
    }

    let seed_rel = seed_target.as_ref().map(|(rel, _)| rel.clone());
    let mut ordered_candidates: Vec<(String, PathBuf)> = Vec::new();
    if let Some((rel, path)) = &seed_target {
        ordered_candidates.push((rel.clone(), path.clone()));
    }
    for (rel, path) in &candidate_paths {
        if seed_rel.as_deref() == Some(rel.as_str()) {
            continue;
        }
        ordered_candidates.push((rel.clone(), path.clone()));
    }
    let mut matched_expected_keys: BTreeSet<String> = BTreeSet::new();
    let mut resolved_expected: BTreeMap<String, ContentRevision> = BTreeMap::new();
    for (rel, _) in &ordered_candidates {
        if let Some((key, revision)) = expected_revisions
            .resolve_unique(&[rel.as_str()])
            .map_err(|e| rpc_err(-32602, redact_host_paths(&e.message)))?
        {
            matched_expected_keys.insert(key);
            resolved_expected.insert(rel.clone(), revision);
        }
    }
    expected_revisions
        .ensure_all_matched(&matched_expected_keys)
        .map_err(|e| rpc_err(-32602, redact_host_paths(&e.message)))?;
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    let mut file_revisions: BTreeMap<String, String> = BTreeMap::new();
    let mut truncated_paths: Vec<String> = Vec::new();
    let mut refreshed_from_stale = false;
    let mut verified_count: usize = 0;
    let mut all_auth_checked = true;
    let mut compared_count: usize = 0;
    let mut all_files_compared = true;
    let mut any_ooxml_applicable = false;
    let mut all_ooxml_sanitized = true;
    let mut sanitize_not_applicable_count: usize = 0;
    let mut total_corpus_bytes: usize = 0;
    for (rel, path) in &ordered_candidates {
        let is_seed = seed_rel.as_deref() == Some(rel.as_str());
        if !is_seed && total_corpus_bytes >= MAX_TOTAL_CORPUS_BYTES {
            coverage_incomplete = true;
            truncated_paths.push(rel.clone());
            continue;
        }
        let expected_rev = resolved_expected.get(rel).cloned();
        let stale_policy = if stale_policy_raw == "refresh" {
            StaleRevisionPolicy::Refresh
        } else {
            StaleRevisionPolicy::Reject
        };
        let verified = match verify_live_file_authorization_and_freshness_under_root(
            path,
            Some(canon_root),
            &LiveFileGuardOptions {
                state_dir: state.state_dir.as_deref(),
                expected_revision: expected_rev.as_ref(),
                stale_policy,
                require_registered: false,
                max_bytes: max_scan_bytes_for_path(path),
            },
        ) {
            Ok(verified) => verified,
            Err(e) => {
                let message = redact_host_paths(&e.message);
                let code = e.code.as_str();
                let code_is = |expected: &str| code.eq_ignore_ascii_case(expected);
                if code_is("stale_content_revision") {
                    return Err((
                        -32603,
                        message,
                        Some(json!({
                            "abort_reason": "stale_content_revision",
                            "stale_path": rel,
                            "expected_revision": e.expected_revision,
                            "actual_revision": e.actual_revision,
                        })),
                    ));
                }
                if code_is("project_removed")
                    || code_is("project_paused")
                    || code_is("project_archived")
                {
                    return Err((
                        -32603,
                        message,
                        Some(json!({"abort_reason": "revoked", "error_code": code})),
                    ));
                }
                if code_is("authorization_denied") || code_is("feature_unavailable") {
                    return Err((
                        -32603,
                        message,
                        Some(json!({"abort_reason": "scope_denied", "error_code": code})),
                    ));
                }
                if code_is("excluded_by_no_scan") {
                    if is_seed {
                        return Err((
                            -32603,
                            message,
                            Some(json!({
                                "abort_reason": "scope_denied",
                                "error_code": "excluded_by_no_scan",
                            })),
                        ));
                    }
                    skipped_files.push(rel.clone());
                    continue;
                }
                if code_is("symlink_or_non_regular") {
                    if is_seed {
                        return Err(rpc_err(-32602, message));
                    }
                    coverage_incomplete = true;
                    skipped_files.push(rel.clone());
                    continue;
                }
                if code_is("io_error") || code_is("ioerror") {
                    if is_seed {
                        return Err(rpc_err(-32603, message));
                    }
                    coverage_incomplete = true;
                    skipped_files.push(rel.clone());
                    continue;
                }
                if code_is("file_too_large") {
                    if is_seed {
                        return Err(rpc_err(-32603, message));
                    }
                    coverage_incomplete = true;
                    skipped_files.push(rel.clone());
                    truncated_paths.push(rel.clone());
                    continue;
                }
                if is_seed {
                    return Err(rpc_err(-32603, message));
                }
                coverage_incomplete = true;
                skipped_files.push(rel.clone());
                continue;
            }
        };
        if total_corpus_bytes.saturating_add(verified.bytes.len()) > MAX_TOTAL_CORPUS_BYTES {
            coverage_incomplete = true;
            truncated_paths.push(rel.clone());
            continue;
        }
        total_corpus_bytes += verified.bytes.len();
        refreshed_from_stale |= verified.refreshed_from_stale;
        all_auth_checked &= verified.authorization_checked;
        verified_count += 1;
        let file_compared = expected_rev.is_some();
        if file_compared {
            compared_count += 1;
        }
        all_files_compared &= file_compared;
        file_revisions.insert(rel.clone(), verified.revision.as_str().to_string());
        let extracted = extract_redacted_agent_text(
            rel,
            &verified.bytes,
            &AgentRedactionOptions {
                redact_secrets: false,
                ..AgentRedactionOptions::default()
            },
        );
        coverage_incomplete |= extracted.coverage_incomplete;
        let ooxml_applicable = is_ooxml_path(path) || extracted.sanitized_before_redaction;
        if ooxml_applicable {
            any_ooxml_applicable = true;
            all_ooxml_sanitized &= extracted.sanitized_before_redaction;
        } else {
            sanitize_not_applicable_count += 1;
        }
        if extracted.coverage_incomplete && extracted.text.is_empty() {
            if is_seed {
                files.insert(rel.clone(), String::new());
            }
            continue;
        }
        files.entry(rel.clone()).or_insert(extracted.text);
    }
    let seed_rel = if let Some(rel) = seed_rel {
        rel
    } else {
        let by_query = (!query.is_empty())
            .then(|| {
                files
                    .iter()
                    .find(|(_, text)| text.contains(query.as_str()))
                    .map(|(rel, _)| rel.clone())
            })
            .flatten();
        by_query
            .or_else(|| files.keys().next().cloned())
            .ok_or_else(|| {
                rpc_err(
                    -32602,
                    "invalid params: no seed_path and no readable UTF-8 files",
                )
            })?
    };
    let mut redacted: BTreeMap<String, String> = BTreeMap::new();
    for (rel, text) in &files {
        redacted.insert(
            rel.clone(),
            state.redact_text(text, &extra_secrets, &extra_entities),
        );
    }
    let clean_before = before_text
        .as_deref()
        .map(|t| state.redact_text(t, &extra_secrets, &extra_entities));
    let clean_after = after_text
        .as_deref()
        .map(|t| state.redact_text(t, &extra_secrets, &extra_entities));
    let seed_content = redacted.get(&seed_rel).cloned().unwrap_or_default();
    let seed_before = clean_before.clone().unwrap_or_else(|| seed_content.clone());
    let seed_after = clean_after.clone().unwrap_or_else(|| seed_before.clone());
    let change_span = if clean_before.is_some() && clean_after.is_some() {
        diff_span(&seed_before, &seed_after)
    } else {
        None
    };
    let mut objects: BTreeMap<String, ImpactObject> = BTreeMap::new();
    for (rel, text) in &redacted {
        let is_seed = rel == &seed_rel;
        objects.insert(
            rel.clone(),
            ImpactObject {
                object_id: rel.clone(),
                bytes: Some(text.clone().into_bytes()),
                before: is_seed.then(|| seed_before.clone()),
                after: is_seed.then(|| seed_after.clone()),
                change_span: if is_seed { change_span } else { None },
                read_authorized: true,
            },
        );
    }
    let seed_probe = format!("{seed_content}\n{seed_before}\n{seed_after}");
    let (seed_anchors, seed_tokens) = (extract_anchors(&seed_probe), extract_tokens(&seed_probe));
    let (mut edges, mut candidates, mut linked) = (Vec::new(), Vec::new(), BTreeSet::new());
    for (rel, text) in &redacted {
        if rel == &seed_rel {
            continue;
        }
        let (other_anchors, other_tokens) = (extract_anchors(text), extract_tokens(text));
        let term = seed_anchors
            .intersection(&other_anchors)
            .next()
            .cloned()
            .or_else(|| seed_tokens.intersection(&other_tokens).next().cloned());
        if let Some(term) = term {
            edges.push(BridgeEdge::new(seed_rel.clone(), rel.clone(), term));
            candidates.push(ImpactCandidate {
                object_id: rel.clone(),
                read_authorized: true,
                expected_revision: Some(ContentRevision::of_bytes(text.as_bytes())),
            });
            linked.insert(rel.clone());
        }
    }
    let graph = ImpactReviewRequest {
        schema_version: IMPACT_SCHEMA_VERSION.to_string(),
        seed: seed_rel.clone(),
        objects,
        edges,
        budget: ImpactBudget::new(max_hops, max_fanout, max_reads, time_budget_ms),
    };
    let impact = verify_impact_with_reread(
        &graph,
        &candidates,
        ImpactVerifyBudget::new(max_reads, time_budget_ms),
    );
    let mut ctx_candidates = Vec::new();
    if let Some(content) = redacted.get(&seed_rel) {
        ctx_candidates.push(ctx_candidate(
            &format!("ds://{seed_rel}"),
            &format!("ds://{seed_rel}#L1"),
            &seed_rel,
            content.clone(),
            true,
            ContextCandidateKind::SourceExcerpt,
        ));
    }
    if let (Some(before), Some(after)) = (&clean_before, &clean_after) {
        ctx_candidates.push(ctx_candidate(
            &format!("ds://{seed_rel}#diff"),
            &format!("ds://{seed_rel}#diff"),
            &seed_rel,
            format!("--- before\n{before}\n+++ after\n{after}"),
            true,
            ContextCandidateKind::BeforeAfterDiff,
        ));
    }
    for rel in &linked {
        if let Some(content) = redacted.get(rel) {
            ctx_candidates.push(ctx_candidate(
                &format!("ds://{rel}"),
                &format!("ds://{rel}#L1"),
                rel,
                content.clone(),
                false,
                ContextCandidateKind::SourceExcerpt,
            ));
        }
    }
    for hit in &impact.hits {
        if hit.status == ImpactHitStatus::VerifiedHit || !hit.excerpt.is_empty() {
            ctx_candidates.push(ctx_candidate(
                &format!("ds://impact/{}", hit.object_id),
                &format!("ds://impact/{}", hit.object_id),
                &hit.object_id,
                serde_json::to_string(hit).unwrap_or_default(),
                false,
                ContextCandidateKind::EvidenceChainItem,
            ));
        }
    }
    let seed_id = if query.is_empty() {
        seed_rel.clone()
    } else {
        query
    };
    let pack = build_task_context_pack(
        ContextBudget {
            max_bytes,
            max_fragments,
        },
        &ContextSeed {
            seed_id,
            change_id: seed_rel.clone(),
        },
        &ctx_candidates,
    );
    truncated_paths.sort();
    truncated_paths.dedup();
    skipped_files.sort();
    skipped_files.dedup();
    let sanitized_before_redaction = any_ooxml_applicable && all_ooxml_sanitized;
    let authorization_checked = verified_count > 0 && all_auth_checked;
    let revisions_compared = compared_count > 0;
    let freshness_verified = verified_count > 0 && all_files_compared;
    let anchors = json!({"count": state.anchor_kinds.len(), "kinds": state.anchor_kinds.clone()});
    let mut out = json!({
        "context_pack": pack,
        "impact_report": impact,
        "anchors": anchors,
        "zero_raw_leak_verified": false,
        "freshness_verified": freshness_verified,
        "authorization_checked": authorization_checked,
        "revisions_compared": revisions_compared,
        "sanitized_before_redaction": sanitized_before_redaction,
        "sanitize_not_applicable_count": sanitize_not_applicable_count,
        "coverage_incomplete": coverage_incomplete,
        "truncated_paths": truncated_paths,
        "skipped_files": skipped_files,
        "refreshed_from_stale": refreshed_from_stale,
        "file_revisions": file_revisions,
    });
    state.ensure_zero_raw_leak_value(&mut out)?;
    let serialized = serde_json::to_string(&out)
        .map_err(|e| rpc_err(-32603, format!("serialize gateway output failed: {e}")))?;
    if state.contains_registered_secret(&serialized) {
        return Err(rpc_err(-32603, "Raw secret leak blocked by @ds gateway"));
    }
    out["zero_raw_leak_verified"] = Value::Bool(true);
    Ok(out)
}

/// Returns `true` only when `s` is exactly `blake3:<64 hex>` or `sha256:<64 hex>`.
fn is_cryptographic_digest_literal(s: &str) -> bool {
    let (prefix, hex) = match s.split_once(':') {
        Some(parts) => parts,
        None => return false,
    };
    matches!(prefix, "blake3" | "sha256")
        && hex.len() == 64
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_literals_are_skipped_while_real_secrets_are_redacted() {
        let blake3_digest =
            "blake3:330d1db2045bb1233490b215870154cbaf0482bd7d966a7373512262910c1176";
        let sha256_digest = format!("sha256:{}", "a".repeat(64));
        let combined_digest = format!("blake3:{}", "b".repeat(64));

        assert!(is_cryptographic_digest_literal(blake3_digest));
        assert!(is_cryptographic_digest_literal(sha256_digest.as_str()));
        assert!(is_cryptographic_digest_literal(combined_digest.as_str()));
        let with_extra_text = format!("{blake3_digest} trailing");
        let with_leading_space = format!(" {blake3_digest}");
        let shortened = &blake3_digest[..blake3_digest.len() - 1];
        let lengthened = format!("{blake3_digest}0");
        let non_hex = "z".repeat(64);
        let non_hex_digest = format!("blake3:{non_hex}");
        assert!(!is_cryptographic_digest_literal(&with_extra_text));
        assert!(!is_cryptographic_digest_literal(&with_leading_space));
        assert!(!is_cryptographic_digest_literal(shortened));
        assert!(!is_cryptographic_digest_literal(&lengthened));
        assert!(!is_cryptographic_digest_literal(&non_hex_digest));

        let mut digest_only = serde_json::json!({
            "file_revisions": { "doc.txt": blake3_digest },
            "revision": blake3_digest,
            "sha256_digest": sha256_digest.as_str(),
        });
        let mut state = DsGatewayState::default();
        state
            .ensure_zero_raw_leak_value(&mut digest_only)
            .expect("pure digest values must pass untouched");
        assert_eq!(
            digest_only["file_revisions"]["doc.txt"].as_str(),
            Some(blake3_digest)
        );
        assert_eq!(digest_only["revision"].as_str(), Some(blake3_digest));
        assert_eq!(
            digest_only["sha256_digest"].as_str(),
            Some(sha256_digest.as_str())
        );
        assert!(
            state.anchor_to_secret.is_empty(),
            "pure digest literals must not register secret anchors: {:?}",
            state.anchor_to_secret
        );
        let serialized_digest_only =
            serde_json::to_string(&digest_only).expect("serialize digest-only response");
        assert!(!state.contains_registered_secret(&serialized_digest_only));

        let raw_secret = ["sk", "live", "99887766554433221100aabbcc"].join("_");
        let secret_text = format!("token={raw_secret}");
        let combined_text = format!("{combined_digest} trailing token={raw_secret}");
        let mut mixed = serde_json::json!({
            "file_revisions": { "doc.txt": blake3_digest },
            "revision": blake3_digest,
            "sha256_digest": sha256_digest.as_str(),
            "note": secret_text,
            "combined": combined_text,
        });
        let mut mixed_state = DsGatewayState::default();
        mixed_state
            .ensure_zero_raw_leak_value(&mut mixed)
            .expect("mixed digest and secret payload must scrub cleanly");
        assert_eq!(
            mixed["file_revisions"]["doc.txt"].as_str(),
            Some(blake3_digest)
        );
        assert_eq!(mixed["revision"].as_str(), Some(blake3_digest));
        assert_eq!(
            mixed["sha256_digest"].as_str(),
            Some(sha256_digest.as_str())
        );
        let serialized_mixed = serde_json::to_string(&mixed).expect("serialize mixed response");
        assert!(
            !serialized_mixed.contains(&raw_secret),
            "raw secret leaked into serialized output: {serialized_mixed}"
        );
        assert!(
            serialized_mixed.contains("<<DS:SECRET_"),
            "expected secret anchors in serialized output: {serialized_mixed}"
        );
        assert!(!mixed_state.contains_registered_secret(&serialized_mixed));
    }

    #[test]
    fn redact_text_anchors_redact_core_secrets_and_pii() {
        let mut state = DsGatewayState::default();
        let raw = "aws AKIAIOSFODNN7EXAMPLE\n\
            SECRET=ProdSecretToken998877\n\
            iban DE89370400440532013000\n";
        let redacted = state.redact_text(raw, &[], &[]);
        for needle in [
            "AKIAIOSFODNN7EXAMPLE",
            "ProdSecretToken998877",
            "DE89370400440532013000",
        ] {
            assert!(
                !redacted.contains(needle),
                "gateway redaction leaked raw value {needle}: {redacted}"
            );
        }
        assert!(
            redacted.contains("<<DS:SECRET_"),
            "expected secret anchors in redacted output: {redacted}"
        );
        assert!(
            state
                .anchor_kinds
                .values()
                .all(|kind| *kind == AnchorKind::Secret),
            "credentials and PII must be anchored as secrets: {:?}",
            state.anchor_kinds
        );
        assert_eq!(
            state.rehydrate_text(&redacted).expect("rehydrate anchors"),
            raw
        );
    }

    #[test]
    fn opaque_integrity_fields_are_not_rewritten_by_heuristic_scan() {
        let mut state = DsGatewayState::default();
        let digest = "blake3:5b9b9b6f6d206085f99f8cdf676909cb56c2907208901813fe22f70139e464e2";
        let original = json!({
            "plan_digest": digest,
            "before_digest": digest,
            "after_digest": digest,
            "receipt_id": "ds_rcpt_000001",
            "history_snapshot_id": "ds_gw_5b9b9b6f6d206085f99f8cdf676909cb56c2907208901813fe22f70139e464e2_2907208901813",
            "receipts": {
                "ds_rcpt_4111111111111111": {
                    "receipt_id": "ds_rcpt_4111111111111111",
                    "plan_digest": digest
                }
            }
        });
        let mut value = original.clone();
        state
            .ensure_zero_raw_leak_value(&mut value)
            .expect("opaque integrity fields must pass unchanged");
        assert_eq!(value, original);
        assert!(state.secret_to_anchor.is_empty());
        assert!(state.anchor_to_secret.is_empty());
    }

    #[test]
    fn opaque_integrity_field_with_registered_secret_fails_closed() {
        let mut state = DsGatewayState::default();
        let secret = concat!("sk_live_", "registered_secret_123456");
        let anchor = state.register_anchor(AnchorKind::Secret, secret);
        for key in ["plan_digest", "history_snapshot_id", "receipt_id"] {
            let mut value = json!({ key: format!("blake3:prefix_{secret}_suffix") });
            let error = state
                .ensure_zero_raw_leak_value(&mut value)
                .expect_err("registered secret in opaque field must fail closed");
            assert_eq!(error.0, -32603);
            assert_eq!(error.1, "Raw secret leak blocked by @ds gateway");
            assert!(!value.to_string().contains(anchor.as_str()));
        }
    }

    #[test]
    fn luhn_like_timestamp_approval_id_passes_unchanged() {
        let mut state = DsGatewayState::default();
        let original = json!({
            "approval_id": "ds_appr_write_1798533519125",
            "nested": {
                "approval_id": "ds_appr_write_1798533519125_1"
            },
            "receipts": {
                "ds_rcpt_1798533519125": {
                    "approval_id": "ds_appr_write_1798533519125_1"
                }
            }
        });
        let mut value = original.clone();
        state
            .ensure_zero_raw_leak_value(&mut value)
            .expect("timestamp-shaped approval ids must pass unchanged");
        assert_eq!(value, original);
        assert!(state.secret_to_anchor.is_empty());
        assert!(state.anchor_to_secret.is_empty());
    }

    #[test]
    fn invalid_opaque_integrity_shapes_fall_back_to_scrubbing() {
        let card = concat!("4111", "1111", "1111", "1111");
        for field in ["plan_digest", "approval_id", "receipt_id"] {
            let mut state = DsGatewayState::default();
            let mut value = json!({});
            value[field] = json!(match field {
                "plan_digest" => format!("blake3:{card}"),
                "approval_id" => format!("spoofed-{card}"),
                "receipt_id" => format!("ds_rcpt_bad_{card}"),
                _ => unreachable!(),
            });
            state
                .ensure_zero_raw_leak_value(&mut value)
                .expect("invalid opaque shapes carrying leak-like values must be scrubbed");
            let text = value[field].as_str().expect("string field");
            assert!(!text.contains(card), "{field}: {text}");
            assert!(text.contains("<<DS:SECRET_"), "{field}: {text}");
            assert!(state.secret_to_anchor.contains_key(card));
        }
    }

    #[test]
    fn context_pack_fragment_budget_is_capped() {
        let (_, max_fragments) = clamp_context_pack_budget(1024, None, None);
        assert_eq!(max_fragments, OPEN_CORE_MAX_FRAGMENTS);
        let (_, max_fragments) = clamp_context_pack_budget(1024, None, Some(1000));
        assert_eq!(max_fragments, OPEN_CORE_MAX_FRAGMENTS);
        assert_eq!(OPEN_CORE_MAX_FRAGMENTS, 64);
    }

    #[test]
    fn normal_content_field_with_card_like_number_is_still_scrubbed() {
        let mut state = DsGatewayState::default();
        let mut value = json!({"content": "card number 4111111111111111"});
        state
            .ensure_zero_raw_leak_value(&mut value)
            .expect("content leak should be scrubbed");
        let content = value["content"].as_str().expect("content string");
        assert!(!content.contains("4111111111111111"), "{content}");
        assert!(content.contains("<<DS:SECRET_"), "{content}");
        assert!(state.secret_to_anchor.contains_key("4111111111111111"));
    }

    #[test]
    fn persist_receipts_and_load_cleanup_leave_no_temp_artifacts() {
        let seq_base = super::RECEIPT_TMP_SEQ.fetch_add(4, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ds_gateway_redact_receipts_test_{}_{}",
            std::process::id(),
            seq_base
        ));
        fs::create_dir_all(&dir).expect("create temp state dir");
        let mut state = DsGatewayState::load(Some(dir.clone()));
        state
            .persist_receipts_in_place()
            .expect("persist receipts in place");
        let receipt_path = dir.join(super::RECEIPTS_FILE);
        let before = fs::read_to_string(&receipt_path).expect("read persisted receipt file");
        let names: Vec<String> = fs::read_dir(&dir)
            .expect("read state dir")
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        assert!(names
            .iter()
            .any(|name| name.as_str() == super::RECEIPTS_FILE));
        assert!(
            !names
                .iter()
                .any(|name| name.ends_with(".tmp") || name.ends_with(".bak")),
            "persist must not leave tmp or bak files: {names:?}"
        );
        let dead_pid = 999_999_999u32;
        let dead_tmp = dir.join(format!(".{}.{}.0.tmp", super::RECEIPTS_FILE, dead_pid));
        let dead_bak = dir.join(format!(".{}.{}.1.bak", super::RECEIPTS_FILE, dead_pid));
        fs::write(&dead_tmp, b"orphan tmp").expect("write dead-pid tmp");
        fs::write(&dead_bak, b"orphan bak").expect("write dead-pid bak");
        let live_pid = std::process::id();
        let live_tmp = dir.join(format!(".{}.{}.9000.tmp", super::RECEIPTS_FILE, live_pid));
        let live_bak = dir.join(format!(".{}.{}.9001.bak", super::RECEIPTS_FILE, live_pid));
        fs::write(&live_tmp, b"live tmp").expect("write live-pid tmp");
        fs::write(&live_bak, b"live bak").expect("write live-pid bak");
        let reloaded = DsGatewayState::load(Some(dir.clone()));
        assert!(reloaded.state_dir.is_some());
        assert!(!dead_tmp.exists(), "load must remove dead-pid tmp files");
        assert!(!dead_bak.exists(), "load must remove dead-pid bak files");
        assert!(live_tmp.exists(), "load must preserve live-pid tmp files");
        assert!(live_bak.exists(), "load must preserve live-pid bak files");
        assert_eq!(
            fs::read_to_string(&receipt_path).expect("read receipt file after load"),
            before
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_receipts_rejects_preplanted_hardlink_bak_without_clobbering_victim() {
        let seq_base = super::RECEIPT_TMP_SEQ.fetch_add(4, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ds_gateway_redact_reg1_test_{}_{}",
            std::process::id(),
            seq_base
        ));
        fs::create_dir_all(&dir).expect("create temp state dir");
        let mut state = DsGatewayState::load(Some(dir.clone()));
        state
            .persist_receipts_in_place()
            .expect("persist initial receipts");
        let receipt_path = dir.join(super::RECEIPTS_FILE);
        let receipts_before = fs::read(&receipt_path).expect("read receipt file");
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"VICTIM_BYTES_INTACT_REG1").expect("write victim");
        let pid = std::process::id();
        let seq = super::RECEIPT_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let bak = dir.join(format!(".{}.{}.{}.bak", super::RECEIPTS_FILE, pid, seq));
        fs::hard_link(&victim, &bak).expect("preplant hardlink bak");
        assert!(bak.exists());
        let result = state.persist_receipts_with_ops(
            pid,
            seq,
            diff_sdk::dsvault_container::restrict_owner_only_permissions,
            |b, d| fs::rename(b, d),
        );
        assert!(result.is_err(), "preplanted hardlink bak must fail persist");
        assert_eq!(
            fs::read(&victim).expect("read victim"),
            b"VICTIM_BYTES_INTACT_REG1"
        );
        assert!(bak.exists(), "bak hardlink must be preserved");
        assert_eq!(
            fs::read(&receipt_path).expect("read receipt file"),
            receipts_before
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_receipts_rolls_back_and_preserves_bak_on_restrict_failure() {
        let seq_base = super::RECEIPT_TMP_SEQ.fetch_add(4, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ds_gateway_redact_reg2_test_{}_{}",
            std::process::id(),
            seq_base
        ));
        fs::create_dir_all(&dir).expect("create temp state dir");
        let mut state = DsGatewayState::load(Some(dir.clone()));
        state
            .persist_receipts_in_place()
            .expect("persist v1 receipts");
        let receipt_path = dir.join(super::RECEIPTS_FILE);
        let orig_bytes = fs::read(&receipt_path).expect("read v1 receipts");
        state.next_receipt_seq += 1;
        let pid = std::process::id();

        let seq_a = super::RECEIPT_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let result_a = state.persist_receipts_with_ops(
            pid,
            seq_a,
            |_: &Path| Err(std::io::Error::other("injected restrict failure")),
            |bak, target| fs::rename(bak, target),
        );
        assert!(result_a.is_err(), "restrict failure must fail persist");
        assert_eq!(
            fs::read(&receipt_path).expect("read receipts after rollback"),
            orig_bytes
        );

        let seq_b = super::RECEIPT_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let result_b = state.persist_receipts_with_ops(
            pid,
            seq_b,
            |_: &Path| Err(std::io::Error::other("injected restrict failure")),
            |_: &Path, _: &Path| Err(std::io::Error::other("injected rollback failure")),
        );
        let (_, msg, _) = result_b.expect_err("double failure must return Err");
        assert!(
            msg.contains("restrict"),
            "message must mention restrict: {msg}"
        );
        assert!(
            msg.contains("rollback"),
            "message must mention rollback: {msg}"
        );
        let bak = dir.join(format!(".{}.{}.{}.bak", super::RECEIPTS_FILE, pid, seq_b));
        assert!(
            bak.exists(),
            "backup must be preserved after rollback failure"
        );
        assert_eq!(fs::read(&bak).expect("read preserved bak"), orig_bytes);
        let _ = fs::remove_dir_all(&dir);
    }
}
