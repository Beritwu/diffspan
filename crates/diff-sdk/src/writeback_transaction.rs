//! Journaled, rollback-capable writeback transaction with derived clean exports.
//!
//! Every writeback is staged, verified, journaled, and only then committed with `.bak`
//! protection so that an interrupted transaction can always be recovered without
//! clobbering externally modified files.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::outbound_leak_gate::{
    is_sanitized_export_path, sanitize_ooxml_bytes, scan_outbound_bytes,
    HiddenContentOutboundPolicy, OoxmlSanitizeOptions, OutboundGateOptions,
};
use crate::sheet_projection::{
    edit_spreadsheet_cell_with_backup, ensure_pre_write_backup, load_projection_from_path,
    restore_from_pre_write_backup, PreWriteBackupReceipt, ProjectionLoadOptions,
};
use crate::ContentRevision;

/// Schema version tag stored in every transaction journal.
pub const WRITEBACK_TX_SCHEMA_VERSION: &str = "diff-sdk/writeback-transaction/1";

const JOURNAL_FILE_NAME: &str = "tx_journal.json";

static STAGING_NONCE: AtomicU64 = AtomicU64::new(0);

/// Lifecycle phase of a writeback transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxPhase {
    /// Transaction is being prepared (staging and verification in progress).
    Preparing,
    /// All staged artifacts verified and journaled, ready to commit.
    Staged,
    /// Commit is in progress.
    Committing,
    /// All targets committed and digest-verified.
    Committed,
    /// Transaction finalized: backups and staging cleaned up.
    Verified,
    /// Recovery is rolling the transaction back.
    RollingBack,
    /// Rollback completed cleanly.
    RolledBack,
    /// Rollback could not safely restore some targets (external content preserved).
    FailedRetained,
}

/// Kind of a transactional target entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxEntryKind {
    /// Writeback to the original source document.
    OriginalWriteback,
    /// Derived, sanitized clean export artifact.
    CleanExport,
}

/// One filesystem target tracked by a transaction journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxEntry {
    /// Whether this entry is an original writeback or a clean export.
    pub kind: TxEntryKind,
    /// Final destination path.
    pub target_path: PathBuf,
    /// Staged file that will be moved into `target_path`.
    pub staged_path: PathBuf,
    /// Sibling `.bak` path created before replacing an existing target.
    pub backup_bak_path: Option<PathBuf>,
    /// Digest of the target before the transaction, when it existed.
    pub pre_tx_digest: Option<ContentRevision>,
    /// Digest the target must have after commit.
    pub expected_post_digest: ContentRevision,
    /// Whether the target existed before the transaction.
    pub existed_before: bool,
    /// Whether this entry has been committed.
    pub committed: bool,
}

/// On-disk transaction journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxJournal {
    /// Journal schema version.
    pub schema_version: String,
    /// Transaction identifier.
    pub tx_id: String,
    /// Current transaction phase.
    pub phase: TxPhase,
    /// Directory holding staged artifacts for this transaction.
    pub staging_dir: PathBuf,
    /// Pre-write backup receipts for the original sources.
    pub backup_receipts: Vec<PreWriteBackupReceipt>,
    /// Tracked commit entries.
    pub entries: Vec<TxEntry>,
    /// Human-readable reason for failure/retention, when applicable.
    pub failure_reason: Option<String>,
}

/// Injection points used to simulate crashes and interruptions in tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxFaultPoint {
    /// Fault before the journal is first written.
    BeforeJournalWrite,
    /// Fault after the journal reached `Staged`.
    AfterJournalStaged,
    /// Fault after the first entry committed.
    AfterFirstCommit,
    /// Fault after the last entry committed but before verification.
    AfterLastCommitBeforeVerify,
    /// Fault after marking `Committed` but before cleanup/finalization.
    BeforeManifestFinalize,
}

/// A single spreadsheet cell edit to apply to a staged original.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellEditOp {
    /// Optional sheet name.
    pub sheet_name: Option<String>,
    /// Optional A1-style cell reference.
    pub cell_ref: Option<String>,
    /// Optional row index.
    pub row: Option<usize>,
    /// Optional column index.
    pub column: Option<usize>,
    /// New cell value.
    pub new_value: String,
    /// Force the value to be stored as a formula.
    pub force_formula: bool,
}

/// Specification for one original writeback (and optional derived clean export).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginalWritebackSpec {
    /// Original source document path.
    pub source_path: PathBuf,
    /// Edits to apply to the staged copy.
    pub edits: Vec<CellEditOp>,
    /// Expected pre-transaction digest of `source_path`.
    pub expected_pre_digest: Option<ContentRevision>,
    /// Optional path for a sanitized clean export derived from the staged original.
    pub clean_export_path: Option<PathBuf>,
    /// Optional sanitization options for the clean export.
    pub sanitize_options: Option<OoxmlSanitizeOptions>,
}

/// Request describing a complete writeback-and-export transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritebackTxRequest {
    /// Transaction identifier.
    pub tx_id: String,
    /// Directory where the journal and staging directories live.
    pub journal_dir: PathBuf,
    /// Optional directory for pre-write backups.
    pub backup_dir: Option<PathBuf>,
    /// Original writeback operations.
    pub operations: Vec<OriginalWritebackSpec>,
    /// Optional outbound gate options for clean exports.
    pub outbound_gate_options: Option<OutboundGateOptions>,
}

/// Receipt returned on successful transaction completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritebackTxReceipt {
    /// Transaction identifier.
    pub tx_id: String,
    /// Path of the transaction journal.
    pub journal_path: PathBuf,
    /// Final transaction phase (always `Verified`).
    pub phase: TxPhase,
    /// Pre-write backup receipts.
    pub backup_receipts: Vec<PreWriteBackupReceipt>,
    /// Committed entries.
    pub entries: Vec<TxEntry>,
}

/// Report returned by recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxRecoveryReport {
    /// Transaction identifier.
    pub tx_id: String,
    /// Phase the journal was in when recovery started.
    pub initial_phase: TxPhase,
    /// Phase after recovery finished.
    pub final_phase: TxPhase,
    /// Targets restored from backup.
    pub restored_targets: Vec<PathBuf>,
    /// Newly created export targets removed during rollback.
    pub removed_exports: Vec<PathBuf>,
    /// External files that were preserved untouched.
    pub preserved_external_files: Vec<PathBuf>,
    /// Whether recovery was a no-op.
    pub idempotent_noop: bool,
}

/// Errors returned by writeback transaction operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WritebackTxError {
    /// No operations or no edits were supplied.
    EmptyOperations,
    /// Two operations target the same path.
    DuplicateTarget(PathBuf),
    /// Refused to write back into a sanitized export path.
    RecursiveExportRejected(PathBuf),
    /// Rejected a symlink, reparse point, directory, or non-regular file.
    SymlinkRejected(PathBuf),
    /// Refused to overwrite a target that appeared externally.
    TargetAlreadyExists(PathBuf),
    /// Source digest did not match the expected pre-transaction digest.
    StaleSource {
        /// Path of the stale source.
        path: PathBuf,
        /// Expected digest.
        expected: ContentRevision,
        /// Actual digest, if the file could be read.
        actual: Option<ContentRevision>,
    },
    /// Pre-write backup creation failed.
    BackupFailed(String),
    /// Staging failed.
    StageFailed(String),
    /// Clean export sanitization failed.
    SanitizeFailed(String),
    /// Verification failed.
    VerificationFailed(String),
    /// Commit failed.
    CommitFailed(String),
    /// An injected fault was triggered.
    InjectedFault(TxFaultPoint),
    /// Recovery failed.
    RecoveryFailed(String),
    /// I/O failure.
    Io(String),
}

impl fmt::Display for WritebackTxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyOperations => write!(f, "writeback transaction has no operations or edits"),
            Self::DuplicateTarget(p) => write!(f, "duplicate writeback target: {}", p.display()),
            Self::RecursiveExportRejected(p) => {
                write!(
                    f,
                    "refusing writeback into sanitized export path: {}",
                    p.display()
                )
            }
            Self::SymlinkRejected(p) => {
                write!(
                    f,
                    "rejected symlink, reparse point, or non-regular file: {}",
                    p.display()
                )
            }
            Self::TargetAlreadyExists(p) => {
                write!(
                    f,
                    "target already exists and will not be overwritten: {}",
                    p.display()
                )
            }
            Self::StaleSource {
                path,
                expected,
                actual,
            } => write!(
                f,
                "stale source {}: expected {}, actual {}",
                path.display(),
                expected.as_str(),
                actual.as_ref().map(|r| r.as_str()).unwrap_or("<missing>")
            ),
            Self::BackupFailed(m) => write!(f, "pre-write backup failed: {m}"),
            Self::StageFailed(m) => write!(f, "staging failed: {m}"),
            Self::SanitizeFailed(m) => write!(f, "clean export sanitization failed: {m}"),
            Self::VerificationFailed(m) => write!(f, "verification failed: {m}"),
            Self::CommitFailed(m) => write!(f, "commit failed: {m}"),
            Self::InjectedFault(fp) => write!(f, "injected fault at {fp:?}"),
            Self::RecoveryFailed(m) => write!(f, "recovery failed: {m}"),
            Self::Io(m) => write!(f, "io error: {m}"),
        }
    }
}

impl std::error::Error for WritebackTxError {}

struct Pending {
    kind: TxEntryKind,
    target_path: PathBuf,
    staged_path: PathBuf,
    pre_tx_digest: Option<ContentRevision>,
    existed_before: bool,
}

/// Loads a transaction journal from disk.
pub fn load_tx_journal(journal_path: &Path) -> Result<TxJournal, WritebackTxError> {
    let bytes = fs::read(journal_path).map_err(io_err)?;
    serde_json::from_slice(&bytes).map_err(|e| WritebackTxError::Io(e.to_string()))
}

/// Executes a writeback-and-export transaction.
pub fn execute_writeback_and_export_tx(
    request: &WritebackTxRequest,
) -> Result<WritebackTxReceipt, WritebackTxError> {
    execute_writeback_and_export_tx_with_fault(request, None)
}

/// Executes a writeback-and-export transaction, optionally injecting a fault.
pub fn execute_writeback_and_export_tx_with_fault(
    request: &WritebackTxRequest,
    fault: Option<TxFaultPoint>,
) -> Result<WritebackTxReceipt, WritebackTxError> {
    let ops = &request.operations;
    if ops.is_empty() || ops.iter().any(|op| op.edits.is_empty()) {
        return Err(WritebackTxError::EmptyOperations);
    }

    // Duplicate target detection.
    let mut seen = HashSet::new();
    for op in ops {
        if !seen.insert(op.source_path.clone()) {
            return Err(WritebackTxError::DuplicateTarget(op.source_path.clone()));
        }
        if let Some(export) = &op.clean_export_path {
            if !seen.insert(export.clone()) {
                return Err(WritebackTxError::DuplicateTarget(export.clone()));
            }
        }
    }

    // Reject recursive writeback into sanitized exports.
    for op in ops {
        if is_sanitized_export_path(&op.source_path) {
            return Err(WritebackTxError::RecursiveExportRejected(
                op.source_path.clone(),
            ));
        }
    }

    // Symlink / reparse / file-kind validation.
    for op in ops {
        match fs::symlink_metadata(&op.source_path) {
            Ok(meta) => {
                if is_link_like(&meta) || !meta.is_file() {
                    return Err(WritebackTxError::SymlinkRejected(op.source_path.clone()));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(match &op.expected_pre_digest {
                    Some(expected) => WritebackTxError::StaleSource {
                        path: op.source_path.clone(),
                        expected: expected.clone(),
                        actual: None,
                    },
                    None => WritebackTxError::SymlinkRejected(op.source_path.clone()),
                });
            }
            Err(e) => return Err(io_err(e)),
        }
        if let Some(export) = &op.clean_export_path {
            match fs::symlink_metadata(export) {
                Ok(meta) => {
                    if is_link_like(&meta) || meta.is_dir() {
                        return Err(WritebackTxError::SymlinkRejected(export.clone()));
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(io_err(e)),
            }
        }
    }

    let journal_path = request.journal_dir.join(JOURNAL_FILE_NAME);
    match fs::symlink_metadata(&journal_path) {
        Ok(meta) => {
            if is_link_like(&meta) || !meta.is_file() {
                return Err(WritebackTxError::SymlinkRejected(journal_path));
            }
            match load_tx_journal(&journal_path) {
                Err(e) => {
                    return Err(WritebackTxError::RecoveryFailed(format!(
                        "existing tx_journal.json at {} is unreadable or corrupted ({e}); call recover_tx_journal before starting a new transaction",
                        journal_path.display()
                    )));
                }
                Ok(existing) => match existing.phase {
                    TxPhase::Committed | TxPhase::Verified | TxPhase::RolledBack => {}
                    TxPhase::Preparing
                    | TxPhase::Staged
                    | TxPhase::Committing
                    | TxPhase::RollingBack
                    | TxPhase::FailedRetained => {
                        return Err(WritebackTxError::RecoveryFailed(format!(
                            "unresolved tx_journal.json at {} in phase {:?}; call recover_tx_journal before starting a new transaction",
                            journal_path.display(),
                            existing.phase
                        )));
                    }
                },
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(e)),
    }

    // Stale-source checks and pre-write backups (zero changes to originals).
    let mut source_pre = Vec::with_capacity(ops.len());
    let mut backup_receipts = Vec::with_capacity(ops.len());
    for op in ops {
        let actual = read_revision(&op.source_path)?;
        if let Some(expected) = &op.expected_pre_digest {
            if actual.as_ref() != Some(expected) {
                return Err(WritebackTxError::StaleSource {
                    path: op.source_path.clone(),
                    expected: expected.clone(),
                    actual,
                });
            }
        }
        source_pre.push(actual);
        let receipt = ensure_pre_write_backup(&op.source_path, request.backup_dir.as_deref())
            .map_err(|e| WritebackTxError::BackupFailed(e.to_string()))?;
        backup_receipts.push(receipt);
    }

    let safe_id = safe_tx_id(&request.tx_id);
    fs::create_dir_all(&request.journal_dir).map_err(io_err)?;
    let staging_dir = create_fresh_staging_dir(&request.journal_dir, &safe_id)?;
    let stage_backups = staging_dir.join("stage-backups");
    fs::create_dir_all(&stage_backups).map_err(|e| aborted(&staging_dir, io_err(e)))?;

    // Phase 1: stage originals and apply edits.
    let mut pending: Vec<Pending> = Vec::new();
    let mut staged_origs: Vec<PathBuf> = Vec::with_capacity(ops.len());
    for (idx, op) in ops.iter().enumerate() {
        let ext = extension_or(&op.source_path, "xlsx");
        let staged_orig = staging_dir.join(format!("orig-{idx}.{ext}"));
        fs::copy(&op.source_path, &staged_orig).map_err(|e| {
            aborted(
                &staging_dir,
                WritebackTxError::StageFailed(format!("copy {}: {e}", op.source_path.display())),
            )
        })?;
        for edit in &op.edits {
            edit_spreadsheet_cell_with_backup(
                &staged_orig,
                Some(&stage_backups),
                edit.sheet_name.as_deref(),
                edit.cell_ref.as_deref(),
                edit.row,
                edit.column,
                &edit.new_value,
                edit.force_formula,
            )
            .map_err(|e| {
                aborted(
                    &staging_dir,
                    WritebackTxError::StageFailed(format!(
                        "edit {}: {e}",
                        op.source_path.display()
                    )),
                )
            })?;
        }
        staged_origs.push(staged_orig.clone());
        pending.push(Pending {
            kind: TxEntryKind::OriginalWriteback,
            target_path: op.source_path.clone(),
            staged_path: staged_orig,
            pre_tx_digest: source_pre[idx].clone(),
            existed_before: true,
        });
    }

    // Phase 2: derive clean exports from staged originals (never from source_path).
    for (idx, op) in ops.iter().enumerate() {
        let Some(export_path) = &op.clean_export_path else {
            continue;
        };
        let staged_bytes = fs::read(&staged_origs[idx]).map_err(|e| {
            aborted(
                &staging_dir,
                WritebackTxError::StageFailed(format!("read staged original: {e}")),
            )
        })?;
        let logical = logical_name(export_path);
        let sanitize_opts = op.sanitize_options.clone().unwrap_or_default();
        // Dead Law 5: clean exports must use the strictest hidden-content policy and
        // enable every strip flag.
        if !matches!(
            sanitize_opts.hidden_content_policy,
            HiddenContentOutboundPolicy::StripAll
        ) || !sanitize_opts.strip_comments
            || !sanitize_opts.accept_tracked_revisions
            || !sanitize_opts.strip_hidden_sheets
            || !sanitize_opts.strip_external_links
            || !sanitize_opts.strip_speaker_notes
            || !sanitize_opts.strip_document_properties
        {
            return Err(aborted(
                &staging_dir,
                WritebackTxError::SanitizeFailed(
                    "clean export requires StripAll hidden-content policy with all strip flags enabled"
                        .to_string(),
                ),
            ));
        }
        let (sanitized, receipt) = sanitize_ooxml_bytes(&logical, &staged_bytes, &sanitize_opts)
            .map_err(|e| aborted(&staging_dir, WritebackTxError::SanitizeFailed(e)))?;
        receipt
            .ensure_clean_export()
            .map_err(|e| aborted(&staging_dir, WritebackTxError::SanitizeFailed(e)))?;
        let ext = extension_or(export_path, "xlsx");
        let staged_export = staging_dir.join(format!("export-{idx}.{ext}"));
        write_new_file(&staged_export, &sanitized).map_err(|e| {
            aborted(
                &staging_dir,
                WritebackTxError::StageFailed(format!("write staged export: {e}")),
            )
        })?;
        let existed = fs::symlink_metadata(export_path).is_ok();
        let pre_tx = if existed {
            read_revision(export_path).map_err(|e| aborted(&staging_dir, e))?
        } else {
            None
        };
        pending.push(Pending {
            kind: TxEntryKind::CleanExport,
            target_path: export_path.clone(),
            staged_path: staged_export,
            pre_tx_digest: pre_tx,
            existed_before: existed,
        });
    }

    // Phase 3: independent readback and outbound verification.
    let outbound_opts = request.outbound_gate_options.clone().unwrap_or_default();
    let mut entries = Vec::with_capacity(pending.len());
    for p in &pending {
        let staged_bytes = fs::read(&p.staged_path).map_err(|e| {
            aborted(
                &staging_dir,
                WritebackTxError::VerificationFailed(format!("read staged artifact: {e}")),
            )
        })?;
        match p.kind {
            TxEntryKind::OriginalWriteback => {
                load_projection_from_path(&p.staged_path, &ProjectionLoadOptions::default())
                    .map_err(|e| {
                        aborted(
                            &staging_dir,
                            WritebackTxError::VerificationFailed(format!(
                                "projection readback {}: {e}",
                                p.staged_path.display()
                            )),
                        )
                    })?;
            }
            TxEntryKind::CleanExport => {
                let logical = logical_name(&p.target_path);
                let report = scan_outbound_bytes(&logical, &staged_bytes, &outbound_opts);
                if !report.passed || report.coverage_incomplete || !report.findings.is_empty() {
                    return Err(aborted(
                        &staging_dir,
                        WritebackTxError::VerificationFailed(format!(
                            "outbound scan failed for {}",
                            p.target_path.display()
                        )),
                    ));
                }
            }
        }
        entries.push(TxEntry {
            kind: p.kind,
            target_path: p.target_path.clone(),
            staged_path: p.staged_path.clone(),
            backup_bak_path: None,
            pre_tx_digest: p.pre_tx_digest.clone(),
            expected_post_digest: ContentRevision::of_bytes(&staged_bytes),
            existed_before: p.existed_before,
            committed: false,
        });
    }

    if fault == Some(TxFaultPoint::BeforeJournalWrite) {
        remove_dir_if_exists(&staging_dir);
        return Err(WritebackTxError::InjectedFault(
            TxFaultPoint::BeforeJournalWrite,
        ));
    }

    let mut journal = TxJournal {
        schema_version: WRITEBACK_TX_SCHEMA_VERSION.to_string(),
        tx_id: request.tx_id.clone(),
        phase: TxPhase::Preparing,
        staging_dir: staging_dir.clone(),
        backup_receipts,
        entries,
        failure_reason: None,
    };
    persist_journal(&journal_path, &journal)?;
    journal.phase = TxPhase::Staged;
    persist_journal(&journal_path, &journal)?;
    if fault == Some(TxFaultPoint::AfterJournalStaged) {
        return Err(WritebackTxError::InjectedFault(
            TxFaultPoint::AfterJournalStaged,
        ));
    }

    // Phase 4: journaled commit with .bak protection.
    journal.phase = TxPhase::Committing;
    persist_journal(&journal_path, &journal)?;
    let total = journal.entries.len();
    for idx in 0..total {
        let entry = journal.entries[idx].clone();
        if entry.existed_before {
            let live = read_revision(&entry.target_path)?;
            match (live, entry.pre_tx_digest.clone()) {
                (Some(live), Some(pre)) if live == pre => {}
                (actual, expected) => {
                    let err = WritebackTxError::StaleSource {
                        path: entry.target_path.clone(),
                        expected: expected.unwrap_or_else(|| entry.expected_post_digest.clone()),
                        actual,
                    };
                    return Err(rollback_after_error(&journal_path, err));
                }
            }
            let bak = free_sibling(&entry.target_path, &safe_id, idx, "bak");
            journal.entries[idx].backup_bak_path = Some(bak.clone());
            persist_journal(&journal_path, &journal)?;
            if let Err(e) = fs::rename(&entry.target_path, &bak) {
                return Err(rollback_after_error(
                    &journal_path,
                    WritebackTxError::CommitFailed(format!(
                        "move {} to backup: {e}",
                        entry.target_path.display()
                    )),
                ));
            }
            let staged_bytes = match fs::read(&entry.staged_path) {
                Ok(b) => b,
                Err(e) => {
                    return Err(rollback_after_error(
                        &journal_path,
                        WritebackTxError::CommitFailed(format!("read staged bytes: {e}")),
                    ));
                }
            };
            let tmp = free_sibling(&entry.target_path, &safe_id, idx, "tmp");
            let replaced = write_new_file(&tmp, &staged_bytes)
                .and_then(|_| fs::rename(&tmp, &entry.target_path));
            if let Err(e) = replaced {
                let _ = fs::remove_file(&tmp);
                return Err(rollback_after_error(
                    &journal_path,
                    WritebackTxError::CommitFailed(format!(
                        "replace {}: {e}",
                        entry.target_path.display()
                    )),
                ));
            }
        } else {
            if fs::symlink_metadata(&entry.target_path).is_ok() {
                return Err(rollback_after_error(
                    &journal_path,
                    WritebackTxError::TargetAlreadyExists(entry.target_path.clone()),
                ));
            }
            if let Some(parent) = entry.target_path.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(e) = fs::create_dir_all(parent) {
                        return Err(rollback_after_error(
                            &journal_path,
                            WritebackTxError::CommitFailed(format!("create parent: {e}")),
                        ));
                    }
                }
            }
            let staged_bytes = match fs::read(&entry.staged_path) {
                Ok(b) => b,
                Err(e) => {
                    return Err(rollback_after_error(
                        &journal_path,
                        WritebackTxError::CommitFailed(format!("read staged bytes: {e}")),
                    ));
                }
            };
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&entry.target_path)
            {
                Ok(mut file) => {
                    if let Err(e) = file.write_all(&staged_bytes).and_then(|_| file.sync_all()) {
                        drop(file);
                        let _ = fs::remove_file(&entry.target_path);
                        return Err(rollback_after_error(
                            &journal_path,
                            WritebackTxError::CommitFailed(format!(
                                "write {}: {e}",
                                entry.target_path.display()
                            )),
                        ));
                    }
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    return Err(rollback_after_error(
                        &journal_path,
                        WritebackTxError::TargetAlreadyExists(entry.target_path.clone()),
                    ));
                }
                Err(e) => {
                    return Err(rollback_after_error(
                        &journal_path,
                        WritebackTxError::CommitFailed(format!(
                            "create {}: {e}",
                            entry.target_path.display()
                        )),
                    ));
                }
            }
        }

        journal.entries[idx].committed = true;
        persist_journal(&journal_path, &journal)?;

        if idx == 0 && fault == Some(TxFaultPoint::AfterFirstCommit) {
            return Err(WritebackTxError::InjectedFault(
                TxFaultPoint::AfterFirstCommit,
            ));
        }
        if idx + 1 == total && fault == Some(TxFaultPoint::AfterLastCommitBeforeVerify) {
            return Err(WritebackTxError::InjectedFault(
                TxFaultPoint::AfterLastCommitBeforeVerify,
            ));
        }
    }

    // Post-commit readback verification.
    for entry in &journal.entries {
        let live = match read_revision(&entry.target_path) {
            Ok(v) => v,
            Err(e) => {
                return Err(rollback_after_error(
                    &journal_path,
                    WritebackTxError::VerificationFailed(e.to_string()),
                ));
            }
        };
        if live.as_ref() != Some(&entry.expected_post_digest) {
            return Err(rollback_after_error(
                &journal_path,
                WritebackTxError::VerificationFailed(format!(
                    "post-commit digest mismatch at {}",
                    entry.target_path.display()
                )),
            ));
        }
    }

    journal.phase = TxPhase::Committed;
    persist_journal(&journal_path, &journal)?;
    if fault == Some(TxFaultPoint::BeforeManifestFinalize) {
        return Err(WritebackTxError::InjectedFault(
            TxFaultPoint::BeforeManifestFinalize,
        ));
    }

    cleanup_backups_and_staging(&journal);
    journal.phase = TxPhase::Verified;
    persist_journal(&journal_path, &journal)?;
    Ok(WritebackTxReceipt {
        tx_id: journal.tx_id.clone(),
        journal_path,
        phase: journal.phase,
        backup_receipts: journal.backup_receipts,
        entries: journal.entries,
    })
}

/// Recovers a transaction journal, rolling back or finalizing as appropriate.
pub fn recover_tx_journal(journal_path: &Path) -> Result<TxRecoveryReport, WritebackTxError> {
    match fs::symlink_metadata(journal_path) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(TxRecoveryReport {
                tx_id: String::new(),
                initial_phase: TxPhase::Preparing,
                final_phase: TxPhase::RolledBack,
                restored_targets: vec![],
                removed_exports: vec![],
                preserved_external_files: vec![],
                idempotent_noop: true,
            });
        }
        Err(e) => return Err(io_err(e)),
    }

    let mut journal = load_tx_journal(journal_path)?;
    let initial_phase = journal.phase;
    match initial_phase {
        TxPhase::Verified | TxPhase::RolledBack | TxPhase::FailedRetained => {
            return Ok(noop_report(&journal, initial_phase));
        }
        TxPhase::Committed => {
            validate_staging_dir_under_journal_parent(journal_path, &journal.staging_dir)?;
            return finalize_committed(journal, journal_path, initial_phase);
        }
        TxPhase::Preparing | TxPhase::Staged | TxPhase::Committing | TxPhase::RollingBack => {}
    }
    validate_staging_dir_under_journal_parent(journal_path, &journal.staging_dir)?;

    journal.phase = TxPhase::RollingBack;
    persist_journal(journal_path, &journal)?;

    let mut restored_targets = Vec::new();
    let mut removed_exports = Vec::new();
    let mut preserved = Vec::new();
    let mut retained = false;

    for idx in (0..journal.entries.len()).rev() {
        let entry = journal.entries[idx].clone();
        if entry.existed_before {
            let ok = rollback_existing_entry(
                &journal,
                idx,
                &entry,
                &mut restored_targets,
                &mut preserved,
            )?;
            if !ok {
                retained = true;
            }
        } else if fs::symlink_metadata(&entry.target_path).is_ok() {
            match read_revision(&entry.target_path)? {
                Some(rev) if rev == entry.expected_post_digest => {
                    fs::remove_file(&entry.target_path).map_err(|e| {
                        WritebackTxError::RecoveryFailed(format!(
                            "remove {}: {e}",
                            entry.target_path.display()
                        ))
                    })?;
                    removed_exports.push(entry.target_path.clone());
                }
                _ => preserved.push(entry.target_path.clone()),
            }
        }
    }

    remove_dir_if_exists(&journal.staging_dir);
    journal.phase = if retained {
        TxPhase::FailedRetained
    } else {
        TxPhase::RolledBack
    };
    persist_journal(journal_path, &journal)?;
    Ok(TxRecoveryReport {
        tx_id: journal.tx_id.clone(),
        initial_phase,
        final_phase: journal.phase,
        restored_targets,
        removed_exports,
        preserved_external_files: preserved,
        idempotent_noop: false,
    })
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn create_fresh_staging_dir(
    journal_dir: &Path,
    safe_id: &str,
) -> Result<PathBuf, WritebackTxError> {
    let primary = journal_dir.join(format!("staging-{safe_id}"));
    match fs::create_dir(&primary) {
        Ok(()) => return Ok(primary),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_err(e)),
    }

    let pid = std::process::id();
    for _ in 0..1024 {
        let nonce = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
        let candidate = journal_dir.join(format!("staging-{safe_id}-{pid}-{nonce}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_err(e)),
        }
    }

    Err(WritebackTxError::StageFailed(format!(
        "exhausted 1024 attempts to create a fresh staging directory for tx {safe_id}"
    )))
}

fn validate_staging_dir_under_journal_parent(
    journal_path: &Path,
    staging_dir: &Path,
) -> Result<(), WritebackTxError> {
    if staging_dir.as_os_str().is_empty() {
        return Err(WritebackTxError::RecoveryFailed(
            "refusing to delete an empty staging_dir path".to_string(),
        ));
    }
    if staging_dir
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(WritebackTxError::RecoveryFailed(format!(
            "refusing to delete staging_dir {} containing parent-directory components",
            staging_dir.display()
        )));
    }

    let journal_parent = journal_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_journal_parent = fs::canonicalize(journal_parent).map_err(io_err)?;

    match fs::symlink_metadata(staging_dir) {
        Ok(meta) => {
            if is_link_like(&meta) {
                return Err(WritebackTxError::RecoveryFailed(format!(
                    "refusing to remove symlink staging_dir {}",
                    staging_dir.display()
                )));
            }
            let canon_staging = fs::canonicalize(staging_dir).map_err(io_err)?;
            let parent = staging_dir
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let canon_parent = fs::canonicalize(parent).map_err(io_err)?;
            if !canon_parent.starts_with(&canon_journal_parent)
                || !canon_staging.starts_with(&canon_journal_parent)
                || canon_staging == canon_journal_parent
            {
                return Err(WritebackTxError::RecoveryFailed(format!(
                    "refusing to delete out-of-bounds staging_dir {} (must be strictly under {})",
                    staging_dir.display(),
                    canon_journal_parent.display()
                )));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if staging_dir.file_name().is_none() {
                return Err(WritebackTxError::RecoveryFailed(format!(
                    "refusing to delete staging_dir {} without a file name",
                    staging_dir.display()
                )));
            }
            let parent = staging_dir.parent().ok_or_else(|| {
                WritebackTxError::RecoveryFailed(format!(
                    "refusing to delete staging_dir {} without a parent directory",
                    staging_dir.display()
                ))
            })?;
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let canon_parent = fs::canonicalize(parent).map_err(|e| {
                WritebackTxError::RecoveryFailed(format!(
                    "refusing to delete staging_dir {} because its parent {} cannot be canonicalized ({e})",
                    staging_dir.display(),
                    parent.display()
                ))
            })?;
            if !canon_parent.starts_with(&canon_journal_parent) {
                return Err(WritebackTxError::RecoveryFailed(format!(
                    "refusing to delete out-of-bounds staging_dir {} (must be strictly under {})",
                    staging_dir.display(),
                    canon_journal_parent.display()
                )));
            }
        }
        Err(e) => return Err(io_err(e)),
    }
    Ok(())
}

fn persist_journal(journal_path: &Path, journal: &TxJournal) -> Result<(), WritebackTxError> {
    let json =
        serde_json::to_vec_pretty(journal).map_err(|e| WritebackTxError::Io(e.to_string()))?;
    if let Some(parent) = journal_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(io_err)?;
        }
    }
    let tmp = sibling_with(journal_path, "tmp");
    let mut file = match OpenOptions::new().write(true).create_new(true).open(&tmp) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(io_err)?
        }
        Err(e) => return Err(io_err(e)),
    };
    file.write_all(&json).map_err(io_err)?;
    file.sync_all().map_err(io_err)?;
    drop(file);

    let bak = sibling_with(journal_path, "bak");
    let had_existing = journal_path.exists();
    if had_existing {
        let _ = fs::remove_file(&bak);
        fs::rename(journal_path, &bak).map_err(io_err)?;
    }
    if let Err(e) = fs::rename(&tmp, journal_path) {
        if had_existing {
            let _ = fs::rename(&bak, journal_path);
        }
        let _ = fs::remove_file(&tmp);
        return Err(io_err(e));
    }
    Ok(())
}

fn finalize_committed(
    mut journal: TxJournal,
    journal_path: &Path,
    initial_phase: TxPhase,
) -> Result<TxRecoveryReport, WritebackTxError> {
    let mut preserved = Vec::new();
    let mut all_match = true;
    for entry in &journal.entries {
        match read_revision(&entry.target_path)? {
            Some(rev) if rev == entry.expected_post_digest => {}
            _ => {
                preserved.push(entry.target_path.clone());
                all_match = false;
            }
        }
    }
    if all_match {
        validate_staging_dir_under_journal_parent(journal_path, &journal.staging_dir)?;
        cleanup_backups_and_staging(&journal);
        journal.phase = TxPhase::Verified;
        persist_journal(journal_path, &journal)?;
        Ok(TxRecoveryReport {
            tx_id: journal.tx_id.clone(),
            initial_phase,
            final_phase: TxPhase::Verified,
            restored_targets: vec![],
            removed_exports: vec![],
            preserved_external_files: vec![],
            idempotent_noop: false,
        })
    } else {
        journal.phase = TxPhase::FailedRetained;
        journal.failure_reason = Some("committed targets were modified externally".to_string());
        persist_journal(journal_path, &journal)?;
        Ok(TxRecoveryReport {
            tx_id: journal.tx_id.clone(),
            initial_phase,
            final_phase: TxPhase::FailedRetained,
            restored_targets: vec![],
            removed_exports: vec![],
            preserved_external_files: preserved,
            idempotent_noop: false,
        })
    }
}

fn rollback_existing_entry(
    journal: &TxJournal,
    idx: usize,
    entry: &TxEntry,
    restored: &mut Vec<PathBuf>,
    preserved: &mut Vec<PathBuf>,
) -> Result<bool, WritebackTxError> {
    let target = &entry.target_path;
    let pre = entry.pre_tx_digest.clone();
    let post = &entry.expected_post_digest;
    let bak = entry
        .backup_bak_path
        .as_ref()
        .filter(|p| fs::symlink_metadata(p).is_ok());
    let live = read_revision(target)?;

    if let Some(bak_path) = bak {
        match live {
            None => {
                fs::rename(bak_path, target).map_err(|e| {
                    WritebackTxError::RecoveryFailed(format!("restore {}: {e}", target.display()))
                })?;
                verify_pre(target, &pre)?;
                restored.push(target.clone());
                Ok(true)
            }
            Some(live) => {
                if matches_pre(&pre, &live) {
                    let _ = fs::remove_file(bak_path);
                    Ok(true)
                } else if &live == post {
                    let _ = fs::remove_file(target);
                    fs::rename(bak_path, target).map_err(|e| {
                        WritebackTxError::RecoveryFailed(format!(
                            "restore {}: {e}",
                            target.display()
                        ))
                    })?;
                    verify_pre(target, &pre)?;
                    restored.push(target.clone());
                    Ok(true)
                } else {
                    preserved.push(target.clone());
                    Ok(false)
                }
            }
        }
    } else {
        match live {
            Some(live) if matches_pre(&pre, &live) => Ok(true),
            Some(live) if &live == post => match backup_receipt_for(journal, idx) {
                Some(receipt) => match restore_from_receipt(receipt) {
                    Ok(()) => {
                        restored.push(target.clone());
                        Ok(true)
                    }
                    Err(_) => Ok(false),
                },
                None => Ok(false),
            },
            Some(_) => {
                preserved.push(target.clone());
                Ok(false)
            }
            None => Ok(true),
        }
    }
}

fn restore_from_receipt(receipt: &PreWriteBackupReceipt) -> Result<(), String> {
    restore_from_pre_write_backup(receipt).map_err(|e| e.to_string())
}

fn backup_receipt_for(journal: &TxJournal, idx: usize) -> Option<&PreWriteBackupReceipt> {
    if journal.entries.get(idx)?.kind != TxEntryKind::OriginalWriteback {
        return None;
    }
    let original_index = journal.entries[..idx]
        .iter()
        .filter(|e| e.kind == TxEntryKind::OriginalWriteback)
        .count();
    journal.backup_receipts.get(original_index)
}

fn verify_pre(target: &Path, pre: &Option<ContentRevision>) -> Result<(), WritebackTxError> {
    if let Some(expected) = pre {
        let live = read_revision(target)?.ok_or_else(|| {
            WritebackTxError::RecoveryFailed(format!(
                "restored target missing: {}",
                target.display()
            ))
        })?;
        if &live != expected {
            return Err(WritebackTxError::RecoveryFailed(format!(
                "restored target digest mismatch: {}",
                target.display()
            )));
        }
    }
    Ok(())
}

fn matches_pre(pre: &Option<ContentRevision>, live: &ContentRevision) -> bool {
    pre.as_ref().map(|p| p == live).unwrap_or(false)
}

fn cleanup_backups_and_staging(journal: &TxJournal) {
    for entry in &journal.entries {
        if let Some(bak) = &entry.backup_bak_path {
            let _ = fs::remove_file(bak);
        }
    }
    remove_dir_if_exists(&journal.staging_dir);
}

fn rollback_after_error(journal_path: &Path, error: WritebackTxError) -> WritebackTxError {
    match recover_tx_journal(journal_path) {
        Ok(_) => error,
        Err(rb) => WritebackTxError::RecoveryFailed(format!("{error}; rollback failed: {rb}")),
    }
}

fn noop_report(journal: &TxJournal, phase: TxPhase) -> TxRecoveryReport {
    TxRecoveryReport {
        tx_id: journal.tx_id.clone(),
        initial_phase: phase,
        final_phase: phase,
        restored_targets: vec![],
        removed_exports: vec![],
        preserved_external_files: vec![],
        idempotent_noop: true,
    }
}

fn read_revision(path: &Path) -> Result<Option<ContentRevision>, WritebackTxError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(ContentRevision::of_bytes(&bytes))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err(e)),
    }
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn free_sibling(target: &Path, tag: &str, idx: usize, suffix: &str) -> PathBuf {
    let base = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "target".to_string());
    let mut n = 0u32;
    loop {
        let name = if n == 0 {
            format!("{base}.{tag}.{idx}.{suffix}")
        } else {
            format!("{base}.{tag}.{idx}.{n}.{suffix}")
        };
        let candidate = target.with_file_name(name);
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
        n = n.wrapping_add(1);
    }
}

fn sibling_with(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(".");
    name.push(suffix);
    path.with_file_name(name)
}

fn extension_or(path: &Path, fallback: &str) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| fallback.to_string())
}

fn logical_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn safe_tx_id(tx_id: &str) -> String {
    let cleaned: String = tx_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "tx".to_string()
    } else {
        cleaned
    }
}

fn is_link_like(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || windows_reparse_point(meta)
}

#[cfg(windows)]
fn windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn remove_dir_if_exists(path: &Path) {
    if fs::symlink_metadata(path).is_ok() {
        let _ = fs::remove_dir_all(path);
    }
}

fn aborted(staging_dir: &Path, err: WritebackTxError) -> WritebackTxError {
    remove_dir_if_exists(staging_dir);
    err
}

fn io_err(e: std::io::Error) -> WritebackTxError {
    WritebackTxError::Io(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound_leak_gate::{scan_outbound_path, OutboundGateOptions};
    use crate::sheet_projection::{
        load_projection_from_path, ProjectedCell, ProjectionLoadOptions,
    };
    use std::fs;
    use std::path::{Path, PathBuf};

    fn unique_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "diff_sdk_writeback_tx_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_budget_xlsx(
        b2_val: &str,
        include_hidden_sheet: bool,
        visible_secret: Option<&str>,
    ) -> Vec<u8> {
        use std::io::{Cursor, Write};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let note_header_cell = if visible_secret.is_some() {
            r#"<c r="C1" t="inlineStr"><is><t>note</t></is></c>"#
        } else {
            ""
        };
        let note_value_cell = match visible_secret {
            Some(secret) => format!(r#"<c r="C2" t="inlineStr"><is><t>{}</t></is></c>"#, secret),
            None => String::new(),
        };

        let sheet1_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c><c r="B1" t="inlineStr"><is><t>amount</t></is></c>{note_header_cell}</row><row r="2"><c r="A2" t="inlineStr"><is><t>item-1</t></is></c><c r="B2" t="inlineStr"><is><t>{b2_val}</t></is></c>{note_value_cell}</row></sheetData></worksheet>"#
        );

        let sheet2_override = if include_hidden_sheet {
            r#"<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>"#
        } else {
            ""
        };
        let content_types_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>{sheet2_override}</Types>"#
        );

        let root_rels_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;

        let secret_sheet_element = if include_hidden_sheet {
            r#"<sheet name="Secret" sheetId="2" state="hidden" r:id="rId2"/>"#
        } else {
            ""
        };
        let workbook_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/>{secret_sheet_element}</sheets></workbook>"#
        );

        let secret_rel = if include_hidden_sheet {
            r#"<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>"#
        } else {
            ""
        };
        let workbook_rels_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>{secret_rel}</Relationships>"#
        );

        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        {
            let mut add = |name: &str, data: &str| {
                let options =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
                zip.start_file(name, options).unwrap();
                zip.write_all(data.as_bytes()).unwrap();
            };

            add("[Content_Types].xml", &content_types_xml);
            add("_rels/.rels", root_rels_xml);
            add("xl/workbook.xml", &workbook_xml);
            add("xl/_rels/workbook.xml.rels", &workbook_rels_xml);
            add("xl/worksheets/sheet1.xml", &sheet1_xml);
            if include_hidden_sheet {
                add(
                    "xl/worksheets/sheet2.xml",
                    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>hidden-secret</t></is></c></row></sheetData></worksheet>"#,
                );
            }
        }
        zip.finish().unwrap().into_inner()
    }

    fn edit_b2(value: &str) -> CellEditOp {
        CellEditOp {
            sheet_name: Some("Sheet1".to_string()),
            cell_ref: Some("B2".to_string()),
            row: None,
            column: None,
            new_value: value.to_string(),
            force_formula: false,
        }
    }

    fn tx_request(
        tx_id: &str,
        dir: &Path,
        source: &Path,
        clean: Option<PathBuf>,
    ) -> WritebackTxRequest {
        let journal_dir = dir.join("journal");
        let backup_dir = dir.join("backups");
        fs::create_dir_all(&journal_dir).unwrap();
        fs::create_dir_all(&backup_dir).unwrap();
        WritebackTxRequest {
            tx_id: tx_id.to_string(),
            journal_dir,
            backup_dir: Some(backup_dir),
            operations: vec![OriginalWritebackSpec {
                source_path: source.to_path_buf(),
                edits: vec![edit_b2("60")],
                expected_pre_digest: None,
                clean_export_path: clean,
                sanitize_options: Some(OoxmlSanitizeOptions::default()),
            }],
            outbound_gate_options: Some(OutboundGateOptions::default()),
        }
    }

    #[test]
    fn joint_writeback_30_to_60_and_clean_export_propagates_new_value_and_strips_hidden() {
        let dir = unique_dir("joint");
        let original = dir.join("budget_v1.xlsx");
        let clean = dir.join("budget_v1_clean.xlsx");
        let original_bytes = build_budget_xlsx("30", true, None);
        fs::write(&original, &original_bytes).unwrap();

        let req = tx_request("tx-joint", &dir, &original, Some(clean.clone()));
        let receipt =
            execute_writeback_and_export_tx(&req).expect("joint writeback should succeed");
        assert_eq!(receipt.phase, TxPhase::Verified);

        let original_proj = load_projection_from_path(&original, &ProjectionLoadOptions::default())
            .expect("load original projection");
        let clean_proj = load_projection_from_path(&clean, &ProjectionLoadOptions::default())
            .expect("load clean projection");

        assert_eq!(
            original_proj.rows[0].cells.get("amount"),
            Some(&ProjectedCell::Text("60".to_string()))
        );
        assert_eq!(
            clean_proj.rows[0].cells.get("amount"),
            Some(&ProjectedCell::Text("60".to_string()))
        );
        assert!(!clean_proj
            .available_containers
            .iter()
            .any(|c| c.as_str() == "Secret"));

        let gate_report = scan_outbound_path(&clean, &OutboundGateOptions::default())
            .expect("clean export should pass outbound gate");
        assert!(gate_report.passed);
        assert!(gate_report.findings.is_empty());

        restore_from_pre_write_backup(&receipt.backup_receipts[0]).expect("restore backup");
        assert_eq!(fs::read(&original).unwrap(), original_bytes);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_failure_rolls_back_all_and_leaves_original_at_30() {
        let dir = unique_dir("export_fail");
        let original = dir.join("budget_v1.xlsx");
        let clean = dir.join("budget_v1_clean.xlsx");
        let original_bytes = build_budget_xlsx(
            "30",
            true,
            Some(concat!("Token: sk", "_live_", "0123456789abcdefghij1234")),
        );
        fs::write(&original, &original_bytes).unwrap();

        let req = tx_request("tx-export-fail", &dir, &original, Some(clean.clone()));
        let result = execute_writeback_and_export_tx(&req);
        assert!(result.is_err());

        assert_eq!(fs::read(&original).unwrap(), original_bytes);
        assert!(!clean.exists());
        let proj = load_projection_from_path(&original, &ProjectionLoadOptions::default())
            .expect("load original projection");
        assert_eq!(
            proj.rows[0].cells.get("amount"),
            Some(&ProjectedCell::Text("30".to_string()))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_recovery_five_fault_points_idempotent_and_preserves_external_files() {
        let points = [
            TxFaultPoint::BeforeJournalWrite,
            TxFaultPoint::AfterJournalStaged,
            TxFaultPoint::AfterFirstCommit,
            TxFaultPoint::AfterLastCommitBeforeVerify,
            TxFaultPoint::BeforeManifestFinalize,
        ];

        for point in points {
            let dir = unique_dir("fault");
            let original = dir.join("budget_v1.xlsx");
            let clean = dir.join("budget_v1_clean.xlsx");
            let pre_tx_bytes = build_budget_xlsx("30", true, None);
            fs::write(&original, &pre_tx_bytes).unwrap();

            let tx_id = format!("tx-fault-{:?}", point);
            let req = tx_request(&tx_id, &dir, &original, Some(clean.clone()));
            let result = execute_writeback_and_export_tx_with_fault(&req, Some(point));
            match result {
                Err(WritebackTxError::InjectedFault(actual)) => assert_eq!(actual, point),
                other => panic!("expected InjectedFault({:?}), got {:?}", point, other),
            }

            if point == TxFaultPoint::AfterFirstCommit {
                fs::write(&clean, b"external-new-content").unwrap();
            }

            let journal_path = dir.join("journal").join("tx_journal.json");
            let first = recover_tx_journal(&journal_path).expect("first recovery should succeed");

            if point == TxFaultPoint::BeforeManifestFinalize {
                assert_eq!(first.final_phase, TxPhase::Verified);
                let original_proj =
                    load_projection_from_path(&original, &ProjectionLoadOptions::default())
                        .expect("load original projection");
                let clean_proj =
                    load_projection_from_path(&clean, &ProjectionLoadOptions::default())
                        .expect("load clean projection");
                let expected = Some(ProjectedCell::Text("60".to_string()));
                assert_eq!(original_proj.rows[0].cells.get("amount"), expected.as_ref());
                assert_eq!(clean_proj.rows[0].cells.get("amount"), expected.as_ref());
            } else {
                assert_eq!(first.final_phase, TxPhase::RolledBack);
                assert_eq!(fs::read(&original).unwrap(), pre_tx_bytes);
                if point == TxFaultPoint::AfterFirstCommit {
                    assert_eq!(fs::read(&clean).unwrap(), b"external-new-content");
                    assert!(first.preserved_external_files.contains(&clean));
                }
            }

            let second = recover_tx_journal(&journal_path).expect("second recovery should succeed");
            assert!(second.idempotent_noop);
            assert_eq!(second.final_phase, first.final_phase);

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn rejects_empty_operations_and_recursive_clean_export_source() {
        let dir = unique_dir("reject");
        let journal_dir = dir.join("journal");
        fs::create_dir_all(&journal_dir).unwrap();
        let empty_req = WritebackTxRequest {
            tx_id: "tx-empty".to_string(),
            journal_dir,
            backup_dir: Some(dir.join("backups")),
            operations: Vec::new(),
            outbound_gate_options: Some(OutboundGateOptions::default()),
        };
        let err = execute_writeback_and_export_tx(&empty_req)
            .expect_err("empty operations should be rejected");
        assert_eq!(err, WritebackTxError::EmptyOperations);
        let _ = fs::remove_dir_all(&dir);

        for segment in ["_clean_export", "sanitized_exports"] {
            let dir = unique_dir("recursive");
            let source_dir = dir.join(segment);
            fs::create_dir_all(&source_dir).unwrap();
            let source = source_dir.join("budget_v1.xlsx");
            let pre_bytes = build_budget_xlsx("30", false, None);
            fs::write(&source, &pre_bytes).unwrap();
            let clean = dir.join("exports").join("budget_v1_clean.xlsx");

            let req = tx_request("tx-recursive", &dir, &source, Some(clean.clone()));
            let err = execute_writeback_and_export_tx(&req)
                .expect_err("recursive clean-export source should be rejected");
            match err {
                WritebackTxError::RecursiveExportRejected(_) => {}
                other => panic!("unexpected error: {:?}", other),
            }
            assert_eq!(fs::read(&source).unwrap(), pre_bytes);
            assert!(!clean.exists());

            let _ = fs::remove_dir_all(&dir);
        }
    }

    fn snapshot_staging_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).unwrap();
                if meta.is_dir() {
                    stack.push(path);
                } else {
                    let rel = path
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    out.push((rel, fs::read(&path).unwrap()));
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[test]
    fn unresolved_tx_journal_blocks_new_transaction_until_recovered() {
        let dir = unique_dir("unresolved-tx");
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("budget_v1.xlsx");
        fs::write(&source, build_budget_xlsx("30", false, None)).unwrap();

        let first_req = tx_request("tx-unresolved", &dir, &source, None);
        let journal_path = first_req.journal_dir.join(JOURNAL_FILE_NAME);
        let err = execute_writeback_and_export_tx_with_fault(
            &first_req,
            Some(TxFaultPoint::AfterFirstCommit),
        )
        .expect_err("fault should abort the first transaction");
        assert!(matches!(
            err,
            WritebackTxError::InjectedFault(TxFaultPoint::AfterFirstCommit)
        ));

        let interrupted = load_tx_journal(&journal_path).unwrap();
        assert_eq!(interrupted.phase, TxPhase::Committing);
        let staging_dir = interrupted.staging_dir.clone();
        assert!(staging_dir.is_dir());
        let journal_before = fs::read(&journal_path).unwrap();
        let staging_before = snapshot_staging_tree(&staging_dir);

        let blocked_req = tx_request("tx-blocked", &dir, &source, None);
        let blocked = execute_writeback_and_export_tx(&blocked_req)
            .expect_err("unresolved journal must block a new transaction");
        match blocked {
            WritebackTxError::RecoveryFailed(message) => {
                assert!(message.contains("unresolved tx_journal.json"), "{message}");
                assert!(message.contains("Committing"), "{message}");
            }
            other => panic!("unexpected error: {:?}", other),
        }
        assert_eq!(fs::read(&journal_path).unwrap(), journal_before);
        assert_eq!(snapshot_staging_tree(&staging_dir), staging_before);

        let recovery = recover_tx_journal(&journal_path).unwrap();
        assert_eq!(recovery.final_phase, TxPhase::RolledBack);

        let after_recovery_req = tx_request("tx-after-recovery", &dir, &source, None);
        let receipt = execute_writeback_and_export_tx(&after_recovery_req).unwrap();
        assert_eq!(receipt.phase, TxPhase::Verified);
        let _ = fs::remove_dir_all(&dir);

        let failed_dir = unique_dir("unresolved-failed-retained");
        fs::create_dir_all(&failed_dir).unwrap();
        let failed_source = failed_dir.join("budget_v1.xlsx");
        fs::write(&failed_source, build_budget_xlsx("30", false, None)).unwrap();
        let failed_req = tx_request("tx-failed-retained", &failed_dir, &failed_source, None);
        let failed_journal_path = failed_req.journal_dir.join(JOURNAL_FILE_NAME);
        let failed_seed = execute_writeback_and_export_tx_with_fault(
            &failed_req,
            Some(TxFaultPoint::AfterFirstCommit),
        )
        .expect_err("fault should abort the seed transaction");
        assert!(matches!(
            failed_seed,
            WritebackTxError::InjectedFault(TxFaultPoint::AfterFirstCommit)
        ));

        let mut failed_journal = load_tx_journal(&failed_journal_path).unwrap();
        let failed_staging_dir = failed_journal.staging_dir.clone();
        fs::create_dir_all(&failed_staging_dir).unwrap();
        let sentinel = failed_staging_dir.join("sentinel.txt");
        fs::write(&sentinel, b"retain-me").unwrap();
        failed_journal.phase = TxPhase::FailedRetained;
        fs::write(
            &failed_journal_path,
            serde_json::to_vec_pretty(&failed_journal).unwrap(),
        )
        .unwrap();
        let failed_journal_before = fs::read(&failed_journal_path).unwrap();

        let retry_req = tx_request("tx-failed-retry", &failed_dir, &failed_source, None);
        let retry_err = execute_writeback_and_export_tx(&retry_req)
            .expect_err("FailedRetained journal must block a new transaction");
        match retry_err {
            WritebackTxError::RecoveryFailed(message) => {
                assert!(message.contains("FailedRetained"), "{message}");
            }
            other => panic!("unexpected error: {:?}", other),
        }
        assert_eq!(
            fs::read(&failed_journal_path).unwrap(),
            failed_journal_before
        );
        assert_eq!(fs::read(&sentinel).unwrap(), b"retain-me".to_vec());
        let _ = fs::remove_dir_all(&failed_dir);

        let no_clobber_dir = unique_dir("no-clobber-staging");
        fs::create_dir_all(&no_clobber_dir).unwrap();
        let no_clobber_source = no_clobber_dir.join("budget_v1.xlsx");
        fs::write(&no_clobber_source, build_budget_xlsx("30", false, None)).unwrap();
        let no_clobber_req = tx_request("tx-no-clobber", &no_clobber_dir, &no_clobber_source, None);
        let existing_staging = no_clobber_req.journal_dir.join("staging-tx-no-clobber");
        fs::create_dir_all(&existing_staging).unwrap();
        let keep_file = existing_staging.join("keep.txt");
        fs::write(&keep_file, b"must-not-be-deleted").unwrap();

        let no_clobber_receipt = execute_writeback_and_export_tx(&no_clobber_req).unwrap();
        assert_eq!(no_clobber_receipt.phase, TxPhase::Verified);
        assert_eq!(
            fs::read(&keep_file).unwrap(),
            b"must-not-be-deleted".to_vec()
        );
        assert!(existing_staging.is_dir());
        let _ = fs::remove_dir_all(&no_clobber_dir);
    }

    #[test]
    fn recover_tx_journal_refuses_to_delete_out_of_bounds_staging_dir() {
        let dir = unique_dir("oob-staging");
        fs::create_dir_all(&dir).unwrap();
        let external_victim = dir.join("external_victim");
        fs::create_dir_all(&external_victim).unwrap();
        let sentinel = external_victim.join("sentinel.txt");
        fs::write(&sentinel, b"must-survive").unwrap();

        let journal_dir = dir.join("journal");
        fs::create_dir_all(&journal_dir).unwrap();
        let journal_path = journal_dir.join(JOURNAL_FILE_NAME);

        let seed_dir = unique_dir("oob-seed");
        fs::create_dir_all(&seed_dir).unwrap();
        let seed_source = seed_dir.join("budget_v1.xlsx");
        fs::write(&seed_source, build_budget_xlsx("30", false, None)).unwrap();
        let seed_req = tx_request("tx-oob-seed", &seed_dir, &seed_source, None);
        let seed_journal_path = seed_req.journal_dir.join(JOURNAL_FILE_NAME);
        let seed_err = execute_writeback_and_export_tx_with_fault(
            &seed_req,
            Some(TxFaultPoint::AfterFirstCommit),
        )
        .expect_err("fault should abort the seed transaction");
        assert!(matches!(
            seed_err,
            WritebackTxError::InjectedFault(TxFaultPoint::AfterFirstCommit)
        ));

        let mut journal = load_tx_journal(&seed_journal_path).unwrap();
        journal.phase = TxPhase::Committing;
        journal.staging_dir = external_victim.clone();
        fs::write(&journal_path, serde_json::to_vec_pretty(&journal).unwrap()).unwrap();

        let err = recover_tx_journal(&journal_path)
            .expect_err("out-of-bounds staging_dir must be rejected");
        match err {
            WritebackTxError::RecoveryFailed(message) => {
                assert!(message.contains("out-of-bounds"), "{message}");
            }
            other => panic!("unexpected error: {:?}", other),
        }
        assert!(external_victim.exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"must-survive".to_vec());

        journal.phase = TxPhase::Committing;
        journal.staging_dir = journal_dir.clone();
        fs::write(&journal_path, serde_json::to_vec_pretty(&journal).unwrap()).unwrap();

        let err = recover_tx_journal(&journal_path)
            .expect_err("journal_dir itself must not be deleted as staging_dir");
        assert!(matches!(err, WritebackTxError::RecoveryFailed(_)));
        assert!(journal_dir.exists());
        assert!(journal_path.exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"must-survive".to_vec());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&seed_dir);
    }
}
