//! Localhost Gateway writeback preview and execution.
//!
//! Provides confined, digest-checked spreadsheet and plain-text edits with
//! mandatory pre-write backups, atomic text replacement, and sanitized OOXML
//! export support. Every error message returned from this module is redacted
//! through [`SecurityContext::redact_error`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Read, Write as _};
use std::path::{Path, PathBuf};

use diff_sdk::outbound_leak_gate::{
    is_sanitized_export_path, OoxmlSanitizeOptions, OutboundGateOptions,
};
use diff_sdk::sheet_projection::ensure_pre_write_backup;
use diff_sdk::writeback_transaction::{
    execute_writeback_and_export_tx, CellEditOp, OriginalWritebackSpec, WritebackTxError,
    WritebackTxRequest,
};
use diff_sdk::ContentRevision;
use serde::{Deserialize, Serialize};

use super::security::{
    blake3_hex, is_symlink_or_reparse, now_unix_ms, strip_verbatim_prefix, PathGuardError,
    SecurityContext,
};

const SPREADSHEET_EXTENSIONS: &[&str] = &["csv", "tsv", "tab", "xlsx", "xlsm"];
const TEXT_EXTENSIONS: &[&str] = &["txt", "md", "json", "toml", "yaml", "yml"];
const MAX_WRITEBACK_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_TEXT_LINE_BYTES: usize = 1024 * 1024;

#[cfg(windows)]
fn resolve_durable_fallback_state_dir() -> PathBuf {
    if let Some(value) = std::env::var_os("LOCALAPPDATA") {
        let value = value.to_string_lossy();
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("DiffSpan")
                .join("gateway_state");
        }
    }
    std::env::temp_dir().join("diffspan_gw_durable_backups")
}

#[cfg(not(windows))]
fn resolve_durable_fallback_state_dir() -> PathBuf {
    if let Some(value) = std::env::var_os("XDG_STATE_HOME") {
        let value = value.to_string_lossy();
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("diffspan")
                .join("gateway_state");
        }
    }
    if let Some(value) = std::env::var_os("HOME") {
        let value = value.to_string_lossy();
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".local")
                .join("state")
                .join("diffspan")
                .join("gateway_state");
        }
    }
    std::env::temp_dir().join("diffspan_gw_durable_backups")
}

fn backup_file_verified(path: &Path, expected_len: u64) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !is_symlink_or_reparse(&m) && m.is_file() && m.len() == expected_len)
        .unwrap_or(false)
}

fn validated_redacted_name(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return None;
    }
    Some(name)
}

/// Returns a host-path-free relative locator for a pre-write backup file.
pub(crate) fn redacted_backup_rel(backup_path: &Path) -> Option<String> {
    validated_redacted_name(backup_path).map(|name| format!("writeback_backups/{name}"))
}

/// Returns a host-path-free relative locator for a writeback journal file.
pub(crate) fn redacted_journal_rel(journal_path: &Path) -> Option<String> {
    validated_redacted_name(journal_path).map(|name| format!("writeback_tx/{name}"))
}

fn hash_file_streaming(
    sec: &SecurityContext,
    path: &Path,
    context_label: &str,
) -> Result<(String, u64), (u16, &'static str, String)> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        err(
            sec,
            500,
            "read_failed",
            format!("failed to stat {context_label}: {e}"),
        )
    })?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(err(
            sec,
            400,
            "symlink_target_rejected",
            format!("{context_label} is a symlink, reparse point, or non-regular file"),
        ));
    }
    if meta.len() > MAX_WRITEBACK_FILE_BYTES {
        return Err(err(
            sec,
            413,
            "file_too_large",
            "目标文件体积超过写回上限（32 MiB），已拒绝读取以防止内存溢出。",
        ));
    }

    let file = fs::File::open(path).map_err(|e| {
        err(
            sec,
            500,
            "read_failed",
            format!("failed to open {context_label}: {e}"),
        )
    })?;
    let mut reader = BoundedHashReader {
        inner: file,
        bytes_read: 0,
    };
    let revision = ContentRevision::of_reader(&mut reader).map_err(|e| {
        if e.kind() == ErrorKind::InvalidData {
            err(
                sec,
                413,
                "file_too_large",
                "目标文件体积超过写回上限（32 MiB），已拒绝读取以防止内存溢出。",
            )
        } else {
            err(
                sec,
                500,
                "read_failed",
                format!("failed to hash {context_label}: {e}"),
            )
        }
    })?;
    Ok((revision.0, reader.bytes_read))
}

struct BoundedHashReader {
    inner: fs::File,
    bytes_read: u64,
}

impl Read for BoundedHashReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        if self.bytes_read > MAX_WRITEBACK_FILE_BYTES {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "stream exceeds writeback size limit",
            ));
        }
        Ok(n)
    }
}

enum LineReadError {
    TooLong,
    Io(std::io::Error),
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_line_bytes: usize,
) -> Result<usize, LineReadError> {
    buf.clear();
    loop {
        let (eof, consume_len, found_newline, too_long) = {
            let available = reader.fill_buf().map_err(LineReadError::Io)?;
            if available.is_empty() {
                (true, 0usize, false, false)
            } else {
                let newline_pos = available.iter().position(|&b| b == b'\n');
                let (chunk, consume_len) = match newline_pos {
                    Some(pos) => (&available[..=pos], pos + 1),
                    None => (available, available.len()),
                };
                if buf.len().saturating_add(chunk.len()) > max_line_bytes {
                    (false, 0, false, true)
                } else {
                    buf.extend_from_slice(chunk);
                    (false, consume_len, newline_pos.is_some(), false)
                }
            }
        };
        if too_long {
            return Err(LineReadError::TooLong);
        }
        if eof {
            return Ok(buf.len());
        }
        reader.consume(consume_len);
        if found_newline {
            return Ok(buf.len());
        }
    }
}

fn split_line_ending(line: &[u8]) -> (&[u8], &'static str) {
    if line.ends_with(b"\r\n") {
        (&line[..line.len() - 2], "\r\n")
    } else if line.ends_with(b"\n") {
        (&line[..line.len() - 1], "\n")
    } else {
        (line, "")
    }
}

fn build_text_edit_map<'a>(
    edits: &'a [WritebackEditSpec],
    sec: &SecurityContext,
) -> Result<BTreeMap<usize, &'a str>, (u16, &'static str, String)> {
    let mut map = BTreeMap::new();
    for edit in edits {
        let row = match edit.row {
            Some(row) if row >= 1 => row,
            _ => {
                return Err(err(
                    sec,
                    400,
                    "invalid_text_edit",
                    "text edit requires a positive row",
                ));
            }
        };
        if edit.new_value.contains('\n') || edit.new_value.contains('\r') {
            return Err(err(
                sec,
                400,
                "newline_injection_rejected",
                "single-line text edit must not contain newline characters",
            ));
        }
        map.insert(row, edit.new_value.as_str());
    }
    Ok(map)
}

/// A single edit instruction for a writeback preview or apply request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritebackEditSpec {
    /// Optional worksheet name for spreadsheet edits.
    pub sheet_name: Option<String>,
    /// Optional A1-style cell reference for spreadsheet edits.
    pub cell_ref: Option<String>,
    /// Optional 1-based row index (also the line number for plain-text files).
    pub row: Option<usize>,
    /// Optional 1-based column index for spreadsheet edits.
    pub column: Option<usize>,
    /// Replacement value to write.
    pub new_value: String,
    /// Whether the replacement should be stored as a formula.
    #[serde(default)]
    pub force_formula: bool,
}

/// A single item in a writeback preview plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritebackPlanItem {
    /// Confined relative path of the target file.
    pub target_rel: String,
    /// Human-readable locator for the edit (for example `Sheet1!A1` or `line:3`).
    pub locator: String,
    /// Short, non-sensitive summary of the planned edit.
    pub summary: String,
    /// Whether the target is an OOXML spreadsheet subject to sanitization.
    pub sanitized_ooxml: bool,
}

/// Result of a no-write writeback preview operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritebackPreviewResult {
    /// Confined relative path of the target file.
    pub target_rel: String,
    /// Content revision of the target file at preview time.
    pub current_revision: String,
    /// Number of edits validated by the preview.
    pub edit_count: usize,
    /// Planned edit items in request order.
    pub plan_items: Vec<WritebackPlanItem>,
    /// Optional confined relative path for the sanitized clean export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_export_rel: Option<String>,
}

/// Result of an executed writeback operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritebackApplyResult {
    /// Transaction identifier associated with the writeback.
    pub tx_id: String,
    /// Human-readable transaction phase (for example `Verified`).
    pub phase: String,
    /// Confined relative path of the target file.
    pub target_rel: String,
    /// Content revision before the writeback.
    pub pre_revision: String,
    /// Content revision after the writeback.
    pub post_revision: String,
    /// Whether a pre-write backup was created.
    pub backup_created: bool,
    /// Optional confined relative path for the sanitized clean export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_export_rel: Option<String>,
    /// Whether the writeback completed without modifying any files.
    pub no_files_modified: bool,
    /// Host-path-free relative locator for the pre-write backup, when created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_rel: Option<String>,
    /// Host-path-free relative locator for the transaction journal, when written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_rel: Option<String>,
    /// Number of edit targets that actually changed the file contents.
    pub applied_count: usize,
}

/// Computes a deterministic `_clean_export/...` relative path for a target.
///
/// An 8-hex-character BLAKE3 short hash derived from the normalized relative
/// target path is always prefixed to the cleaned file name.
pub fn sanitized_export_rel_path(target_rel: &str) -> String {
    let normalized = target_rel.replace('\\', "/");
    let parts: Vec<&str> = normalized
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    let Some((file_name, dirs)) = parts.split_last() else {
        return "_clean_export/clean_export".to_string();
    };

    let key = parts.join("/");
    let hash = short_hash(&key);
    let clean_name = clean_file_name(file_name, Some(&hash));

    let mut out = String::from("_clean_export");
    for dir in dirs {
        out.push('/');
        out.push_str(dir);
    }
    out.push('/');
    out.push_str(&clean_name);
    out
}

fn path_is_symlink_or_reparse(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| is_symlink_or_reparse(&m))
        .unwrap_or(false)
}

/// Computes a deterministic, collision-resistant clean export path for a source file.
///
/// The result has the form
/// `<base_root>/_clean_export/.../<hash8>_<stem>_clean.<ext>`.
pub fn clean_export_path_disambiguated(base_root: &Path, source: &Path) -> PathBuf {
    let base_norm = PathBuf::from(strip_verbatim_prefix(&base_root.to_string_lossy()));
    let source_norm = PathBuf::from(strip_verbatim_prefix(&source.to_string_lossy()));

    if let Ok(rel_path) = source_norm.strip_prefix(&base_norm) {
        let rel_str = rel_path.to_string_lossy().replace('\\', "/");
        let rel_export = sanitized_export_rel_path(&rel_str);
        let mut out = base_root.to_path_buf();
        for component in rel_export.split('/') {
            out.push(component);
        }
        return out;
    }

    let file_name = source_norm
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("export")
        .to_string();
    let key = source_norm.to_string_lossy().replace('\\', "/");
    let hash = short_hash(&key);
    let clean_name = clean_file_name(&file_name, Some(&hash));

    let mut out = base_root.to_path_buf();
    out.push("_clean_export");
    out.push(clean_name);
    out
}

/// Returns `true` when a value contains an obvious redaction placeholder.
pub fn contains_redaction_placeholder(value: &str) -> bool {
    value.contains("<<DS:")
        || value.contains("[REDACTED")
        || value.contains("[已脱敏]")
        || value.contains("***已脱敏***")
}

/// Returns `true` when an action is export-only (never a source writeback).
pub fn is_export_only_action(action: Option<&str>, export_only_flag: bool) -> bool {
    export_only_flag
        || matches!(
            action,
            Some("export_sanitized_ooxml" | "export_clean_only" | "sanitize_copy")
        )
}

/// Validates a writeback request and produces a no-write preview plan.
///
/// Errors are returned as `(status, code, message)` tuples with the message
/// redacted through [`SecurityContext::redact_error`].
pub fn preview_writeback(
    sec: &SecurityContext,
    root_index: Option<usize>,
    rel_path: &str,
    edits: &[WritebackEditSpec],
    expected_revision: Option<&str>,
    clean_export_rel: Option<&str>,
) -> Result<WritebackPreviewResult, (u16, &'static str, String)> {
    if edits.is_empty() {
        return Err(err(
            sec,
            400,
            "empty_edits",
            "at least one edit is required",
        ));
    }

    let (_canon_root, canon_file, target_rel) = sec
        .confine_existing_file(root_index, rel_path)
        .map_err(|e| map_path_err(sec, e))?;

    if is_sanitized_export_path(&canon_file) {
        return Err(err(
            sec,
            400,
            "sanitized_export_recursion_denied",
            "cannot write back to a sanitized export path",
        ));
    }

    for (index, edit) in edits.iter().enumerate() {
        if contains_redaction_placeholder(&edit.new_value) {
            return Err(err(
                sec,
                400,
                "redaction_placeholder_rejected",
                format!("edit {} contains a redaction placeholder", index + 1),
            ));
        }
    }

    let clean_export_rel = clean_export_rel.filter(|value| !value.trim().is_empty());
    let ext = extension_lower(&canon_file);
    if !is_spreadsheet_ext(&ext) && !is_text_ext(&ext) {
        return Err(err(
            sec,
            400,
            "unsupported_writeback_target",
            format!("unsupported writeback extension: {ext}"),
        ));
    }

    let is_text = is_text_ext(&ext);
    if is_text && clean_export_rel.is_some() {
        return Err(err(
            sec,
            400,
            "clean_export_not_supported_for_text",
            "纯文本文件不支持联合纯净导出，请清空纯净副本路径或使用外发安检视图。",
        ));
    }

    let (current_revision, _orig_len) = hash_file_streaming(sec, &canon_file, "target file")?;

    if let Some(expected) = expected_revision {
        if expected.trim() != current_revision.as_str() {
            return Err(err(
                sec,
                409,
                "stale_revision",
                "target file revision does not match expected_revision",
            ));
        }
    }

    if is_text {
        validate_text_preview_streaming(sec, &canon_file, edits)?;
    }

    let clean_rel = match clean_export_rel {
        Some(out_rel) => {
            let (_out_root, out_path, out_norm) = sec
                .confine_new_or_existing_path(root_index, out_rel)
                .map_err(|e| map_path_err(sec, e))?;
            if same_path(&out_path, &canon_file) {
                return Err(err(
                    sec,
                    400,
                    "clean_export_same_as_target",
                    "clean export path must differ from the target path",
                ));
            }
            if fs::symlink_metadata(&out_path).is_ok() {
                return Err(err(
                    sec,
                    409,
                    "clean_export_already_exists",
                    "clean export path already exists; choose a new output path",
                ));
            }
            Some(out_norm)
        }
        None => None,
    };

    let sanitized_ooxml = is_ooxml_ext(&ext);
    let mut plan_items = Vec::with_capacity(edits.len());
    for (index, edit) in edits.iter().enumerate() {
        let locator = build_locator(edit, index, is_text);
        let summary = format!(
            "update {locator} ({} replacement chars)",
            edit.new_value.chars().count()
        );
        plan_items.push(WritebackPlanItem {
            target_rel: target_rel.clone(),
            locator,
            summary,
            sanitized_ooxml,
        });
    }

    Ok(WritebackPreviewResult {
        target_rel,
        current_revision,
        edit_count: edits.len(),
        plan_items,
        clean_export_rel: clean_rel,
    })
}

/// Executes a writeback request after preview validation.
///
/// Spreadsheet targets are applied through the writeback transaction engine;
/// plain-text targets use a mandatory backup plus atomic sibling replacement.
pub fn execute_writeback(
    sec: &SecurityContext,
    root_index: Option<usize>,
    rel_path: &str,
    edits: &[WritebackEditSpec],
    expected_revision: &str,
    clean_export_rel: Option<&str>,
) -> Result<WritebackApplyResult, (u16, &'static str, String)> {
    let preview = preview_writeback(
        sec,
        root_index,
        rel_path,
        edits,
        Some(expected_revision),
        clean_export_rel,
    )?;

    let (_canon_root, canon_file, _target_rel) = sec
        .confine_existing_file(root_index, rel_path)
        .map_err(|e| map_path_err(sec, e))?;

    let clean_export_path = match preview.clean_export_rel.as_deref() {
        Some(out_rel) => {
            let (_out_root, out_path, _out_norm) = sec
                .confine_new_or_existing_path(root_index, out_rel)
                .map_err(|e| map_path_err(sec, e))?;
            if fs::symlink_metadata(&out_path).is_ok() {
                return Err(err(
                    sec,
                    409,
                    "clean_export_already_exists",
                    "clean export path already exists; choose a new output path",
                ));
            }
            Some(out_path)
        }
        None => None,
    };

    let base_dir = match &sec.state_dir {
        Some(state_dir) => state_dir.clone(),
        None => resolve_durable_fallback_state_dir(),
    };
    let journal_dir = base_dir.join("writeback_tx");
    let backup_dir = base_dir.join("writeback_backups");

    super::security::ensure_owner_only_dir(&base_dir).map_err(|e| {
        err(
            sec,
            500,
            "state_dir_failed",
            format!("failed to secure state directory: {e}"),
        )
    })?;
    super::security::ensure_owner_only_dir(&journal_dir).map_err(|e| {
        err(
            sec,
            500,
            "state_dir_failed",
            format!("failed to secure journal directory: {e}"),
        )
    })?;
    super::security::ensure_owner_only_dir(&backup_dir).map_err(|e| {
        err(
            sec,
            500,
            "state_dir_failed",
            format!("failed to secure backup directory: {e}"),
        )
    })?;

    let tx_id = format!(
        "gw-wb-{}-{}-{}",
        now_unix_ms(),
        std::process::id(),
        short_hash(&format!(
            "{}:{}",
            preview.target_rel, preview.current_revision
        ))
    );

    let ctx = WritebackExecCtx {
        sec,
        canon_file: &canon_file,
        edits,
        expected_revision,
        clean_export_path: clean_export_path.as_deref(),
        tx_id: &tx_id,
        preview: &preview,
    };

    let ext = extension_lower(&canon_file);
    if is_spreadsheet_ext(&ext) {
        run_spreadsheet_writeback(&ctx, &journal_dir, Some(backup_dir.as_path()))
    } else if is_text_ext(&ext) {
        run_text_writeback(&ctx, Some(backup_dir.as_path()))
    } else {
        Err(err(
            sec,
            400,
            "unsupported_writeback_target",
            format!("unsupported writeback extension: {ext}"),
        ))
    }
}

struct WritebackExecCtx<'a> {
    sec: &'a SecurityContext,
    canon_file: &'a Path,
    edits: &'a [WritebackEditSpec],
    expected_revision: &'a str,
    clean_export_path: Option<&'a Path>,
    tx_id: &'a str,
    preview: &'a WritebackPreviewResult,
}

fn run_spreadsheet_writeback(
    ctx: &WritebackExecCtx<'_>,
    journal_dir: &Path,
    backup_dir: Option<&Path>,
) -> Result<WritebackApplyResult, (u16, &'static str, String)> {
    let sec = ctx.sec;
    let ext = extension_lower(ctx.canon_file);
    let is_ooxml = is_ooxml_ext(&ext);

    let operations = ctx
        .edits
        .iter()
        .map(|edit| CellEditOp {
            sheet_name: edit.sheet_name.clone(),
            cell_ref: edit.cell_ref.clone(),
            row: edit.row,
            column: edit.column,
            new_value: edit.new_value.clone(),
            force_formula: edit.force_formula,
        })
        .collect::<Vec<_>>();

    let spec = OriginalWritebackSpec {
        source_path: ctx.canon_file.to_path_buf(),
        edits: operations,
        expected_pre_digest: Some(ContentRevision(ctx.expected_revision.to_string())),
        clean_export_path: ctx.clean_export_path.map(Path::to_path_buf),
        sanitize_options: if is_ooxml {
            Some(OoxmlSanitizeOptions::default())
        } else {
            None
        },
    };

    let request = WritebackTxRequest {
        tx_id: ctx.tx_id.to_string(),
        journal_dir: journal_dir.to_path_buf(),
        backup_dir: backup_dir.map(Path::to_path_buf),
        operations: vec![spec],
        outbound_gate_options: Some(OutboundGateOptions::default()),
    };

    let (_, orig_len) = hash_file_streaming(sec, ctx.canon_file, "target file")?;

    let receipt = execute_writeback_and_export_tx(&request).map_err(|e| map_tx_err(sec, e))?;

    let (post_revision, _) =
        hash_file_streaming(sec, ctx.canon_file, "target file after writeback")?;

    let backup_created = !receipt.backup_receipts.is_empty()
        && receipt
            .backup_receipts
            .iter()
            .all(|b| backup_file_verified(&b.backup_path, orig_len));

    let backup_rel = receipt
        .backup_receipts
        .first()
        .and_then(|b| redacted_backup_rel(&b.backup_path));
    let journal_rel = redacted_journal_rel(&receipt.journal_path)
        .or_else(|| Some("writeback_tx/tx_journal.json".to_string()));

    let unique_targets = ctx
        .edits
        .iter()
        .map(|edit| {
            (
                edit.sheet_name.as_deref().unwrap_or(""),
                edit.cell_ref.as_deref().unwrap_or(""),
                edit.row,
                edit.column,
            )
        })
        .collect::<BTreeSet<_>>();
    let unique_count = unique_targets.len();

    let (applied_count, no_files_modified) =
        if post_revision == ctx.preview.current_revision && ctx.clean_export_path.is_none() {
            (0, true)
        } else {
            (unique_count, false)
        };

    Ok(WritebackApplyResult {
        tx_id: receipt.tx_id,
        phase: format!("{:?}", receipt.phase),
        target_rel: ctx.preview.target_rel.clone(),
        pre_revision: ctx.preview.current_revision.clone(),
        post_revision,
        backup_created,
        clean_export_rel: ctx.preview.clean_export_rel.clone(),
        no_files_modified,
        backup_rel,
        journal_rel,
        applied_count,
    })
}

fn run_text_writeback(
    ctx: &WritebackExecCtx<'_>,
    backup_dir: Option<&Path>,
) -> Result<WritebackApplyResult, (u16, &'static str, String)> {
    let sec = ctx.sec;

    if ctx.clean_export_path.is_some() {
        return Err(err(
            sec,
            400,
            "clean_export_not_supported_for_text",
            "纯文本文件不支持联合纯净导出，请清空纯净副本路径或使用外发安检视图。",
        ));
    }

    if path_is_symlink_or_reparse(ctx.canon_file) {
        return Err(err(
            sec,
            400,
            "symlink_target_rejected",
            "target file is a symlink or reparse point",
        ));
    }
    super::security::check_no_symlink_or_reparse_ancestors(ctx.canon_file).map_err(|e| {
        err(
            sec,
            400,
            "symlink_target_rejected",
            format!("target path ancestry rejected: {e}"),
        )
    })?;

    let target_rows = build_text_edit_map(ctx.edits, sec)?;

    let (current_revision, orig_len) = hash_file_streaming(sec, ctx.canon_file, "target file")?;
    if ctx.expected_revision.trim() != current_revision.as_str() {
        return Err(err(
            sec,
            409,
            "stale_revision",
            "target file revision does not match expected_revision",
        ));
    }

    let orig_meta = fs::metadata(ctx.canon_file).map_err(|e| {
        err(
            sec,
            500,
            "read_failed",
            format!("failed to read target metadata: {e}"),
        )
    })?;
    if is_symlink_or_reparse(&orig_meta) || !orig_meta.is_file() {
        return Err(err(
            sec,
            400,
            "symlink_target_rejected",
            "target file is a symlink, reparse point, or non-regular file",
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let uid = super::security::current_unix_uid().map_err(|e| {
            err(
                sec,
                500,
                "writeback_owner_check_failed",
                format!("failed to resolve current user id: {e}"),
            )
        })?;
        let gid = super::security::current_unix_gid().map_err(|e| {
            err(
                sec,
                500,
                "writeback_owner_check_failed",
                format!("failed to resolve current group id: {e}"),
            )
        })?;
        if orig_meta.uid() != uid || orig_meta.gid() != gid {
            return Err(err(
                sec,
                403,
                "writeback_owner_mismatch",
                "target file owner or group does not match current user",
            ));
        }
    }

    let backup = ensure_pre_write_backup(ctx.canon_file, backup_dir).map_err(|e| {
        err(
            sec,
            500,
            "writeback_backup_failed",
            format!("pre-write backup failed: {e}"),
        )
    })?;

    let parent = ctx.canon_file.parent().ok_or_else(|| {
        err(
            sec,
            400,
            "invalid_target_path",
            "target path has no parent directory",
        )
    })?;
    let file_name = ctx
        .canon_file
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("target");

    let mut tmp_path: Option<PathBuf> = None;
    let mut tmp_file: Option<fs::File> = None;
    for attempt in 0..64u32 {
        let candidate = parent.join(format!(
            ".{file_name}.gw_tmp_{}_{}_{}",
            std::process::id(),
            now_unix_ms(),
            attempt
        ));
        if path_is_symlink_or_reparse(&candidate) {
            return Err(err(
                sec,
                400,
                "symlink_target_rejected",
                "temporary write path is a symlink or reparse point",
            ));
        }
        match open_owner_restricted_temp(&candidate, sec) {
            Ok(file) => {
                tmp_path = Some(candidate);
                tmp_file = Some(file);
                break;
            }
            Err(TempOpenError::AlreadyExists) => continue,
            Err(TempOpenError::Failed(e)) => return Err(e),
        }
    }

    let Some(tmp_path) = tmp_path else {
        return Err(err(
            sec,
            500,
            "write_failed",
            "failed to allocate a unique temporary file",
        ));
    };
    let Some(file) = tmp_file else {
        let _ = fs::remove_file(&tmp_path);
        return Err(err(
            sec,
            500,
            "write_failed",
            "failed to allocate a unique temporary file",
        ));
    };

    let applied_count = match stream_rewrite_text(sec, ctx.canon_file, file, &target_rows) {
        Ok(count) => count,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    if applied_count == 0 {
        let _ = fs::remove_file(&tmp_path);
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if let Err(e) = fs::set_permissions(&tmp_path, orig_meta.permissions()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err(
                    sec,
                    500,
                    "writeback_permissions_failed",
                    format!("failed to preserve original file permissions: {e}"),
                ));
            }
            let post_meta = match fs::symlink_metadata(&tmp_path) {
                Ok(meta) => meta,
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err(
                        sec,
                        500,
                        "writeback_permissions_failed",
                        format!("failed to verify temporary file permissions: {e}"),
                    ));
                }
            };
            if (post_meta.mode() & 0o7777) != (orig_meta.mode() & 0o7777) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err(
                    sec,
                    500,
                    "writeback_permissions_failed",
                    "temporary file permissions do not match original file",
                ));
            }
        }

        #[cfg(windows)]
        {
            if let Err(e) = preserve_windows_acl(sec, ctx.canon_file, &tmp_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        }

        replace_file_atomically(ctx.canon_file, &tmp_path, sec)?;
    }

    let (post_revision, _) =
        hash_file_streaming(sec, ctx.canon_file, "target file after writeback")?;
    let backup_created = backup_file_verified(&backup.backup_path, orig_len);

    Ok(WritebackApplyResult {
        tx_id: ctx.tx_id.to_string(),
        phase: "Verified".to_string(),
        target_rel: ctx.preview.target_rel.clone(),
        pre_revision: ctx.preview.current_revision.clone(),
        post_revision,
        backup_created,
        clean_export_rel: None,
        no_files_modified: applied_count == 0,
        backup_rel: redacted_backup_rel(&backup.backup_path),
        journal_rel: None,
        applied_count,
    })
}

fn validate_text_preview_streaming(
    sec: &SecurityContext,
    path: &Path,
    edits: &[WritebackEditSpec],
) -> Result<(), (u16, &'static str, String)> {
    let target_rows = build_text_edit_map(edits, sec)?;
    let mut remaining: BTreeSet<usize> = target_rows.keys().copied().collect();
    if remaining.is_empty() {
        return Ok(());
    }

    let file = fs::File::open(path).map_err(|e| {
        err(
            sec,
            500,
            "read_failed",
            format!("failed to open target file: {e}"),
        )
    })?;
    let mut reader = BufReader::new(file);
    let mut line_buf = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut line_number: usize = 0;

    loop {
        let n = match read_bounded_line(&mut reader, &mut line_buf, MAX_TEXT_LINE_BYTES) {
            Ok(n) => n,
            Err(LineReadError::TooLong) => {
                return Err(err(
                    sec,
                    413,
                    "line_too_long",
                    "目标文件存在超过单行上限（1 MiB）的行，已拒绝处理。",
                ));
            }
            Err(LineReadError::Io(e)) => {
                return Err(err(
                    sec,
                    500,
                    "read_failed",
                    format!("failed to read target file: {e}"),
                ));
            }
        };
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > MAX_WRITEBACK_FILE_BYTES {
            return Err(err(
                sec,
                413,
                "file_too_large",
                "目标文件体积超过写回上限（32 MiB），已拒绝读取以防止内存溢出。",
            ));
        }
        line_number = line_number.saturating_add(1);
        let (content, _ending) = split_line_ending(&line_buf);
        std::str::from_utf8(content).map_err(|_| {
            err(
                sec,
                400,
                "invalid_utf8",
                "target text file is not valid UTF-8",
            )
        })?;
        let _ = remaining.remove(&line_number);
    }

    if line_number == 0 && total_bytes == 0 && target_rows.contains_key(&1) {
        let _ = remaining.remove(&1);
    }

    if let Some(&row) = remaining.iter().next() {
        return Err(err(
            sec,
            400,
            "line_out_of_range",
            format!("line {row} is outside the file's line range"),
        ));
    }
    Ok(())
}

fn stream_rewrite_text(
    sec: &SecurityContext,
    source: &Path,
    dest_file: fs::File,
    target_rows: &BTreeMap<usize, &str>,
) -> Result<usize, (u16, &'static str, String)> {
    let src_file = fs::File::open(source).map_err(|e| {
        err(
            sec,
            500,
            "read_failed",
            format!("failed to open target file: {e}"),
        )
    })?;
    let mut reader = BufReader::new(src_file);
    let mut writer = BufWriter::new(dest_file);
    let mut line_buf = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut line_number: usize = 0;
    let mut applied_count: usize = 0;
    let mut remaining: BTreeSet<usize> = target_rows.keys().copied().collect();

    loop {
        let n = match read_bounded_line(&mut reader, &mut line_buf, MAX_TEXT_LINE_BYTES) {
            Ok(n) => n,
            Err(LineReadError::TooLong) => {
                return Err(err(
                    sec,
                    413,
                    "line_too_long",
                    "目标文件存在超过单行上限（1 MiB）的行，已拒绝处理。",
                ));
            }
            Err(LineReadError::Io(e)) => {
                return Err(err(
                    sec,
                    500,
                    "read_failed",
                    format!("failed to read target file: {e}"),
                ));
            }
        };
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > MAX_WRITEBACK_FILE_BYTES {
            return Err(err(
                sec,
                413,
                "file_too_large",
                "目标文件体积超过写回上限（32 MiB），已拒绝读取以防止内存溢出。",
            ));
        }
        line_number = line_number.saturating_add(1);
        let (content_bytes, ending) = split_line_ending(&line_buf);
        let content = std::str::from_utf8(content_bytes).map_err(|_| {
            err(
                sec,
                400,
                "invalid_utf8",
                "target text file is not valid UTF-8",
            )
        })?;

        let output = match target_rows.get(&line_number) {
            Some(replacement) => {
                if *replacement != content {
                    applied_count = applied_count.saturating_add(1);
                }
                *replacement
            }
            None => content,
        };
        let _ = remaining.remove(&line_number);

        writer.write_all(output.as_bytes()).map_err(|e| {
            err(
                sec,
                500,
                "write_failed",
                format!("failed to write temporary file: {e}"),
            )
        })?;
        writer.write_all(ending.as_bytes()).map_err(|e| {
            err(
                sec,
                500,
                "write_failed",
                format!("failed to write temporary file: {e}"),
            )
        })?;
    }

    if line_number == 0 && total_bytes == 0 {
        if let Some(replacement) = target_rows.get(&1) {
            if !replacement.is_empty() {
                applied_count = applied_count.saturating_add(1);
            }
            let _ = remaining.remove(&1);
            writer.write_all(replacement.as_bytes()).map_err(|e| {
                err(
                    sec,
                    500,
                    "write_failed",
                    format!("failed to write temporary file: {e}"),
                )
            })?;
        }
    }

    if let Some(&row) = remaining.iter().next() {
        return Err(err(
            sec,
            400,
            "line_out_of_range",
            format!("line {row} is outside the file's line range"),
        ));
    }

    writer.flush().map_err(|e| {
        err(
            sec,
            500,
            "write_failed",
            format!("failed to flush temporary file: {e}"),
        )
    })?;
    let flushed = writer.into_inner().map_err(|e| {
        err(
            sec,
            500,
            "write_failed",
            format!("failed to finalize temporary file: {e}"),
        )
    })?;
    flushed.sync_all().map_err(|e| {
        err(
            sec,
            500,
            "write_failed",
            format!("failed to sync temporary file: {e}"),
        )
    })?;
    drop(flushed);

    Ok(applied_count)
}

enum TempOpenError {
    AlreadyExists,
    Failed((u16, &'static str, String)),
}

#[cfg(unix)]
fn open_owner_restricted_temp(
    path: &Path,
    sec: &SecurityContext,
) -> Result<fs::File, TempOpenError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => Ok(file),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(TempOpenError::AlreadyExists),
        Err(e) => Err(TempOpenError::Failed(err(
            sec,
            500,
            "write_failed",
            format!("failed to create temporary file: {e}"),
        ))),
    }
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
fn open_owner_restricted_temp(
    path: &Path,
    sec: &SecurityContext,
) -> Result<fs::File, TempOpenError> {
    use std::os::windows::process::CommandExt as _;
    let file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            return Err(TempOpenError::AlreadyExists);
        }
        Err(e) => {
            return Err(TempOpenError::Failed(err(
                sec,
                500,
                "write_failed",
                format!("failed to create temporary file: {e}"),
            )));
        }
    };

    let sid = match super::security::current_windows_sid() {
        Ok(sid) => sid,
        Err(e) => {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(TempOpenError::Failed(err(
                sec,
                500,
                "writeback_permissions_failed",
                format!("failed to resolve current user SID: {e}"),
            )));
        }
    };

    let grant = format!("*{sid}:F");
    let output = std::process::Command::new("icacls")
        .arg(super::security::windows_path_arg(path))
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(&grant)
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match output {
        Ok(output) if output.status.success() => Ok(file),
        _ => {
            drop(file);
            let _ = fs::remove_file(path);
            Err(TempOpenError::Failed(err(
                sec,
                500,
                "writeback_permissions_failed",
                "failed to restrict temporary file ACL",
            )))
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn open_owner_restricted_temp(
    path: &Path,
    sec: &SecurityContext,
) -> Result<fs::File, TempOpenError> {
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(file) => Ok(file),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(TempOpenError::AlreadyExists),
        Err(e) => Err(TempOpenError::Failed(err(
            sec,
            500,
            "write_failed",
            format!("failed to create temporary file: {e}"),
        ))),
    }
}

#[cfg(windows)]
fn preserve_windows_acl(
    sec: &SecurityContext,
    src: &Path,
    dst: &Path,
) -> Result<(), (u16, &'static str, String)> {
    use std::os::windows::process::CommandExt as _;

    let sid = super::security::current_windows_sid().map_err(|e| {
        err(
            sec,
            500,
            "writeback_permissions_failed",
            format!("failed to resolve current user SID: {e}"),
        )
    })?;

    let script = concat!(
        "$ErrorActionPreference = 'Stop'\n",
        "$src = $env:DIFFSPAN_ACL_SRC\n",
        "$dst = $env:DIFFSPAN_ACL_DST\n",
        "$expected = $env:DIFFSPAN_EXPECTED_OWNER_SID\n",
        "$srcSec = [System.IO.File]::GetAccessControl($src, [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access)\n",
        "$owner = $srcSec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value\n",
        "if (-not $owner.Equals($expected, [System.StringComparison]::OrdinalIgnoreCase)) { exit 42 }\n",
        "$sddl = $srcSec.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)\n",
        "$dstSec = New-Object System.Security.AccessControl.FileSecurity\n",
        "$dstSec.SetSecurityDescriptorSddlForm($sddl, [System.Security.AccessControl.AccessControlSections]::Access)\n",
        "[System.IO.File]::SetAccessControl($dst, $dstSec)\n",
    );

    let output = std::process::Command::new("powershell")
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-Command")
        .arg(script)
        .env("DIFFSPAN_ACL_SRC", super::security::windows_path_arg(src))
        .env("DIFFSPAN_ACL_DST", super::security::windows_path_arg(dst))
        .env("DIFFSPAN_EXPECTED_OWNER_SID", &sid)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| {
            err(
                sec,
                500,
                "writeback_permissions_failed",
                "failed to preserve original file ACL",
            )
        })?;

    if output.status.success() {
        return Ok(());
    }
    if output.status.code() == Some(42) {
        return Err(err(
            sec,
            403,
            "writeback_owner_mismatch",
            "target file owner does not match current user",
        ));
    }
    Err(err(
        sec,
        500,
        "writeback_permissions_failed",
        "failed to preserve original file ACL",
    ))
}

fn replace_file_atomically(
    canon_file: &Path,
    tmp_path: &Path,
    sec: &SecurityContext,
) -> Result<(), (u16, &'static str, String)> {
    let parent = canon_file.parent().ok_or_else(|| {
        let _ = fs::remove_file(tmp_path);
        err(
            sec,
            400,
            "invalid_target_path",
            "target path has no parent directory",
        )
    })?;

    match fs::rename(tmp_path, canon_file) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            let file_name = canon_file
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("target");
            let bak_path = unused_sibling_path(parent, file_name, "gw_bak");

            if path_is_symlink_or_reparse(&bak_path) {
                let _ = fs::remove_file(tmp_path);
                return Err(err(
                    sec,
                    500,
                    "writeback_replace_failed",
                    "backup replacement path is a symlink or reparse point",
                ));
            }

            if let Err(e) = fs::rename(canon_file, &bak_path) {
                let _ = fs::remove_file(tmp_path);
                return Err(err(
                    sec,
                    500,
                    "writeback_replace_failed",
                    format!("failed to move target aside after rename error ({first_err}): {e}"),
                ));
            }

            match fs::rename(tmp_path, canon_file) {
                Ok(()) => {
                    let _ = fs::remove_file(&bak_path);
                    Ok(())
                }
                Err(e) => {
                    let _ = fs::remove_file(tmp_path);
                    match fs::rename(&bak_path, canon_file) {
                        Ok(()) => Err(err(
                            sec,
                            500,
                            "writeback_replace_failed",
                            format!("failed to replace target file: {e}"),
                        )),
                        Err(rollback_err) => match fs::copy(&bak_path, canon_file) {
                            Ok(_) => {
                                let _ = fs::remove_file(&bak_path);
                                Err(err(
                                    sec,
                                    500,
                                    "writeback_replace_failed",
                                    format!(
                                        "failed to replace target file ({e}); restored from backup copy after rollback error ({rollback_err})"
                                    ),
                                ))
                            }
                            Err(copy_err) => Err(err(
                                sec,
                                500,
                                "writeback_rollback_failed",
                                format!(
                                    "failed to replace target file ({e}); rollback failed ({rollback_err}); copy restore failed ({copy_err})"
                                ),
                            )),
                        },
                    }
                }
            }
        }
    }
}

fn unused_sibling_path(parent: &Path, file_name: &str, tag: &str) -> PathBuf {
    for attempt in 0..64u32 {
        let candidate = parent.join(format!(
            ".{file_name}.{tag}_{}_{}_{}",
            std::process::id(),
            now_unix_ms(),
            attempt
        ));
        if !candidate.exists() {
            return candidate;
        }
    }

    parent.join(format!(
        ".{file_name}.{tag}_{}_{}_overflow",
        std::process::id(),
        now_unix_ms()
    ))
}

fn build_locator(edit: &WritebackEditSpec, index: usize, is_text: bool) -> String {
    if is_text {
        if let Some(row) = edit.row {
            return format!("line:{row}");
        }
    }

    let sheet = edit
        .sheet_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty());

    if let Some(cell) = edit
        .cell_ref
        .as_deref()
        .map(str::trim)
        .filter(|cell_ref| !cell_ref.is_empty())
    {
        return match sheet {
            Some(name) => format!("{name}!{cell}"),
            None => cell.to_string(),
        };
    }

    match (edit.row, edit.column) {
        (Some(row), Some(col)) => match sheet {
            Some(name) => format!("{name}!R{row}C{col}"),
            None => format!("R{row}C{col}"),
        },
        (Some(row), None) => match sheet {
            Some(name) => format!("{name}!row:{row}"),
            None => format!("row:{row}"),
        },
        (None, Some(col)) => match sheet {
            Some(name) => format!("{name}!col:{col}"),
            None => format!("col:{col}"),
        },
        (None, None) => format!("edit[{}]", index + 1),
    }
}

fn clean_file_name(file_name: &str, hash: Option<&str>) -> String {
    let path = Path::new(file_name);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("export");
    let ext = path.extension().and_then(|e| e.to_str());
    let prefix = hash.map(|h| format!("{h}_")).unwrap_or_default();

    match ext {
        Some(ext) if !ext.is_empty() => format!("{prefix}{stem}_clean.{ext}"),
        _ => format!("{prefix}{stem}_clean"),
    }
}

fn short_hash(input: &str) -> String {
    blake3_hex(input.as_bytes()).chars().take(8).collect()
}

fn extension_lower(path: &Path) -> String {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_spreadsheet_ext(ext: &str) -> bool {
    SPREADSHEET_EXTENSIONS.contains(&ext)
}

fn is_text_ext(ext: &str) -> bool {
    TEXT_EXTENSIONS.contains(&ext)
}

fn is_ooxml_ext(ext: &str) -> bool {
    matches!(ext, "xlsx" | "xlsm")
}

fn same_path(left: &Path, right: &Path) -> bool {
    let left = PathBuf::from(strip_verbatim_prefix(&left.to_string_lossy()));
    let right = PathBuf::from(strip_verbatim_prefix(&right.to_string_lossy()));
    let left_str = left.to_string_lossy();
    let right_str = right.to_string_lossy();

    if cfg!(windows) {
        left_str.eq_ignore_ascii_case(&right_str)
    } else {
        left_str == right_str
    }
}

fn err(
    sec: &SecurityContext,
    status: u16,
    code: &'static str,
    message: impl AsRef<str>,
) -> (u16, &'static str, String) {
    (status, code, sec.redact_error(message.as_ref()))
}

fn map_path_err(sec: &SecurityContext, error: PathGuardError) -> (u16, &'static str, String) {
    let status = error.status_code();
    let code = error.code();
    let message = format!("path request rejected: {code}");
    (status, code, sec.redact_error(&message))
}

fn map_tx_err(sec: &SecurityContext, error: WritebackTxError) -> (u16, &'static str, String) {
    let message = format!("writeback transaction failed: {error}");
    err(sec, 500, "writeback_tx_failed", message)
}
