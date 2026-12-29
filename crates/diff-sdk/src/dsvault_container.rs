//! Streaming authenticated `.dsvault` container and crash-recovery session ledger.
//!
//! Layout: 66-byte little-endian prelude (`DSVLT001`, version `1`, Argon2id
//! `m_cost_kib`/`t_cost`/`p_cost`, `chunk_size`, 16-byte salt, 24-byte base
//! nonce), an encrypted JSON metadata frame, then one encrypted frame per chunk
//! (`u32` LE ciphertext length + XChaCha20-Poly1305 ciphertext). The key is
//! `Argon2id(passphrase, salt, 32 bytes)` in [`Zeroizing`]. Metadata uses frame
//! index `0`, `is_meta = true`, `AAD = prelude`; chunk `i` uses `is_meta =
//! false`, `AAD = prelude || i.to_le_bytes() || [is_final]`. Every nonce is the
//! first 24 bytes of `SHA-256("dsvault-nonce-v1" || base_nonce ||
//! frame_index_le || [is_meta])`. Opening verifies every frame, exact plaintext
//! length, whole-stream SHA-256, and exact EOF. Stage 3B adds the reusable
//! encrypted edit-session engine (temporary plaintext extraction, Office lock
//! file monitoring, atomic re-seal, and crash-recovery ledger integration);
//! Office COM automation itself remains out of scope. Zero-overwrite removal
//! does not guarantee physical erasure on copy-on-write or wear-levelled
//! storage.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::agent_context_guard::redact_host_paths;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, Generate, Payload},
    Key, KeyInit, XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

/// File extension used by encrypted `.dsvault` containers.
pub const DSVAULT_EXTENSION: &str = "dsvault";
/// File name of the temporary-session crash-recovery ledger.
pub const LEDGER_FILE_NAME: &str = "dsvault_sessions.json";
/// Maximum accepted Argon2id memory cost in KiB (1 GiB).
pub const MAX_ARGON2_M_COST_KIB: u32 = 1_048_576;
/// Maximum accepted Argon2id iteration count.
pub const MAX_ARGON2_T_COST: u32 = 16;
/// Maximum accepted Argon2id parallelism lanes.
pub const MAX_ARGON2_P_COST: u32 = 16;

const MAGIC: &[u8; 8] = b"DSVLT001";
const FORMAT_VERSION: u16 = 1;
const PRELUDE_LEN: usize = 66;
const TAG_LEN: usize = 16;
const MAX_META_CT: usize = 1_048_576;
const NONCE_DOMAIN: &[u8] = b"dsvault-nonce-v1";
const WIPE_CHUNK_LEN: usize = 4096;
static DSVAULT_STAGE_SEQ: AtomicU64 = AtomicU64::new(0);
static EDIT_SESSION_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors returned by `.dsvault` sealing, opening, and session-ledger operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsvaultError {
    /// Container bytes are malformed, truncated, or contain trailing data.
    InvalidFormat(String),
    /// The prelude carries a container version this implementation cannot read.
    UnsupportedVersion(u16),
    /// Passphrase verification or XChaCha20-Poly1305 authentication failed.
    AuthenticationFailed,
    /// Authenticated chunks did not match the recorded length or SHA-256 digest.
    IntegrityMismatch,
    /// Caller-supplied configuration or arguments are outside allowed bounds.
    InvalidConfig(String),
    /// The requested temporary-session id does not exist in the ledger.
    SessionNotFound(String),
    /// A symbolic link was supplied where a regular file or directory is required.
    SymlinkRefused(PathBuf),
    /// Filesystem I/O failed.
    IoError(String),
}

impl fmt::Display for DsvaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidFormat(m) => format!("invalid dsvault format: {m}"),
            Self::UnsupportedVersion(v) => format!("unsupported version: {v}"),
            Self::AuthenticationFailed => "dsvault authentication failed".to_owned(),
            Self::IntegrityMismatch => "dsvault integrity mismatch".to_owned(),
            Self::InvalidConfig(m) => format!("invalid dsvault configuration: {m}"),
            Self::SessionNotFound(id) => format!("temporary session not found: {id}"),
            Self::SymlinkRefused(p) => format!("refused symbolic link: {}", p.display()),
            Self::IoError(m) => format!("dsvault I/O error: {m}"),
        };
        f.write_str(&redact_host_paths(&message))
    }
}
impl std::error::Error for DsvaultError {}

/// Argon2id and chunking parameters embedded in every `.dsvault` prelude.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsvaultCryptoConfig {
    /// Argon2id memory cost in KiB (minimum `8`).
    pub m_cost_kib: u32,
    /// Argon2id iteration count (minimum `1`).
    pub t_cost: u32,
    /// Argon2id parallelism (minimum `1`).
    pub p_cost: u32,
    /// Plaintext bytes per chunk (`1024..=4_194_304`).
    pub chunk_size: u32,
}
impl Default for DsvaultCryptoConfig {
    fn default() -> Self {
        Self {
            m_cost_kib: 19 * 1024,
            t_cost: 2,
            p_cost: 1,
            chunk_size: 65_536,
        }
    }
}
impl DsvaultCryptoConfig {
    /// Low-cost parameters intended only for tests; never use in production.
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
            chunk_size: 4096,
        }
    }
    /// Validate parameter bounds, returning [`DsvaultError::InvalidConfig`] on failure.
    ///
    /// Costs below the minimums or above [`MAX_ARGON2_M_COST_KIB`] /
    /// [`MAX_ARGON2_T_COST`] / [`MAX_ARGON2_P_COST`] are rejected before any
    /// Argon2id allocation, so a hostile container header cannot trigger an
    /// unbounded memory or CPU allocation during open.
    pub fn validate(&self) -> Result<(), DsvaultError> {
        if self.m_cost_kib < 8 || self.t_cost < 1 || self.p_cost < 1 {
            return Err(DsvaultError::InvalidConfig(
                "m_cost_kib must be >= 8 and t_cost/p_cost must be >= 1".into(),
            ));
        }
        if self.m_cost_kib > MAX_ARGON2_M_COST_KIB {
            return Err(DsvaultError::InvalidConfig(format!(
                "m_cost_kib {} exceeds maximum {MAX_ARGON2_M_COST_KIB}",
                self.m_cost_kib
            )));
        }
        if self.t_cost > MAX_ARGON2_T_COST {
            return Err(DsvaultError::InvalidConfig(format!(
                "t_cost {} exceeds maximum {MAX_ARGON2_T_COST}",
                self.t_cost
            )));
        }
        if self.p_cost > MAX_ARGON2_P_COST {
            return Err(DsvaultError::InvalidConfig(format!(
                "p_cost {} exceeds maximum {MAX_ARGON2_P_COST}",
                self.p_cost
            )));
        }
        if !(1024..=4_194_304).contains(&self.chunk_size) {
            return Err(DsvaultError::InvalidConfig(
                "chunk_size must be within 1024..=4194304".into(),
            ));
        }
        Ok(())
    }
}
impl From<&DsvaultCryptoConfig> for DsvaultCryptoConfig {
    fn from(value: &DsvaultCryptoConfig) -> Self {
        *value
    }
}

/// Authenticated metadata of a sealed `.dsvault` container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsvaultHeaderInfo {
    /// Original file name recorded when the container was sealed.
    pub original_name: String,
    /// Exact plaintext length in bytes.
    pub plaintext_len: u64,
    /// Plaintext bytes per chunk.
    pub chunk_size: u32,
    /// Number of encrypted chunk frames (`0` for an empty file).
    pub chunk_count: u64,
    /// Lowercase hex SHA-256 of the complete plaintext stream.
    pub plaintext_sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DsvaultFrameMeta {
    original_name: String,
    plaintext_len: u64,
    chunk_size: u32,
    chunk_count: u64,
    plaintext_sha256_hex: String,
}
#[derive(Debug, Clone)]
struct Prelude {
    config: DsvaultCryptoConfig,
    salt: [u8; 16],
    base_nonce: [u8; 24],
    bytes: [u8; PRELUDE_LEN],
}

/// Lifecycle state of one temporary-plaintext session ledger entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TempSessionStatus {
    /// The session is open or was interrupted before cleanup.
    Active,
    /// The owner wiped the temporary plaintext and closed the session normally.
    ClosedCleanly,
    /// A recovery sweep wiped (or confirmed absent) orphaned temporary plaintext.
    RecoveredWiped,
}

/// Persistent record of one temporary-plaintext session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TempSessionEntry {
    /// Caller-supplied session identifier, unique within the ledger.
    pub session_id: String,
    /// Process id recorded as the session owner.
    pub pid: u32,
    /// Unix epoch seconds when the session was opened.
    pub created_epoch_secs: u64,
    /// Path of the source `.dsvault` container.
    pub vault_path: PathBuf,
    /// Path of the decrypted temporary plaintext file.
    pub temp_plaintext_path: PathBuf,
    /// Current lifecycle state.
    pub status: TempSessionStatus,
}

/// Outcome of one crash-recovery sweep over the temporary-session ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoverySweepReport {
    /// Orphaned temp files that existed, were overwritten with zeroes, and removed.
    pub wiped_paths: Vec<PathBuf>,
    /// Orphaned entries whose temp file was already absent.
    pub already_missing_paths: Vec<PathBuf>,
    /// Active entries skipped because their pid was reported alive.
    pub skipped_live_sessions: usize,
    /// Per-entry cleanup failures; affected entries remain `Active` for retry.
    pub errors: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SessionLedger {
    #[serde(default)]
    sessions: Vec<TempSessionEntry>,
}

fn io_error(context: &str, error: std::io::Error) -> DsvaultError {
    DsvaultError::IoError(redact_host_paths(&format!("{context}: {error}")))
}
fn symlink_meta(path: &Path) -> Result<Option<fs::Metadata>, DsvaultError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(DsvaultError::SymlinkRefused(path.to_path_buf()))
        }
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_error("inspect path", e)),
    }
}
fn ensure_regular_file(path: &Path) -> Result<(), DsvaultError> {
    let meta = symlink_meta(path)?.ok_or_else(|| {
        DsvaultError::IoError(redact_host_paths(&format!(
            "missing file: {}",
            path.display()
        )))
    })?;
    if meta.is_file() {
        Ok(())
    } else {
        Err(DsvaultError::IoError(redact_host_paths(&format!(
            "not a regular file: {}",
            path.display()
        ))))
    }
}
fn ensure_dir(dir: &Path) -> Result<(), DsvaultError> {
    match symlink_meta(dir)? {
        Some(meta) if meta.is_dir() => Ok(()),
        Some(_) => Err(DsvaultError::IoError(redact_host_paths(&format!(
            "not a directory: {}",
            dir.display()
        )))),
        None => fs::create_dir_all(dir).map_err(|e| io_error("create directory", e)),
    }
}
fn ensure_destination_safe(path: &Path) -> Result<(), DsvaultError> {
    match symlink_meta(path)? {
        Some(meta) if meta.is_dir() => Err(DsvaultError::IoError(redact_host_paths(&format!(
            "destination is a directory: {}",
            path.display()
        )))),
        _ => Ok(()),
    }
}
fn unique_sibling_stage(dst_path: &Path, suffix: &str) -> Result<PathBuf, DsvaultError> {
    let name = dst_path
        .file_name()
        .ok_or_else(|| DsvaultError::InvalidConfig("destination path has no file name".into()))?;
    let seq = DSVAULT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut staged = std::ffi::OsString::from(".");
    staged.push(name);
    staged.push(format!(".{}.{}.{}", std::process::id(), seq, suffix));
    Ok(dst_path.with_file_name(staged))
}
/// Create a new staged file without truncating any existing path and lock its
/// permissions to the owner before any sensitive bytes are written. The file is
/// closed while the platform permission API runs so Windows `icacls` cannot
/// contend with an open handle, then reopened for writing. On failure the path
/// is removed.
fn create_restricted_staged_file(
    path: &Path,
    create_context: &str,
    restrict_context: &str,
) -> Result<File, DsvaultError> {
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let _created = opts.open(path).map_err(|e| io_error(create_context, e))?;
    }
    if let Err(e) = restrict_owner_only_permissions(path) {
        let _ = fs::remove_file(path);
        return Err(io_error(restrict_context, e));
    }
    match OpenOptions::new().write(true).open(path) {
        Ok(file) => Ok(file),
        Err(e) => {
            let _ = fs::remove_file(path);
            Err(io_error(create_context, e))
        }
    }
}

fn validate_chain_no_symlink(path: &Path) -> Result<(), DsvaultError> {
    match crate::agent_context_guard::validate_no_symlink_or_reparse_in_chain(path, None) {
        Ok(()) => Ok(()),
        Err(err) => {
            if err.code == crate::agent_context_guard::AgentGuardErrorCode::SymlinkOrNonRegular {
                Err(DsvaultError::SymlinkRefused(path.to_path_buf()))
            } else {
                Err(DsvaultError::IoError(err.message))
            }
        }
    }
}

/// Copy `src_path` into a brand-new, owner-only backup file at `backup_path`.
///
/// Refuses symlinks or Windows reparse points anywhere in the ancestor chain
/// of `backup_path`, and refuses a `src_path` that is a symlink, reparse
/// point, or non-regular file. The backup file is created with
/// `create_new(true)`, so an existing path (including a pre-planted hard link)
/// is rejected without being opened, written to, or removed. On any failure
/// after creation, the newly created backup file is removed.
pub fn copy_file_to_new_restricted_backup(
    src_path: &Path,
    backup_path: &Path,
) -> Result<(), DsvaultError> {
    validate_chain_no_symlink(backup_path)?;
    let Some(src_meta) = symlink_meta(src_path)? else {
        return Err(DsvaultError::IoError(redact_host_paths(&format!(
            "backup source does not exist: {}",
            src_path.display()
        ))));
    };
    if src_meta.file_type().is_symlink() || is_reparse_point_meta(&src_meta) {
        return Err(DsvaultError::SymlinkRefused(src_path.to_path_buf()));
    }
    if !src_meta.is_file() {
        return Err(DsvaultError::IoError(redact_host_paths(&format!(
            "backup source is not a regular file: {}",
            src_path.display()
        ))));
    }
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let _created = opts
            .open(backup_path)
            .map_err(|e| io_error("create backup file", e))?;
    }
    if let Err(e) = restrict_owner_only_permissions(backup_path) {
        let _ = fs::remove_file(backup_path);
        return Err(io_error("restrict backup permissions", e));
    }
    let mut src = match File::open(src_path) {
        Ok(file) => file,
        Err(e) => {
            let _ = fs::remove_file(backup_path);
            return Err(io_error("open backup source", e));
        }
    };
    let mut dst = match OpenOptions::new().write(true).open(backup_path) {
        Ok(file) => file,
        Err(e) => {
            drop(src);
            let _ = fs::remove_file(backup_path);
            return Err(io_error("reopen backup file", e));
        }
    };
    if let Err(e) = std::io::copy(&mut src, &mut dst) {
        drop(src);
        drop(dst);
        let _ = fs::remove_file(backup_path);
        return Err(io_error("copy backup contents", e));
    }
    if let Err(e) = dst.sync_all() {
        drop(src);
        drop(dst);
        let _ = fs::remove_file(backup_path);
        return Err(io_error("sync backup file", e));
    }
    Ok(())
}

fn replace_staged_file_with_backup(
    staged_path: &Path,
    dst_path: &Path,
    rename_context: &str,
) -> Result<Option<PathBuf>, DsvaultError> {
    validate_chain_no_symlink(staged_path)?;
    validate_chain_no_symlink(dst_path)?;
    ensure_destination_safe(dst_path)?;
    let existing = symlink_meta(dst_path)?;
    if existing.is_some_and(|meta| meta.is_file()) {
        let bak_path = unique_sibling_stage(dst_path, "bak")?;
        if let Err(e) = copy_file_to_new_restricted_backup(dst_path, &bak_path) {
            let _ = fs::remove_file(staged_path);
            return Err(e);
        }
        if let Err(e) = fs::rename(staged_path, dst_path) {
            let _ = fs::remove_file(staged_path);
            let _ = fs::remove_file(&bak_path);
            return Err(io_error(rename_context, e));
        }
        Ok(Some(bak_path))
    } else {
        match fs::rename(staged_path, dst_path) {
            Ok(()) => Ok(None),
            Err(e) => {
                let _ = fs::remove_file(staged_path);
                Err(io_error(rename_context, e))
            }
        }
    }
}
fn finalize_or_rollback_backup(
    dst_path: &Path,
    bak_path: Option<PathBuf>,
    post_check: Result<(), DsvaultError>,
) -> Result<(), DsvaultError> {
    match post_check {
        Ok(()) => {
            if let Some(bak) = bak_path {
                fs::remove_file(&bak).map_err(|e| io_error("remove backup after commit", e))?;
            }
            Ok(())
        }
        Err(check_err) => {
            if let Some(bak) = bak_path {
                match fs::rename(&bak, dst_path) {
                    Ok(()) => Err(check_err),
                    Err(rb_err) => Err(DsvaultError::IoError(redact_host_paths(&format!(
                        "{check_err}; backup rollback failed: {rb_err}"
                    )))),
                }
            } else {
                match fs::remove_file(dst_path) {
                    Ok(()) => Err(check_err),
                    Err(rm_err) => Err(DsvaultError::IoError(redact_host_paths(&format!(
                        "{check_err}; failed to remove uncommitted destination: {rm_err}"
                    )))),
                }
            }
        }
    }
}
fn is_reparse_point_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x0400 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}
fn parse_dsvault_stage_name(name: &str) -> Option<(u32, bool)> {
    if !name.starts_with('.') {
        return None;
    }
    let (prefix, is_plaintext_open_tmp) = if let Some(prefix) = name.strip_suffix(".open.tmp") {
        (prefix, true)
    } else if let Some(prefix) = name.strip_suffix(".dsvault.tmp") {
        (prefix, false)
    } else {
        let prefix = name.strip_suffix(".bak")?;
        (prefix, false)
    };
    let (prefix, seq) = prefix.rsplit_once('.')?;
    if seq.parse::<u64>().is_err() {
        return None;
    }
    let (base, pid) = prefix.rsplit_once('.')?;
    let pid = pid.parse::<u32>().ok()?;
    if base.len() <= 1 {
        return None;
    }
    Some((pid, is_plaintext_open_tmp))
}

/// Return whether `pid` refers to a live process.
///
/// PID `0` is never considered live. The current process is always reported
/// live. On any platform where liveness cannot be determined, this errs on
/// the side of returning `true` so that a possibly-live process's staged
/// artifacts are never deleted.
pub fn is_process_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(true)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .stdin(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                stdout.contains(&format!(",\"{pid}\","))
            }
            _ => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

#[derive(Debug, Default)]
struct DsvaultOrphanSweepOutcome {
    cleaned: usize,
    plaintext_errors: Vec<String>,
    non_plaintext_warnings: Vec<String>,
}

fn sweep_orphaned_dsvault_stages_classified(
    dir: &Path,
    is_pid_alive: impl Fn(u32) -> bool,
) -> Result<DsvaultOrphanSweepOutcome, DsvaultError> {
    match symlink_meta(dir)? {
        None => return Ok(DsvaultOrphanSweepOutcome::default()),
        Some(meta) if !meta.is_dir() => {
            return Err(DsvaultError::IoError(redact_host_paths(&format!(
                "stage sweep target is not a directory: {}",
                dir.display()
            ))))
        }
        Some(_) => {}
    }
    let mut entries = Vec::new();
    let mut outcome = DsvaultOrphanSweepOutcome::default();
    let read_dir = fs::read_dir(dir).map_err(|e| io_error("read stage directory", e))?;
    for entry in read_dir {
        match entry {
            Ok(entry) => entries.push(entry),
            Err(e) => outcome
                .non_plaintext_warnings
                .push(redact_host_paths(&format!(
                    "read stage directory entry: {e}"
                ))),
        }
    }
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some((pid, is_plaintext_open_tmp)) = parse_dsvault_stage_name(name) else {
            continue;
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                let message = redact_host_paths(&format!("{}: {e}", path.display()));
                if is_plaintext_open_tmp {
                    outcome.plaintext_errors.push(message);
                } else {
                    outcome.non_plaintext_warnings.push(message);
                }
                continue;
            }
        };
        if meta.file_type().is_symlink() || is_reparse_point_meta(&meta) || !meta.is_file() {
            continue;
        }
        if is_pid_alive(pid) {
            continue;
        }
        if is_plaintext_open_tmp {
            match secure_wipe_regular_file(&path) {
                Ok(true) => outcome.cleaned += 1,
                Ok(false) => {}
                Err(e) => {
                    outcome
                        .plaintext_errors
                        .push(redact_host_paths(&format!("{}: {e}", path.display())));
                    continue;
                }
            }
        } else {
            match fs::remove_file(&path) {
                Ok(()) => outcome.cleaned += 1,
                Err(e) => {
                    outcome
                        .non_plaintext_warnings
                        .push(redact_host_paths(&format!("{}: {e}", path.display())));
                    continue;
                }
            }
        }
    }
    Ok(outcome)
}

/// Remove staged `.dsvault` sibling artifacts in `dir` whose owning PID is
/// reported dead by `is_pid_alive`, returning the cleaned count and any
/// per-entry error messages.
///
/// Entries are processed in deterministic file-name order. Plaintext
/// `.open.tmp` stages are securely wiped before removal; sealed temp and
/// backup stages are unlinked. Non-stage names, symlinks, reparse points,
/// directories, and files owned by live PIDs are left untouched. A single
/// entry failure is recorded in the returned error list and never aborts the
/// sweep. A missing `dir` returns `Ok((0, Vec::new()))`.
pub fn sweep_orphaned_dsvault_stages_detailed(
    dir: &Path,
    is_pid_alive: impl Fn(u32) -> bool,
) -> Result<(usize, Vec<String>), DsvaultError> {
    let outcome = sweep_orphaned_dsvault_stages_classified(dir, is_pid_alive)?;
    let mut all_errors = outcome.plaintext_errors;
    all_errors.extend(outcome.non_plaintext_warnings);
    Ok((outcome.cleaned, all_errors))
}

/// Remove staged `.dsvault` sibling artifacts in `dir` whose owning PID is
/// reported dead by `is_pid_alive`.
///
/// Plaintext `.open.tmp` stages are securely wiped before removal; sealed
/// temp and backup stages are unlinked. Non-stage names, symlinks, reparse
/// points, directories, and files owned by live PIDs are left untouched.
/// Returns the number of artifacts cleaned, or an error describing any
/// per-entry failures after continuing to clean the remaining artifacts. A
/// missing `dir` returns `Ok(0)`.
pub fn sweep_orphaned_dsvault_stages_with(
    dir: &Path,
    is_pid_alive: impl Fn(u32) -> bool,
) -> Result<usize, DsvaultError> {
    let (cleaned, errors) = sweep_orphaned_dsvault_stages_detailed(dir, is_pid_alive)?;
    if errors.is_empty() {
        Ok(cleaned)
    } else {
        Err(DsvaultError::IoError(redact_host_paths(&format!(
            "cleaned {cleaned} orphaned stage(s) with {} error(s): {}",
            errors.len(),
            errors.join("; ")
        ))))
    }
}

/// Sweep orphaned staged `.dsvault` artifacts in `dir` using OS process
/// liveness detection.
pub fn sweep_orphaned_dsvault_stages(dir: &Path) -> Result<usize, DsvaultError> {
    sweep_orphaned_dsvault_stages_with(dir, is_process_pid_alive)
}

fn sweep_orphaned_dsvault_stages_for_entry(dir: &Path) -> Result<(), DsvaultError> {
    let outcome = sweep_orphaned_dsvault_stages_classified(dir, is_process_pid_alive)?;
    if !outcome.plaintext_errors.is_empty() {
        return Err(DsvaultError::IoError(redact_host_paths(&format!(
            "failed to wipe {} orphaned plaintext stage(s): {}",
            outcome.plaintext_errors.len(),
            outcome.plaintext_errors.join("; ")
        ))));
    }
    Ok(())
}
fn sanitize_component(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        fallback.into()
    } else {
        trimmed.into()
    }
}
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Generate a fresh 256-bit CSPRNG token encoded as 64 lowercase hexadecimal characters.
#[must_use]
pub fn generate_random_token_hex() -> String {
    let mut generated = Key::generate();
    let mut raw = Zeroizing::new([0u8; 32]);
    raw.copy_from_slice(generated.as_slice());
    for byte in generated.as_mut_slice() {
        byte.zeroize();
    }
    hex_encode(&raw[..])
}

/// Restrict `path` to owner-only access, refusing symbolic links.
///
/// On Unix the mode is set to `0600`. On Windows inherited ACEs are stripped
/// and the owning user is granted explicit read/write/delete access through
/// `icacls`; failure of `icacls` is reported as an error rather than ignored.
///
/// # Errors
///
/// Returns an error when `path` cannot be inspected, is a symbolic link, or the
/// platform permission update fails.
pub fn restrict_owner_only_permissions(path: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            redact_host_paths(&format!("refusing symlink path: {}", path.display())),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let owner = windows_owner_identity()?;
        let grant = format!("{owner}:(R,W,D)");
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .arg(grant)
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        if !output.status.success() {
            return Err(std::io::Error::other(redact_host_paths(&format!(
                "icacls failed for {} with status {}: {}",
                path.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ))));
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(std::io::Error::new(
            ErrorKind::Unsupported,
            "owner-only permissions are unsupported on this platform",
        ))
    }
}

#[cfg(windows)]
fn windows_owner_identity() -> std::io::Result<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let domain = std::env::var("USERDOMAIN")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            std::env::var("COMPUTERNAME")
                .ok()
                .filter(|value| !value.trim().is_empty())
        });
    let user = std::env::var("USERNAME")
        .ok()
        .filter(|value| !value.trim().is_empty());
    if let (Some(domain), Some(user)) = (domain, user) {
        return Ok(format!("{}\\{}", domain.trim(), user.trim()));
    }
    let output = std::process::Command::new("whoami")
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "whoami failed with status {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let identity = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if identity.is_empty() {
        return Err(std::io::Error::other("whoami returned an empty identity"));
    }
    Ok(identity)
}
fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}
fn encode_prelude(
    config: &DsvaultCryptoConfig,
    salt: &[u8; 16],
    base_nonce: &[u8; 24],
) -> [u8; PRELUDE_LEN] {
    let mut out = [0u8; PRELUDE_LEN];
    out[..8].copy_from_slice(MAGIC);
    out[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    out[10..14].copy_from_slice(&config.m_cost_kib.to_le_bytes());
    out[14..18].copy_from_slice(&config.t_cost.to_le_bytes());
    out[18..22].copy_from_slice(&config.p_cost.to_le_bytes());
    out[22..26].copy_from_slice(&config.chunk_size.to_le_bytes());
    out[26..42].copy_from_slice(salt);
    out[42..66].copy_from_slice(base_nonce);
    out
}
fn parse_prelude(bytes: &[u8; PRELUDE_LEN]) -> Result<Prelude, DsvaultError> {
    if &bytes[..8] != MAGIC {
        return Err(DsvaultError::InvalidFormat("bad dsvault magic".into()));
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    if version != FORMAT_VERSION {
        return Err(DsvaultError::UnsupportedVersion(version));
    }
    let config = DsvaultCryptoConfig {
        m_cost_kib: u32_at(bytes, 10),
        t_cost: u32_at(bytes, 14),
        p_cost: u32_at(bytes, 18),
        chunk_size: u32_at(bytes, 22),
    };
    config.validate()?;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[26..42]);
    let mut base_nonce = [0u8; 24];
    base_nonce.copy_from_slice(&bytes[42..66]);
    Ok(Prelude {
        config,
        salt,
        base_nonce,
        bytes: *bytes,
    })
}
fn random_salt_and_nonce() -> ([u8; 16], [u8; 24]) {
    let salt_source = XNonce::generate();
    let nonce_source = XNonce::generate();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_source.as_slice()[..16]);
    let mut base_nonce = [0u8; 24];
    base_nonce.copy_from_slice(nonce_source.as_slice());
    (salt, base_nonce)
}
fn frame_nonce(base_nonce: &[u8; 24], frame_index: u64, is_meta: bool) -> [u8; 24] {
    let mut hasher = Sha256::new();
    hasher.update(NONCE_DOMAIN);
    hasher.update(&base_nonce[..]);
    hasher.update(frame_index.to_le_bytes());
    hasher.update([u8::from(is_meta)]);
    let digest = hasher.finalize();
    let mut out = [0u8; 24];
    out.copy_from_slice(&digest.as_slice()[..24]);
    out
}
fn chunk_aad(prelude: &[u8; PRELUDE_LEN], index: u64, is_final: bool) -> [u8; PRELUDE_LEN + 9] {
    let mut aad = [0u8; PRELUDE_LEN + 9];
    aad[..PRELUDE_LEN].copy_from_slice(prelude);
    aad[PRELUDE_LEN..PRELUDE_LEN + 8].copy_from_slice(&index.to_le_bytes());
    aad[PRELUDE_LEN + 8] = u8::from(is_final);
    aad
}
fn derive_key(
    passphrase: &str,
    config: &DsvaultCryptoConfig,
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, DsvaultError> {
    let params = Params::new(config.m_cost_kib, config.t_cost, config.p_cost, Some(32))
        .map_err(|e| DsvaultError::InvalidConfig(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .map_err(|e| DsvaultError::InvalidConfig(format!("Argon2id derivation failed: {e}")))?;
    Ok(key)
}
fn build_cipher(key: &[u8]) -> Result<XChaCha20Poly1305, DsvaultError> {
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| DsvaultError::InvalidConfig("invalid cipher key length".into()))
}
fn encrypt_frame(
    cipher: &XChaCha20Poly1305,
    base_nonce: &[u8; 24],
    frame_index: u64,
    is_meta: bool,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, DsvaultError> {
    let nonce = frame_nonce(base_nonce, frame_index, is_meta);
    cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| DsvaultError::InvalidFormat("frame encryption failed".into()))
}
fn decrypt_frame(
    cipher: &XChaCha20Poly1305,
    base_nonce: &[u8; 24],
    frame_index: u64,
    is_meta: bool,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, DsvaultError> {
    let nonce = frame_nonce(base_nonce, frame_index, is_meta);
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| DsvaultError::AuthenticationFailed)
}
fn read_exact_ctx<R: Read>(reader: &mut R, buf: &mut [u8], what: &str) -> Result<(), DsvaultError> {
    reader.read_exact(buf).map_err(|e| match e.kind() {
        ErrorKind::UnexpectedEof => DsvaultError::InvalidFormat(format!("truncated {what}")),
        _ => io_error("read", e),
    })
}
fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, DsvaultError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_error("read", e)),
        }
    }
    Ok(filled)
}
fn read_frame<R: Read>(
    reader: &mut R,
    what: &str,
    max_len: usize,
) -> Result<Vec<u8>, DsvaultError> {
    let mut len_bytes = [0u8; 4];
    read_exact_ctx(reader, &mut len_bytes, what)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > max_len {
        return Err(DsvaultError::InvalidFormat(format!(
            "{what} length {len} exceeds limit {max_len}"
        )));
    }
    let mut ciphertext = vec![0u8; len];
    read_exact_ctx(reader, &mut ciphertext, what)?;
    Ok(ciphertext)
}
fn write_frame<W: Write>(writer: &mut W, ciphertext: &[u8]) -> Result<(), DsvaultError> {
    let len = u32::try_from(ciphertext.len())
        .map_err(|_| DsvaultError::InvalidFormat("frame exceeds u32 length".into()))?;
    writer
        .write_all(&len.to_le_bytes())
        .and_then(|()| writer.write_all(ciphertext))
        .map_err(|e| io_error("write frame", e))
}
fn ensure_eof<R: Read>(reader: &mut R) -> Result<(), DsvaultError> {
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                return Err(DsvaultError::InvalidFormat(
                    "trailing bytes after final chunk".into(),
                ))
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_error("read", e)),
        }
    }
}
fn expected_chunk_len(plaintext_len: u64, chunk_size: u32, chunk_count: u64, index: u64) -> usize {
    if index + 1 < chunk_count {
        return chunk_size as usize;
    }
    let rem = plaintext_len % u64::from(chunk_size);
    if rem == 0 {
        chunk_size as usize
    } else {
        rem as usize
    }
}
fn validate_meta(meta: &DsvaultFrameMeta, expected_chunk_size: u32) -> Result<(), DsvaultError> {
    if meta.chunk_size != expected_chunk_size {
        return Err(DsvaultError::InvalidFormat(
            "metadata chunk_size does not match prelude".into(),
        ));
    }
    if meta.chunk_count != meta.plaintext_len.div_ceil(u64::from(expected_chunk_size)) {
        return Err(DsvaultError::InvalidFormat(
            "metadata chunk_count does not match plaintext_len".into(),
        ));
    }
    if !is_sha256_hex(&meta.plaintext_sha256_hex) {
        return Err(DsvaultError::InvalidFormat(
            "metadata SHA-256 digest is malformed".into(),
        ));
    }
    Ok(())
}
fn read_prelude<R: Read>(reader: &mut R) -> Result<Prelude, DsvaultError> {
    let mut bytes = [0u8; PRELUDE_LEN];
    read_exact_ctx(reader, &mut bytes, "prelude")?;
    parse_prelude(&bytes)
}
fn read_metadata<R: Read>(
    reader: &mut R,
    prelude: &Prelude,
    cipher: &XChaCha20Poly1305,
) -> Result<(DsvaultFrameMeta, DsvaultHeaderInfo), DsvaultError> {
    let ct = read_frame(reader, "metadata frame", MAX_META_CT)?;
    let plain = decrypt_frame(cipher, &prelude.base_nonce, 0, true, &ct, &prelude.bytes)?;
    let meta: DsvaultFrameMeta = serde_json::from_slice(&plain)
        .map_err(|e| DsvaultError::InvalidFormat(format!("invalid metadata JSON: {e}")))?;
    validate_meta(&meta, prelude.config.chunk_size)?;
    let info = DsvaultHeaderInfo {
        original_name: meta.original_name.clone(),
        plaintext_len: meta.plaintext_len,
        chunk_size: meta.chunk_size,
        chunk_count: meta.chunk_count,
        plaintext_sha256_hex: meta.plaintext_sha256_hex.clone(),
    };
    Ok((meta, info))
}
fn open_preamble<R: Read>(
    reader: &mut R,
    passphrase: &str,
) -> Result<
    (
        Prelude,
        XChaCha20Poly1305,
        DsvaultFrameMeta,
        DsvaultHeaderInfo,
    ),
    DsvaultError,
> {
    let prelude = read_prelude(reader)?;
    // Validate explicitly before deriving a key so a malicious prelude with
    // absurd Argon2id costs fails with InvalidConfig before any allocation.
    prelude.config.validate()?;
    let key = derive_key(passphrase, &prelude.config, &prelude.salt)?;
    let cipher = build_cipher(&key[..])?;
    let (meta, info) = read_metadata(reader, &prelude, &cipher)?;
    Ok((prelude, cipher, meta, info))
}

/// Seal `plaintext` into a new `.dsvault` byte vector; `config` may be passed
/// by value or reference.
pub fn seal_bytes_to_vec(
    original_name: &str,
    plaintext: &[u8],
    passphrase: &str,
    config: impl Into<DsvaultCryptoConfig>,
) -> Result<Vec<u8>, DsvaultError> {
    let mut reader = std::io::Cursor::new(plaintext);
    let mut out = Vec::new();
    seal_reader_to_writer(&mut reader, &mut out, original_name, passphrase, config)?;
    Ok(out)
}

/// Stream a seekable plaintext reader from its current position into a
/// `.dsvault` writer without buffering the whole payload in memory.
pub fn seal_reader_to_writer<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    original_name: &str,
    passphrase: &str,
    config: impl Into<DsvaultCryptoConfig>,
) -> Result<DsvaultHeaderInfo, DsvaultError> {
    let config = config.into();
    config.validate()?;
    let start = reader
        .stream_position()
        .map_err(|e| io_error("read start", e))?;
    let (plaintext_len, chunk_count, digest) = scan_plaintext(reader, &config)?;
    let info = DsvaultHeaderInfo {
        original_name: original_name.to_string(),
        plaintext_len,
        chunk_size: config.chunk_size,
        chunk_count,
        plaintext_sha256_hex: digest,
    };
    let meta_json = serde_json::to_vec(&DsvaultFrameMeta {
        original_name: info.original_name.clone(),
        plaintext_len: info.plaintext_len,
        chunk_size: info.chunk_size,
        chunk_count: info.chunk_count,
        plaintext_sha256_hex: info.plaintext_sha256_hex.clone(),
    })
    .map_err(|e| DsvaultError::InvalidFormat(format!("serialize metadata: {e}")))?;
    if meta_json.len() + TAG_LEN > MAX_META_CT {
        return Err(DsvaultError::InvalidConfig(
            "metadata frame exceeds maximum size".into(),
        ));
    }
    let (salt, base_nonce) = random_salt_and_nonce();
    let prelude = encode_prelude(&config, &salt, &base_nonce);
    let key = derive_key(passphrase, &config, &salt)?;
    let cipher = build_cipher(&key[..])?;
    writer
        .write_all(&prelude)
        .map_err(|e| io_error("write prelude", e))?;
    let meta_ct = encrypt_frame(&cipher, &base_nonce, 0, true, &meta_json, &prelude)?;
    write_frame(writer, &meta_ct)?;
    reader
        .seek(SeekFrom::Start(start))
        .map_err(|e| io_error("rewind plaintext", e))?;
    let mut buf = vec![0u8; config.chunk_size as usize];
    let mut hasher = Sha256::new();
    for index in 0..chunk_count {
        let read = read_up_to(reader, &mut buf)?;
        let expected = expected_chunk_len(plaintext_len, config.chunk_size, chunk_count, index);
        if read != expected {
            return Err(DsvaultError::InvalidFormat(
                "plaintext changed while sealing".into(),
            ));
        }
        hasher.update(&buf[..read]);
        let aad = chunk_aad(&prelude, index, index + 1 == chunk_count);
        let ct = encrypt_frame(&cipher, &base_nonce, index, false, &buf[..read], &aad)?;
        write_frame(writer, &ct)?;
    }
    let pass2 = hasher.finalize();
    if hex_encode(pass2.as_slice()) != info.plaintext_sha256_hex {
        return Err(DsvaultError::InvalidFormat(
            "plaintext changed while sealing".into(),
        ));
    }
    writer.flush().map_err(|e| io_error("flush", e))?;
    Ok(info)
}
fn scan_plaintext<R: Read>(
    reader: &mut R,
    config: &DsvaultCryptoConfig,
) -> Result<(u64, u64, String), DsvaultError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; config.chunk_size as usize];
    let (mut total, mut chunks) = (0u64, 0u64);
    loop {
        let read = read_up_to(reader, &mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| DsvaultError::InvalidFormat("plaintext too large".into()))?;
        chunks += 1;
    }
    let digest = hasher.finalize();
    Ok((total, chunks, hex_encode(digest.as_slice())))
}

/// Seal a regular source file into a staged sibling `.dsvault.tmp` file, sync
/// it, and atomically rename it to `dst_path`.
pub fn seal_file(
    src_path: &Path,
    dst_path: &Path,
    passphrase: &str,
    config: impl Into<DsvaultCryptoConfig>,
) -> Result<DsvaultHeaderInfo, DsvaultError> {
    if let Some(parent) = dst_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        sweep_orphaned_dsvault_stages_for_entry(parent)?;
    }
    ensure_regular_file(src_path)?;
    ensure_destination_safe(dst_path)?;
    let original_name = src_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unnamed".into());
    let staged_path = unique_sibling_stage(dst_path, "dsvault.tmp")?;
    let mut src = File::open(src_path).map_err(|e| io_error("open source", e))?;
    let mut staged = create_restricted_staged_file(
        &staged_path,
        "create staged container",
        "restrict staged container permissions",
    )?;
    let sealed = seal_reader_to_writer(&mut src, &mut staged, &original_name, passphrase, config);
    let result = match sealed {
        Ok(info) => staged
            .sync_all()
            .map_err(|e| io_error("sync staged", e))
            .map(|()| info),
        Err(err) => Err(err),
    };
    drop(staged);
    let info = match result {
        Ok(info) => info,
        Err(err) => {
            let _ = fs::remove_file(&staged_path);
            return Err(err);
        }
    };
    let bak_path = replace_staged_file_with_backup(&staged_path, dst_path, "rename container")?;
    finalize_or_rollback_backup(
        dst_path,
        bak_path,
        restrict_owner_only_permissions(dst_path)
            .map_err(|e| io_error("restrict sealed container permissions", e)),
    )?;
    Ok(info)
}

/// Decrypt a `.dsvault` stream into `writer`, verifying every frame, exact
/// length, whole-stream SHA-256, and exact EOF.
///
/// On error, bytes already written to `writer` are partial and unauthenticated;
/// callers must discard them (as [`open_file`] does for its stage file).
pub fn open_reader_to_writer<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    passphrase: &str,
) -> Result<DsvaultHeaderInfo, DsvaultError> {
    let (prelude, cipher, meta, info) = open_preamble(reader, passphrase)?;
    let max_ct = meta.chunk_size as usize + TAG_LEN;
    let mut hasher = Sha256::new();
    let mut written = 0u64;
    for index in 0..meta.chunk_count {
        let expected =
            expected_chunk_len(meta.plaintext_len, meta.chunk_size, meta.chunk_count, index);
        let ct = read_frame(reader, "chunk frame", max_ct)?;
        if ct.len() != expected + TAG_LEN {
            return Err(DsvaultError::InvalidFormat(format!(
                "chunk {index} frame length mismatch"
            )));
        }
        let aad = chunk_aad(&prelude.bytes, index, index + 1 == meta.chunk_count);
        let plain = decrypt_frame(&cipher, &prelude.base_nonce, index, false, &ct, &aad)?;
        if plain.len() != expected {
            return Err(DsvaultError::IntegrityMismatch);
        }
        hasher.update(&plain);
        writer
            .write_all(&plain)
            .map_err(|e| io_error("write plaintext", e))?;
        written = written
            .checked_add(plain.len() as u64)
            .ok_or(DsvaultError::IntegrityMismatch)?;
    }
    ensure_eof(reader)?;
    let digest = hasher.finalize();
    if written != meta.plaintext_len || hex_encode(digest.as_slice()) != meta.plaintext_sha256_hex {
        return Err(DsvaultError::IntegrityMismatch);
    }
    writer.flush().map_err(|e| io_error("flush plaintext", e))?;
    Ok(info)
}

/// Verify the prelude and authenticated metadata frame without decrypting
/// payload chunks.
pub fn inspect_header_authenticated(
    src_dsvault: &Path,
    passphrase: &str,
) -> Result<DsvaultHeaderInfo, DsvaultError> {
    ensure_regular_file(src_dsvault)?;
    let mut file = File::open(src_dsvault).map_err(|e| io_error("open container", e))?;
    let (_, _, _, info) = open_preamble(&mut file, passphrase)?;
    Ok(info)
}

/// Decrypt a `.dsvault` file into a sibling `.dsvault.open.tmp` stage file,
/// verify it completely, sync it, and atomically rename it to `dst_path`.
///
/// On any error the stage file is removed and `dst_path` is never created or
/// overwritten. Symbolic links at the source, destination, or stage are refused.
pub fn open_file(
    src_dsvault: &Path,
    dst_path: &Path,
    passphrase: &str,
) -> Result<DsvaultHeaderInfo, DsvaultError> {
    if let Some(parent) = dst_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        sweep_orphaned_dsvault_stages_for_entry(parent)?;
    }
    ensure_regular_file(src_dsvault)?;
    ensure_destination_safe(dst_path)?;
    let staged_path = unique_sibling_stage(dst_path, "open.tmp")?;
    let mut src = File::open(src_dsvault).map_err(|e| io_error("open container", e))?;
    let staged = create_restricted_staged_file(
        &staged_path,
        "create staged plaintext",
        "restrict staged plaintext permissions",
    )?;
    let mut writer = BufWriter::new(staged);
    let info = match open_reader_to_writer(&mut src, &mut writer, passphrase) {
        Ok(info) => info,
        Err(err) => {
            drop(writer);
            if secure_wipe_regular_file(&staged_path).is_err() {
                let _ = fs::remove_file(&staged_path);
            }
            return Err(err);
        }
    };
    let finalized = writer.flush().and_then(|()| writer.get_ref().sync_all());
    drop(writer);
    if let Err(e) = finalized {
        if secure_wipe_regular_file(&staged_path).is_err() {
            let _ = fs::remove_file(&staged_path);
        }
        return Err(io_error("sync staged plaintext", e));
    }
    let bak_path = replace_staged_file_with_backup(&staged_path, dst_path, "rename plaintext")?;
    finalize_or_rollback_backup(
        dst_path,
        bak_path,
        restrict_owner_only_permissions(dst_path)
            .map_err(|e| io_error("restrict opened plaintext permissions", e)),
    )?;
    Ok(info)
}

fn load_ledger(ledger_dir: &Path) -> Result<Option<SessionLedger>, DsvaultError> {
    match symlink_meta(ledger_dir)? {
        None => return Ok(None),
        Some(meta) if !meta.is_dir() => {
            return Err(DsvaultError::IoError(redact_host_paths(&format!(
                "not a directory: {}",
                ledger_dir.display()
            ))))
        }
        Some(_) => {}
    }
    let path = ledger_dir.join(LEDGER_FILE_NAME);
    match symlink_meta(&path)? {
        None => return Ok(None),
        Some(meta) if !meta.is_file() => {
            return Err(DsvaultError::IoError(redact_host_paths(&format!(
                "ledger is not a regular file: {}",
                path.display()
            ))))
        }
        Some(_) => {}
    }
    let bytes = fs::read(&path).map_err(|e| io_error("read ledger", e))?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| DsvaultError::InvalidFormat(format!("invalid session ledger: {e}")))
}
fn persist_ledger(ledger_dir: &Path, ledger: &SessionLedger) -> Result<(), DsvaultError> {
    ensure_dir(ledger_dir)?;
    let target = ledger_dir.join(LEDGER_FILE_NAME);
    ensure_destination_safe(&target)?;
    let tmp = unique_sibling_stage(&target, "tmp")?;
    let data = serde_json::to_vec_pretty(ledger)
        .map_err(|e| DsvaultError::InvalidFormat(format!("serialize ledger: {e}")))?;
    let mut file = create_restricted_staged_file(
        &tmp,
        "create ledger temp",
        "restrict ledger temp permissions",
    )?;
    let written = file.write_all(&data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(io_error("write ledger temp", e));
    }
    let bak_path = replace_staged_file_with_backup(&tmp, &target, "rename ledger")?;
    finalize_or_rollback_backup(
        &target,
        bak_path,
        restrict_owner_only_permissions(&target)
            .map_err(|e| io_error("restrict ledger permissions", e)),
    )?;
    Ok(())
}
/// Overwrite a regular file with zeroes, sync it, and remove it.
///
/// Returns `Ok(false)` if `path` does not exist. Refuses symlinks and Windows
/// reparse points with [`DsvaultError::SymlinkRefused`]. Returns `Ok(true)`
/// once the file has been overwritten and removed.
pub fn secure_wipe_regular_file(path: &Path) -> Result<bool, DsvaultError> {
    let Some(meta) = symlink_meta(path)? else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() || is_reparse_point_meta(&meta) {
        return Err(DsvaultError::SymlinkRefused(path.to_path_buf()));
    }
    if !meta.is_file() {
        return Err(DsvaultError::IoError(redact_host_paths(&format!(
            "not a regular file: {}",
            path.display()
        ))));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| io_error("open temporary plaintext", e))?;
    let zeroes = [0u8; WIPE_CHUNK_LEN];
    let mut remaining = meta.len();
    while remaining > 0 {
        let len = remaining.min(WIPE_CHUNK_LEN as u64) as usize;
        file.write_all(&zeroes[..len])
            .map_err(|e| io_error("overwrite temporary plaintext", e))?;
        remaining -= len as u64;
    }
    file.sync_all()
        .map_err(|e| io_error("sync temporary plaintext", e))?;
    drop(file);
    fs::remove_file(path).map_err(|e| io_error("remove temporary plaintext", e))?;
    Ok(true)
}
fn unique_temp_path(
    temp_dir: &Path,
    session_id: &str,
    src_dsvault: &Path,
    existing: &[TempSessionEntry],
) -> Result<PathBuf, DsvaultError> {
    let id = sanitize_component(session_id, "session");
    let stem = src_dsvault
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let base = sanitize_component(&stem, "vault");
    for attempt in 0..10_000u32 {
        let name = if attempt == 0 {
            format!("session_{id}_{base}")
        } else {
            format!("session_{id}_{base}_{attempt}")
        };
        let candidate = temp_dir.join(name);
        if existing.iter().any(|e| e.temp_plaintext_path == candidate) {
            continue;
        }
        if symlink_meta(&candidate)?.is_none() {
            return Ok(candidate);
        }
    }
    Err(DsvaultError::IoError(
        "could not allocate a unique temporary session path".into(),
    ))
}

/// Register an `Active` temporary session, then decrypt `src_dsvault` into a
/// unique path inside `temp_dir`.
///
/// The ledger entry is persisted atomically before decryption. If the initial
/// decrypt fails (for example, wrong passphrase), the entry is rolled back and
/// the decryption error is returned. Symlinks at the vault, `temp_dir`, or
/// `ledger_dir` are refused.
pub fn open_to_temp_session(
    src_dsvault: &Path,
    temp_dir: &Path,
    ledger_dir: &Path,
    passphrase: &str,
    session_id: &str,
    pid: u32,
    now_epoch_secs: u64,
) -> Result<TempSessionEntry, DsvaultError> {
    ensure_regular_file(src_dsvault)?;
    ensure_dir(temp_dir)?;
    ensure_dir(ledger_dir)?;
    let mut ledger = load_ledger(ledger_dir)?.unwrap_or_default();
    if ledger.sessions.iter().any(|e| e.session_id == session_id) {
        return Err(DsvaultError::InvalidConfig(format!(
            "duplicate session id: {session_id}"
        )));
    }
    let temp_path = unique_temp_path(temp_dir, session_id, src_dsvault, &ledger.sessions)?;
    let entry = TempSessionEntry {
        session_id: session_id.to_string(),
        pid,
        created_epoch_secs: now_epoch_secs,
        vault_path: src_dsvault.to_path_buf(),
        temp_plaintext_path: temp_path.clone(),
        status: TempSessionStatus::Active,
    };
    ledger.sessions.push(entry.clone());
    persist_ledger(ledger_dir, &ledger)?;
    match open_file(src_dsvault, &temp_path, passphrase) {
        Ok(_) => Ok(entry),
        Err(open_err) => {
            ledger
                .sessions
                .retain(|e| !(e.session_id == session_id && e.temp_plaintext_path == temp_path));
            match persist_ledger(ledger_dir, &ledger) {
                Ok(()) => Err(open_err),
                Err(rb) => Err(DsvaultError::IoError(format!(
                    "decrypt failed ({open_err}); ledger rollback failed ({rb})"
                ))),
            }
        }
    }
}

/// Overwrite and remove a session's temporary plaintext, then mark the ledger
/// entry `ClosedCleanly`. Symbolic-link temp targets are refused.
pub fn close_temp_session_cleanly(ledger_dir: &Path, session_id: &str) -> Result<(), DsvaultError> {
    let mut ledger = load_ledger(ledger_dir)?
        .ok_or_else(|| DsvaultError::SessionNotFound(session_id.to_string()))?;
    let entry = ledger
        .sessions
        .iter_mut()
        .find(|e| e.session_id == session_id)
        .ok_or_else(|| DsvaultError::SessionNotFound(session_id.to_string()))?;
    let temp_path = entry.temp_plaintext_path.clone();
    secure_wipe_regular_file(&temp_path)?;
    entry.status = TempSessionStatus::ClosedCleanly;
    persist_ledger(ledger_dir, &ledger)
}

/// Sweep `Active` sessions whose pid is reported dead by `is_pid_alive`.
///
/// Regular temp files are zero-overwritten, synced, and removed (`wiped_paths`);
/// absent files are recorded in `already_missing_paths`. Successful entries
/// become `RecoveredWiped`. Symlink or I/O failures go to `errors` and leave
/// the entry `Active` for retry. A missing ledger yields an empty report.
pub fn recover_orphaned_temp_sessions_with<F: FnMut(u32) -> bool>(
    ledger_dir: &Path,
    mut is_pid_alive: F,
) -> Result<RecoverySweepReport, DsvaultError> {
    let Some(mut ledger) = load_ledger(ledger_dir)? else {
        return Ok(RecoverySweepReport::default());
    };
    let mut report = RecoverySweepReport::default();
    for entry in &mut ledger.sessions {
        if entry.status != TempSessionStatus::Active {
            continue;
        }
        if is_pid_alive(entry.pid) {
            report.skipped_live_sessions += 1;
            continue;
        }
        match secure_wipe_regular_file(&entry.temp_plaintext_path) {
            Ok(true) => {
                report.wiped_paths.push(entry.temp_plaintext_path.clone());
                entry.status = TempSessionStatus::RecoveredWiped;
                remove_empty_edit_session_parent(&entry.temp_plaintext_path);
            }
            Ok(false) => {
                report
                    .already_missing_paths
                    .push(entry.temp_plaintext_path.clone());
                entry.status = TempSessionStatus::RecoveredWiped;
                remove_empty_edit_session_parent(&entry.temp_plaintext_path);
            }
            Err(err) => report.errors.push(redact_host_paths(&format!(
                "{}: {err}",
                entry.temp_plaintext_path.display()
            ))),
        }
    }
    persist_ledger(ledger_dir, &ledger)?;
    Ok(report)
}

/// Convenience sweep treating only the current process pid as alive; any
/// session from another (including dead) pid is treated as orphaned.
pub fn recover_orphaned_temp_sessions(
    ledger_dir: &Path,
) -> Result<RecoverySweepReport, DsvaultError> {
    recover_orphaned_temp_sessions_with(ledger_dir, |pid| pid == std::process::id())
}

fn remove_empty_edit_session_parent(plaintext_path: &Path) {
    let Some(parent) = plaintext_path.parent() else {
        return;
    };
    let is_edit_session_parent = parent
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("ds_edit_"));
    if !is_edit_session_parent {
        return;
    }
    let is_real_dir = matches!(symlink_meta(parent), Ok(Some(meta)) if !is_reparse_point_meta(&meta) && meta.is_dir());
    if !is_real_dir {
        return;
    }
    let _ = fs::remove_dir(parent);
}

/// Returns `true` when `file_name` is an Office or LibreOffice owner lock file.
///
/// Word, Excel, and PowerPoint create `~$`-prefixed lock files (often with a
/// truncated copy of the target stem, such as `~$doc.docx` or `~$cument.docx`),
/// while LibreOffice creates `.~lock.<target>#`. Any non-empty `~$...` name is
/// treated as an Office lock because the private per-session directory contains
/// only the extracted document; `.~lock.<name>#` is matched against
/// `target_file_name` when one is supplied.
pub fn is_office_lock_file_name(file_name: &str, target_file_name: &str) -> bool {
    if file_name.starts_with("~$") && file_name.len() > 2 {
        return true;
    }
    let Some(inner) = file_name
        .strip_prefix(".~lock.")
        .and_then(|rest| rest.strip_suffix('#'))
    else {
        return false;
    };
    !inner.is_empty() && (target_file_name.is_empty() || inner == target_file_name)
}

/// A live encrypted edit session backed by a temporary plaintext extraction.
///
/// The decrypted file lives only inside a private per-session directory and is
/// registered in the crash-recovery ledger. Dropping the session without
/// calling [`finalize_encrypted_edit_session`] intentionally leaves the ledger
/// entry `Active` so [`recover_orphaned_temp_sessions`] can wipe it after a
/// crash. The passphrase is zeroized on drop and redacted from [`fmt::Debug`].
pub struct EncryptedEditSession {
    /// Session identifier recorded in the temporary-session ledger.
    pub session_id: String,
    /// Path of the source `.dsvault` container that will receive the re-seal.
    pub vault_path: PathBuf,
    /// Private per-session directory holding the plaintext and editor artifacts.
    pub session_dir: PathBuf,
    /// Path of the decrypted temporary plaintext file.
    pub plaintext_path: PathBuf,
    /// Directory holding the crash-recovery session ledger.
    pub ledger_dir: PathBuf,
    /// Authenticated header metadata of the container when the session opened.
    pub header: DsvaultHeaderInfo,
    /// Crypto configuration applied when the edited plaintext is re-sealed.
    pub config: DsvaultCryptoConfig,
    /// SHA-256 hex digest of the plaintext at session start.
    pub initial_digest: String,
    passphrase: Zeroizing<String>,
}

impl fmt::Debug for EncryptedEditSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedEditSession")
            .field("session_id", &self.session_id)
            .field("vault_path", &self.vault_path)
            .field("session_dir", &self.session_dir)
            .field("plaintext_path", &self.plaintext_path)
            .field("ledger_dir", &self.ledger_dir)
            .field("header", &self.header)
            .field("config", &self.config)
            .field("initial_digest", &self.initial_digest)
            .field("passphrase", &"[REDACTED]")
            .finish()
    }
}

/// Outcome of finalizing an encrypted edit session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditSessionCommitReport {
    /// Whether the `.dsvault` container was atomically re-sealed.
    pub reencrypted: bool,
    /// SHA-256 hex digest of the committed plaintext content.
    pub updated_digest: String,
    /// Committed plaintext length in bytes.
    pub bytes_len: u64,
}

/// Summary of one lock-file and save monitor run for an edit session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditMonitorSummary {
    /// Whether an Office/LibreOffice lock file was ever observed.
    pub saw_office_lock: bool,
    /// Whether every observed lock file was released before the monitor ended.
    pub lock_released: bool,
    /// Number of distinct content digest changes observed on the plaintext.
    pub save_events: usize,
    /// Whether the final observed plaintext digest differs from session start.
    pub content_changed: bool,
}

fn sanitize_session_file_name(original_name: &str) -> String {
    let base = Path::new(original_name)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("document");
    let (stem, ext) = match base.rsplit_once('.') {
        Some((stem, ext))
            if !stem.is_empty()
                && !ext.is_empty()
                && ext.len() <= 16
                && ext.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            (stem, Some(ext))
        }
        _ => (base, None),
    };
    let stem = sanitize_component(stem, "document");
    match ext {
        Some(ext) => format!("{stem}.{ext}"),
        None => stem,
    }
}

fn file_sha256_hex(
    path: &Path,
) -> Result<Option<(String, u64, Option<std::time::SystemTime>)>, DsvaultError> {
    let Some(meta) = symlink_meta(path)? else {
        return Ok(None);
    };
    if !meta.is_file() {
        return Err(DsvaultError::IoError(redact_host_paths(&format!(
            "not a regular file: {}",
            path.display()
        ))));
    }
    let modified = meta.modified().ok();
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error("open plaintext for digest", e)),
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total
                    .checked_add(n as u64)
                    .ok_or_else(|| DsvaultError::IoError("plaintext size overflow".into()))?;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_error("read plaintext for digest", e)),
        }
    }
    let digest = hasher.finalize();
    Ok(Some((hex_encode(digest.as_slice()), total, modified)))
}

fn session_has_office_lock(
    session_dir: &Path,
    target_file_name: &str,
) -> Result<bool, DsvaultError> {
    match symlink_meta(session_dir)? {
        None => return Ok(false),
        Some(meta) if !meta.is_dir() => {
            return Err(DsvaultError::IoError(redact_host_paths(&format!(
                "not a directory: {}",
                session_dir.display()
            ))))
        }
        Some(_) => {}
    }
    let entries = fs::read_dir(session_dir).map_err(|e| io_error("read session directory", e))?;
    for entry in entries {
        let entry = entry.map_err(|e| io_error("read session directory entry", e))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if is_office_lock_file_name(name, target_file_name) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn wipe_session_directory(session_dir: &Path) -> Result<(), DsvaultError> {
    match symlink_meta(session_dir)? {
        None => return Ok(()),
        Some(meta) if !meta.is_dir() => {
            return Err(DsvaultError::IoError(redact_host_paths(&format!(
                "not a directory: {}",
                session_dir.display()
            ))))
        }
        Some(_) => {}
    }
    let mut errors: Vec<String> = Vec::new();
    let entries = match fs::read_dir(session_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_error("read session directory", e)),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                errors.push(redact_host_paths(&format!(
                    "{}: {e}",
                    session_dir.display()
                )));
                continue;
            }
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                errors.push(redact_host_paths(&format!("{}: {e}", path.display())));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            errors.push(redact_host_paths(&format!(
                "{}: refusing symbolic link in session directory",
                path.display()
            )));
        } else if meta.is_dir() {
            if let Err(e) = wipe_session_directory(&path) {
                errors.push(redact_host_paths(&e.to_string()));
            }
        } else if meta.is_file() {
            if let Err(e) = secure_wipe_regular_file(&path) {
                errors.push(redact_host_paths(&e.to_string()));
            }
        } else if let Err(e) = fs::remove_file(&path) {
            errors.push(redact_host_paths(&format!(
                "remove special entry {}: {e}",
                path.display()
            )));
        }
    }
    if errors.is_empty() {
        fs::remove_dir(session_dir).map_err(|e| io_error("remove session directory", e))?;
        Ok(())
    } else {
        Err(DsvaultError::IoError(redact_host_paths(&format!(
            "failed to wipe edit session directory {}: {}",
            session_dir.display(),
            errors.join("; ")
        ))))
    }
}

/// Open an encrypted edit session by decrypting `src_dsvault` into a private
/// per-session directory under `temp_root`.
///
/// The extracted file keeps its sanitized original name (including extension)
/// so Office applications create authentic `~$` lock files beside it. The
/// session directory is created `0700` on Unix, the plaintext file is restricted
/// to the owner, and an `Active` ledger entry is persisted before decryption so
/// a crash can be recovered with [`recover_orphaned_temp_sessions`]. Symbolic
/// links at `src_dsvault`, `temp_root`, or `ledger_dir` are refused.
pub fn begin_encrypted_edit_session(
    src_dsvault: &Path,
    temp_root: &Path,
    ledger_dir: &Path,
    passphrase: &str,
    config: DsvaultCryptoConfig,
) -> Result<EncryptedEditSession, DsvaultError> {
    config.validate()?;
    ensure_regular_file(src_dsvault)?;
    ensure_dir(temp_root)?;
    ensure_dir(ledger_dir)?;
    let _ = recover_orphaned_temp_sessions_with(ledger_dir, is_process_pid_alive)?;
    let mut ledger = load_ledger(ledger_dir)?.unwrap_or_default();
    let header = inspect_header_authenticated(src_dsvault, passphrase)?;
    let plaintext_name = sanitize_session_file_name(&header.original_name);
    let pid = std::process::id();
    let mut chosen = None;
    for _ in 0..10_000u32 {
        let seq = EDIT_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let session_id = format!("ds_edit_{pid}_{seq}");
        let session_dir = temp_root.join(&session_id);
        if symlink_meta(&session_dir)?.is_some() {
            continue;
        }
        let plaintext_path = session_dir.join(&plaintext_name);
        if ledger
            .sessions
            .iter()
            .any(|e| e.session_id == session_id || e.temp_plaintext_path == plaintext_path)
        {
            continue;
        }
        chosen = Some((session_id, session_dir, plaintext_path));
        break;
    }
    let (session_id, session_dir, plaintext_path) = chosen.ok_or_else(|| {
        DsvaultError::IoError("could not allocate a unique edit session directory".into())
    })?;
    if let Err(e) = fs::create_dir(&session_dir) {
        return Err(io_error("create edit session directory", e));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&session_dir, fs::Permissions::from_mode(0o700)) {
            let _ = fs::remove_dir(&session_dir);
            return Err(io_error("restrict edit session directory permissions", e));
        }
    }
    let now_epoch_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let entry = TempSessionEntry {
        session_id: session_id.clone(),
        pid,
        created_epoch_secs: now_epoch_secs,
        vault_path: src_dsvault.to_path_buf(),
        temp_plaintext_path: plaintext_path.clone(),
        status: TempSessionStatus::Active,
    };
    ledger.sessions.push(entry);
    if let Err(e) = persist_ledger(ledger_dir, &ledger) {
        let _ = fs::remove_dir(&session_dir);
        return Err(e);
    }
    let info = match open_file(src_dsvault, &plaintext_path, passphrase) {
        Ok(info) => info,
        Err(open_err) => {
            let _ = fs::remove_dir_all(&session_dir);
            ledger.sessions.retain(|e| {
                !(e.session_id == session_id && e.temp_plaintext_path == plaintext_path)
            });
            return match persist_ledger(ledger_dir, &ledger) {
                Ok(()) => Err(open_err),
                Err(rb) => Err(DsvaultError::IoError(format!(
                    "decrypt failed ({open_err}); ledger rollback failed ({rb})"
                ))),
            };
        }
    };
    let initial_digest = info.plaintext_sha256_hex.clone();
    Ok(EncryptedEditSession {
        session_id,
        vault_path: src_dsvault.to_path_buf(),
        session_dir,
        plaintext_path,
        ledger_dir: ledger_dir.to_path_buf(),
        header: info,
        config,
        initial_digest,
        passphrase: Zeroizing::new(passphrase.to_owned()),
    })
}

/// Finalize an encrypted edit session by re-sealing changed plaintext and
/// wiping all temporary artifacts.
///
/// If the temporary plaintext digest differs from the session's initial digest,
/// or `reencrypt` is `true`, the plaintext is atomically sealed back to the
/// session's `.dsvault` path with [`seal_file`]. Regardless of whether the
/// container changed, every regular file in the session directory is
/// zero-overwritten and removed, the directory is removed, and the ledger entry
/// is marked `ClosedCleanly`. If sealing fails the temporary plaintext is still
/// wiped and the ledger entry is closed cleanly before the seal error is
/// returned.
pub fn finalize_encrypted_edit_session(
    session: EncryptedEditSession,
    reencrypt: bool,
) -> Result<EditSessionCommitReport, DsvaultError> {
    let commit_result = match file_sha256_hex(&session.plaintext_path) {
        Err(err) => Err(err),
        Ok(current) => {
            let modified = match &current {
                Some((digest, _, _)) => digest != &session.initial_digest,
                None => false,
            };
            let should_seal = reencrypt || modified;
            if should_seal {
                match &current {
                    Some((_, _, _)) => match seal_file(
                        &session.plaintext_path,
                        &session.vault_path,
                        session.passphrase.as_str(),
                        session.config,
                    ) {
                        Ok(sealed) => Ok(EditSessionCommitReport {
                            reencrypted: true,
                            updated_digest: sealed.plaintext_sha256_hex,
                            bytes_len: sealed.plaintext_len,
                        }),
                        Err(err) => Err(err),
                    },
                    None => Err(DsvaultError::IoError(
                        "cannot re-encrypt: temporary plaintext file is missing".into(),
                    )),
                }
            } else {
                let (updated_digest, bytes_len) = match &current {
                    Some((digest, len, _)) => (digest.clone(), *len),
                    None => (session.initial_digest.clone(), session.header.plaintext_len),
                };
                Ok(EditSessionCommitReport {
                    reencrypted: false,
                    updated_digest,
                    bytes_len,
                })
            }
        }
    };
    let cleanup_result = wipe_session_directory(&session.session_dir);
    let close_result = if cleanup_result.is_ok() {
        close_temp_session_cleanly(&session.ledger_dir, &session.session_id)
    } else {
        Ok(())
    };
    match commit_result {
        Ok(report) => {
            cleanup_result?;
            close_result?;
            Ok(report)
        }
        Err(commit_err) => match (cleanup_result, close_result) {
            (Err(cleanup_err), _) => Err(DsvaultError::IoError(format!(
                "re-encrypt failed ({commit_err}); session cleanup failed ({cleanup_err})"
            ))),
            (Ok(()), Err(close_err)) => Err(DsvaultError::IoError(format!(
                "re-encrypt failed ({commit_err}); ledger close failed ({close_err})"
            ))),
            (Ok(()), Ok(())) => Err(commit_err),
        },
    }
}

/// Monitor an edit session until the editor's lock file is released and the
/// content is stable, an optional timeout elapses, or `should_stop` returns
/// `true`.
///
/// Watches `session.session_dir` for Office `~$...` and LibreOffice
/// `.~lock.<name>#` lock files (see [`is_office_lock_file_name`]) and hashes
/// `session.plaintext_path` on each poll. When a lock was observed and every
/// lock file disappears, the monitor waits `idle_grace` of stable content
/// before returning; a briefly missing plaintext (Office atomic rename-save) is
/// tolerated while waiting. `should_stop` is polled every cycle (for example a
/// child editor process exit) and ends monitoring after one final probe.
/// Exceeding `max_wait` returns an [`DsvaultError::IoError`] timeout error; the
/// caller must still invoke [`finalize_encrypted_edit_session`] so temporary
/// plaintext is wiped.
pub fn monitor_edit_session_until_closed<F: FnMut() -> bool>(
    session: &EncryptedEditSession,
    poll_interval: Duration,
    idle_grace: Duration,
    max_wait: Option<Duration>,
    mut should_stop: F,
) -> Result<EditMonitorSummary, DsvaultError> {
    let target_name = session
        .plaintext_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let started = Instant::now();
    let mut saw_office_lock = false;
    let mut lock_released = false;
    let mut save_events = 0usize;
    let mut last_digest = session.initial_digest.clone();
    let mut last_size: Option<u64> = None;
    let mut last_modified: Option<std::time::SystemTime> = None;
    let mut quiet_since: Option<Instant> = None;
    let mut current_has_lock;
    loop {
        let stop_requested = should_stop();
        if let Some(limit) = max_wait.filter(|limit| started.elapsed() >= *limit) {
            return Err(DsvaultError::IoError(format!(
                "edit session monitor timed out after {} ms",
                limit.as_millis()
            )));
        }
        current_has_lock = session_has_office_lock(&session.session_dir, &target_name)?;
        if current_has_lock {
            saw_office_lock = true;
            lock_released = false;
            quiet_since = None;
        } else if saw_office_lock {
            lock_released = true;
        }
        let probe = file_sha256_hex(&session.plaintext_path)?;
        let (file_present, digest_changed) = match probe {
            Some((digest, len, modified)) => {
                let content_changed = digest != last_digest;
                let meta_changed =
                    last_size.is_some() && (last_size != Some(len) || last_modified != modified);
                last_digest = digest;
                last_size = Some(len);
                last_modified = modified;
                if content_changed || meta_changed {
                    save_events += 1;
                    (true, true)
                } else {
                    (true, false)
                }
            }
            None => (false, false),
        };
        let mut ready = false;
        if current_has_lock || !saw_office_lock || !file_present {
            quiet_since = None;
        } else if digest_changed || quiet_since.is_none() {
            quiet_since = Some(Instant::now());
        } else if quiet_since.is_some_and(|since| since.elapsed() >= idle_grace) {
            ready = true;
        }
        if stop_requested || ready {
            break;
        }
        std::thread::sleep(poll_interval);
    }
    Ok(EditMonitorSummary {
        saw_office_lock,
        lock_released: saw_office_lock && lock_released && !current_has_lock,
        save_events,
        content_changed: last_digest != session.initial_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "dsvault-{tag}-{}-{nanos}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn config_bounds_are_enforced() {
        assert!(DsvaultCryptoConfig::default().validate().is_ok());
        assert!(DsvaultCryptoConfig::fast_for_tests().validate().is_ok());
        let bad = DsvaultCryptoConfig {
            chunk_size: 512,
            ..DsvaultCryptoConfig::fast_for_tests()
        };
        assert!(matches!(
            seal_bytes_to_vec("x", b"x", "p", bad),
            Err(DsvaultError::InvalidConfig(_))
        ));
        let bad = DsvaultCryptoConfig {
            m_cost_kib: 7,
            ..DsvaultCryptoConfig::fast_for_tests()
        };
        assert!(matches!(
            bad.validate(),
            Err(DsvaultError::InvalidConfig(_))
        ));
    }

    #[test]
    fn multi_chunk_file_roundtrip_and_inspect() {
        let root = temp_root("multi");
        let (src, vault, dst) = (
            root.join("sample.bin"),
            root.join("sample.bin.dsvault"),
            root.join("sample.out"),
        );
        let plain: Vec<u8> = (0..6000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&src, &plain).unwrap();
        let config = DsvaultCryptoConfig {
            chunk_size: 1024,
            ..DsvaultCryptoConfig::fast_for_tests()
        };
        let info = seal_file(&src, &vault, "pw", config).unwrap();
        assert_eq!(
            (
                info.original_name.as_str(),
                info.plaintext_len,
                info.chunk_size,
                info.chunk_count
            ),
            ("sample.bin", 6000, 1024, 6)
        );
        assert!(is_sha256_hex(&info.plaintext_sha256_hex));
        assert_eq!(inspect_header_authenticated(&vault, "pw").unwrap(), info);
        assert_eq!(open_file(&vault, &dst, "pw").unwrap(), info);
        assert_eq!(fs::read(&dst).unwrap(), plain);
        assert!(!root.join("sample.out.dsvault.open.tmp").exists());
        assert!(!root.join("sample.bin.dsvault.dsvault.tmp").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn random_token_and_owner_permissions_helpers() {
        let first = generate_random_token_hex();
        let second = generate_random_token_hex();
        assert_eq!(first.len(), 64);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "token must be lowercase hex: {first}"
        );
        assert_ne!(first, second);

        let root = temp_root("perm");
        let file = root.join("receipt.json");
        fs::write(&file, b"{}").unwrap();
        restrict_owner_only_permissions(&file).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let link = root.join("link.json");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(restrict_owner_only_permissions(&link).is_err());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_file_roundtrip() {
        let root = temp_root("empty");
        let (src, vault, dst) = (
            root.join("empty.dat"),
            root.join("empty.dsvault"),
            root.join("empty.out"),
        );
        fs::write(&src, b"").unwrap();
        let info = seal_file(&src, &vault, "pw", DsvaultCryptoConfig::fast_for_tests()).unwrap();
        assert_eq!((info.plaintext_len, info.chunk_count), (0, 0));
        assert_eq!(
            info.plaintext_sha256_hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(open_file(&vault, &dst, "pw").unwrap(), info);
        assert!(fs::read(&dst).unwrap().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bytes_roundtrip_and_tamper_rejection_leaves_no_output() {
        let root = temp_root("tamper");
        let plain: Vec<u8> = (0..6000u32).map(|i| (i % 241) as u8).collect();
        let config = DsvaultCryptoConfig {
            chunk_size: 1024,
            ..DsvaultCryptoConfig::fast_for_tests()
        };
        let base = seal_bytes_to_vec("doc.bin", &plain, "secret", config).unwrap();
        let mut out = Vec::new();
        let mut cursor = Cursor::new(base.as_slice());
        let info = open_reader_to_writer(&mut cursor, &mut out, "secret").unwrap();
        assert_eq!(
            (
                out.as_slice(),
                info.chunk_count,
                info.original_name.as_str()
            ),
            (plain.as_slice(), 6, "doc.bin")
        );

        let check = |name: &str, bytes: &[u8], pass: &str| -> DsvaultError {
            let (vault, dst, tmp) = (
                root.join(format!("{name}.dsvault")),
                root.join(format!("{name}.out")),
                root.join(format!("{name}.out.dsvault.open.tmp")),
            );
            fs::write(&vault, bytes).unwrap();
            let err = open_file(&vault, &dst, pass).unwrap_err();
            assert!(!dst.exists(), "{name}: destination must not exist");
            assert!(!tmp.exists(), "{name}: temp must be cleaned");
            err
        };
        assert!(matches!(
            check("wrong-pass", &base, "wrong"),
            DsvaultError::AuthenticationFailed
        ));
        let mut b = base.clone();
        b[26] ^= 1;
        assert!(matches!(
            check("prelude", &b, "secret"),
            DsvaultError::AuthenticationFailed
        ));
        let meta_ct_len = u32::from_le_bytes(base[66..70].try_into().unwrap()) as usize;
        let mut b = base.clone();
        b[70] ^= 1;
        assert!(matches!(
            check("metadata", &b, "secret"),
            DsvaultError::AuthenticationFailed
        ));
        let mut b = base.clone();
        b[70 + meta_ct_len + 4] ^= 1;
        assert!(matches!(
            check("chunk", &b, "secret"),
            DsvaultError::AuthenticationFailed
        ));
        assert!(matches!(
            check("truncated", &base[..base.len() - 3], "secret"),
            DsvaultError::InvalidFormat(_)
        ));
        let mut b = base.clone();
        b.push(0);
        assert!(matches!(
            check("trailing", &b, "secret"),
            DsvaultError::InvalidFormat(_)
        ));
        assert!(matches!(
            inspect_header_authenticated(&root.join("wrong-pass.dsvault"), "bad"),
            Err(DsvaultError::AuthenticationFailed)
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ledger_open_crash_recovery_and_clean_close() {
        let root = temp_root("ledger");
        let (temp_dir, ledger_dir, src, vault) = (
            root.join("temp"),
            root.join("state"),
            root.join("doc.txt"),
            root.join("doc.dsvault"),
        );
        fs::write(&src, b"top secret body").unwrap();
        seal_file(&src, &vault, "pw", DsvaultCryptoConfig::fast_for_tests()).unwrap();

        let entry = open_to_temp_session(
            &vault,
            &temp_dir,
            &ledger_dir,
            "pw",
            "session-A",
            424242,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(
            (entry.status, entry.pid),
            (TempSessionStatus::Active, 424242)
        );
        assert_eq!(
            fs::read(&entry.temp_plaintext_path).unwrap(),
            b"top secret body"
        );
        let live = recover_orphaned_temp_sessions_with(&ledger_dir, |pid| pid == 424242).unwrap();
        assert_eq!((live.skipped_live_sessions, live.wiped_paths.len()), (1, 0));
        assert!(entry.temp_plaintext_path.exists());

        let report = recover_orphaned_temp_sessions_with(&ledger_dir, |_| false).unwrap();
        assert_eq!(report.wiped_paths, vec![entry.temp_plaintext_path.clone()]);
        assert!(report.already_missing_paths.is_empty() && report.errors.is_empty());
        assert!(!entry.temp_plaintext_path.exists());
        assert_eq!(
            load_ledger(&ledger_dir).unwrap().unwrap().sessions[0].status,
            TempSessionStatus::RecoveredWiped
        );

        let err = open_to_temp_session(
            &vault,
            &temp_dir,
            &ledger_dir,
            "wrong",
            "session-bad",
            7,
            10,
        )
        .unwrap_err();
        assert!(matches!(err, DsvaultError::AuthenticationFailed));
        assert!(load_ledger(&ledger_dir)
            .unwrap()
            .unwrap()
            .sessions
            .iter()
            .all(|e| e.session_id != "session-bad"));

        let closed =
            open_to_temp_session(&vault, &temp_dir, &ledger_dir, "pw", "session-close", 8, 11)
                .unwrap();
        close_temp_session_cleanly(&ledger_dir, "session-close").unwrap();
        assert!(!closed.temp_plaintext_path.exists());
        let ledger = load_ledger(&ledger_dir).unwrap().unwrap();
        assert_eq!(
            ledger
                .sessions
                .iter()
                .find(|e| e.session_id == "session-close")
                .unwrap()
                .status,
            TempSessionStatus::ClosedCleanly
        );

        let gone =
            open_to_temp_session(&vault, &temp_dir, &ledger_dir, "pw", "session-gone", 9, 12)
                .unwrap();
        fs::remove_file(&gone.temp_plaintext_path).unwrap();
        let report = recover_orphaned_temp_sessions_with(&ledger_dir, |_| false).unwrap();
        assert_eq!(
            report.already_missing_paths,
            vec![gone.temp_plaintext_path.clone()]
        );
        assert!(report.wiped_paths.is_empty());
        assert_eq!(
            recover_orphaned_temp_sessions(&root.join("no-ledger")).unwrap(),
            RecoverySweepReport::default()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn malicious_argon2_header_costs_rejected_before_allocation() {
        let base = seal_bytes_to_vec(
            "x.txt",
            b"hello",
            "pw",
            DsvaultCryptoConfig::fast_for_tests(),
        )
        .unwrap();
        let root = temp_root("kdf-bounds");
        let attempt = |name: &str, offset: usize| {
            let mut bytes = base.clone();
            bytes[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            let vault = root.join(format!("{name}.dsvault"));
            let dst = root.join(format!("{name}.out"));
            fs::write(&vault, &bytes).unwrap();
            let err = open_file(&vault, &dst, "pw").unwrap_err();
            assert!(
                matches!(err, DsvaultError::InvalidConfig(_)),
                "{name}: expected InvalidConfig, got {err:?}"
            );
            assert!(!dst.exists(), "{name}: destination must not be created");
            let err = inspect_header_authenticated(&vault, "pw").unwrap_err();
            assert!(
                matches!(err, DsvaultError::InvalidConfig(_)),
                "{name} inspect: expected InvalidConfig, got {err:?}"
            );
        };
        attempt("m-cost", 10);
        attempt("t-cost", 14);
        attempt("p-cost", 18);
        assert!(matches!(
            DsvaultCryptoConfig {
                m_cost_kib: MAX_ARGON2_M_COST_KIB + 1,
                ..DsvaultCryptoConfig::fast_for_tests()
            }
            .validate(),
            Err(DsvaultError::InvalidConfig(_))
        ));
        assert!(matches!(
            DsvaultCryptoConfig {
                t_cost: MAX_ARGON2_T_COST + 1,
                ..DsvaultCryptoConfig::fast_for_tests()
            }
            .validate(),
            Err(DsvaultError::InvalidConfig(_))
        ));
        assert!(matches!(
            DsvaultCryptoConfig {
                p_cost: MAX_ARGON2_P_COST + 1,
                ..DsvaultCryptoConfig::fast_for_tests()
            }
            .validate(),
            Err(DsvaultError::InvalidConfig(_))
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_file_restricts_permissions_and_refuses_symlinks() {
        let root = temp_root("open-perm");
        let src = root.join("secret.txt");
        let vault = root.join("secret.txt.dsvault");
        let dst = root.join("opened.txt");
        fs::write(&src, b"owner only").unwrap();
        seal_file(&src, &vault, "pw", DsvaultCryptoConfig::fast_for_tests()).unwrap();
        open_file(&vault, &dst, "pw").unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"owner only");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&vault).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let vault_link = root.join("linked.dsvault");
            std::os::unix::fs::symlink(&vault, &vault_link).unwrap();
            let err = open_file(&vault_link, &root.join("linked.out"), "pw").unwrap_err();
            assert_eq!(err, DsvaultError::SymlinkRefused(vault_link));
            let real_dst = root.join("real.out");
            fs::write(&real_dst, b"old").unwrap();
            let dst_link = root.join("link.out");
            std::os::unix::fs::symlink(&real_dst, &dst_link).unwrap();
            let err = open_file(&vault, &dst_link, "pw").unwrap_err();
            assert_eq!(err, DsvaultError::SymlinkRefused(dst_link));
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn office_lock_file_name_detection() {
        assert!(is_office_lock_file_name("~$doc.docx", "doc.docx"));
        assert!(is_office_lock_file_name("~$o.docx", "doc.docx"));
        assert!(is_office_lock_file_name(".~lock.doc.docx#", "doc.docx"));
        assert!(!is_office_lock_file_name("~$", "doc.docx"));
        assert!(!is_office_lock_file_name(".~lock.doc.docx", "doc.docx"));
        assert!(!is_office_lock_file_name(".~lock.other.docx#", "doc.docx"));
        assert!(!is_office_lock_file_name("doc.docx", "doc.docx"));
    }

    #[test]
    fn encrypted_edit_session_monitor_reencrypts_and_wipes() {
        let root = temp_root("edit-session");
        let temp_dir = root.join("edit-temp");
        let ledger_dir = root.join("edit-ledger");
        let src = root.join("doc.docx");
        let vault = root.join("doc.docx.dsvault");
        let out = root.join("doc.docx.reopened");
        let original = b"version one of the document\n".to_vec();
        let edited = b"version TWO of the edited document with changed bytes\n".to_vec();
        fs::write(&src, &original).unwrap();
        let config = DsvaultCryptoConfig::fast_for_tests();
        seal_file(&src, &vault, "pw", config).unwrap();

        let session = begin_encrypted_edit_session(&vault, &temp_dir, &ledger_dir, "pw", config)
            .expect("begin edit session");
        assert_eq!(
            session
                .plaintext_path
                .file_name()
                .and_then(|name| name.to_str()),
            Some("doc.docx")
        );
        assert!(session.session_dir.starts_with(&temp_dir));
        assert_eq!(fs::read(&session.plaintext_path).unwrap(), original);
        assert_eq!(
            load_ledger(&ledger_dir).unwrap().unwrap().sessions[0].status,
            TempSessionStatus::Active
        );
        let debug = format!("{session:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("\"pw\""));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&session.plaintext_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&session.session_dir)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }

        let session_dir = session.session_dir.clone();
        let plaintext_path = session.plaintext_path.clone();
        let edited_for_thread = edited.clone();
        let thread_session_dir = session_dir.clone();
        let thread_plaintext_path = plaintext_path.clone();
        let writer = std::thread::spawn(move || {
            let lock = thread_session_dir.join("~$doc.docx");
            fs::write(&lock, b"lock").unwrap();
            std::thread::sleep(Duration::from_millis(30));
            let atomic_tmp = thread_session_dir.join("doc.docx.save.tmp");
            fs::write(&atomic_tmp, &edited_for_thread).unwrap();
            fs::rename(&atomic_tmp, &thread_plaintext_path).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            fs::remove_file(&lock).unwrap();
        });
        let summary = monitor_edit_session_until_closed(
            &session,
            Duration::from_millis(10),
            Duration::from_millis(30),
            Some(Duration::from_secs(5)),
            || false,
        )
        .expect("monitor edit session");
        writer.join().expect("simulated editor thread");
        assert!(summary.saw_office_lock);
        assert!(summary.lock_released);
        assert!(summary.save_events >= 1, "summary: {summary:?}");
        assert!(summary.content_changed);

        let report = finalize_encrypted_edit_session(session, false).expect("finalize session");
        assert!(report.reencrypted);
        assert_eq!(report.bytes_len, edited.len() as u64);
        assert!(!session_dir.exists());
        assert!(!plaintext_path.exists());
        assert_eq!(
            load_ledger(&ledger_dir).unwrap().unwrap().sessions[0].status,
            TempSessionStatus::ClosedCleanly
        );
        let remaining: Vec<_> = fs::read_dir(&temp_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert!(remaining.is_empty(), "temp root leftovers: {remaining:?}");

        let info = open_file(&vault, &out, "pw").expect("reopen re-encrypted vault");
        assert_eq!(fs::read(&out).unwrap(), edited);
        assert_eq!(info.plaintext_sha256_hex, report.updated_digest);
        assert_eq!(info.plaintext_len, report.bytes_len);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn finalize_without_changes_skips_reencrypt_and_wipes() {
        let root = temp_root("edit-unchanged");
        let temp_dir = root.join("temp");
        let ledger_dir = root.join("ledger");
        let src = root.join("note.txt");
        let vault = root.join("note.txt.dsvault");
        let out = root.join("note.out");
        fs::write(&src, b"unchanged body").unwrap();
        let config = DsvaultCryptoConfig::fast_for_tests();
        let sealed = seal_file(&src, &vault, "pw", config).unwrap();
        let session = begin_encrypted_edit_session(&vault, &temp_dir, &ledger_dir, "pw", config)
            .expect("begin session");
        let session_dir = session.session_dir.clone();
        let plaintext_path = session.plaintext_path.clone();
        let report = finalize_encrypted_edit_session(session, false).expect("finalize");
        assert!(!report.reencrypted);
        assert_eq!(report.updated_digest, sealed.plaintext_sha256_hex);
        assert_eq!(report.bytes_len, sealed.plaintext_len);
        assert!(!session_dir.exists());
        assert!(!plaintext_path.exists());
        let info = open_file(&vault, &out, "pw").expect("reopen untouched vault");
        assert_eq!(info, sealed);
        assert_eq!(fs::read(&out).unwrap(), b"unchanged body");
        let _ = fs::remove_dir_all(&root);
    }

    fn assert_no_stage_leftovers(dir: &Path) {
        let leftovers: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp") || name.ends_with(".bak"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "unexpected staged leftovers in {}: {leftovers:?}",
            dir.display()
        );
    }

    #[test]
    fn unique_stage_files_support_concurrent_seal_and_open() {
        let root = temp_root("concurrent-stage");
        let config = DsvaultCryptoConfig::fast_for_tests();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let payloads: Vec<Vec<u8>> = (0..4u8)
            .map(|i| {
                (0..5000usize)
                    .map(|j| (usize::from(i) + j % 251) as u8)
                    .collect()
            })
            .collect();
        for (index, payload) in payloads.iter().enumerate() {
            fs::write(root.join(format!("src-{index}.bin")), payload).unwrap();
        }
        let handles: Vec<_> = payloads
            .iter()
            .enumerate()
            .map(|(index, expected)| {
                let root = root.clone();
                let expected = expected.clone();
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let src = root.join(format!("src-{index}.bin"));
                    let vault = root.join(format!("vault-{index}.dsvault"));
                    let out = root.join(format!("out-{index}.bin"));
                    barrier.wait();
                    let sealed =
                        seal_file(&src, &vault, "pw", config).expect("concurrent seal succeeds");
                    assert_eq!(sealed.plaintext_len, expected.len() as u64);
                    let opened = open_file(&vault, &out, "pw").expect("concurrent open succeeds");
                    assert_eq!(opened.plaintext_len, expected.len() as u64);
                    let decrypted = fs::read(&out).expect("read decrypted output");
                    assert_eq!(decrypted, expected);
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("concurrent worker join");
        }
        assert_no_stage_leftovers(&root);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn overwrite_failure_preserves_existing_dsvault_and_leaves_no_tmp() {
        let root = temp_root("overwrite-failure");
        let src = root.join("source.bin");
        let vault = root.join("source.bin.dsvault");
        let config = DsvaultCryptoConfig::fast_for_tests();
        fs::write(&src, b"original payload").unwrap();
        seal_file(&src, &vault, "pw", config).expect("initial seal succeeds");
        let original_vault = fs::read(&vault).unwrap();

        let invalid = DsvaultCryptoConfig {
            chunk_size: 512,
            ..config
        };
        let err = seal_file(&src, &vault, "pw", invalid).unwrap_err();
        assert!(matches!(err, DsvaultError::InvalidConfig(_)));
        assert_eq!(fs::read(&vault).unwrap(), original_vault);
        assert_no_stage_leftovers(&root);

        let existing_out = root.join("existing.out");
        let existing_bytes = b"precious existing plaintext".to_vec();
        fs::write(&existing_out, &existing_bytes).unwrap();

        let tampered = root.join("tampered.dsvault");
        let mut tampered_bytes = original_vault.clone();
        let last_index = tampered_bytes.len() - 1;
        tampered_bytes[last_index] ^= 1;
        fs::write(&tampered, &tampered_bytes).unwrap();
        let err = open_file(&tampered, &existing_out, "pw").unwrap_err();
        assert!(matches!(err, DsvaultError::AuthenticationFailed));
        assert_eq!(fs::read(&existing_out).unwrap(), existing_bytes);

        let truncated = root.join("truncated.dsvault");
        let truncated_bytes = &original_vault[..original_vault.len() - 2];
        fs::write(&truncated, truncated_bytes).unwrap();
        let err = open_file(&truncated, &existing_out, "pw").unwrap_err();
        assert!(matches!(err, DsvaultError::InvalidFormat(_)));
        assert_eq!(fs::read(&existing_out).unwrap(), existing_bytes);
        assert_no_stage_leftovers(&root);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dsvault_error_display_redacts_host_home_path() {
        let Some(home) = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
        else {
            return;
        };
        let home_text = home.to_string_lossy().into_owned();
        if home_text.is_empty() {
            return;
        }
        let root = temp_root("redaction");
        let tag = std::process::id();

        let link_path = home
            .join(format!("dsvault-redaction-{tag}-link"))
            .join("secret.dsvault");
        let rendered = DsvaultError::SymlinkRefused(link_path).to_string();
        assert!(
            !rendered.contains(&home_text),
            "SymlinkRefused display leaked home path: {rendered}"
        );

        let missing = home
            .join(format!("dsvault-redaction-{tag}-missing"))
            .join("missing.dsvault");
        let dst = root.join("opened.out");
        let err = open_file(&missing, &dst, "pw").unwrap_err();
        assert!(matches!(err, DsvaultError::IoError(_)));
        let rendered = err.to_string();
        assert!(
            !rendered.contains(&home_text),
            "open_file display leaked home path: {rendered}"
        );
        if let DsvaultError::IoError(message) = &err {
            assert!(
                !message.contains(&home_text),
                "IoError payload leaked home path: {message}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sweep_orphaned_dsvault_stages_wipes_dead_open_tmp_and_keeps_live_pid() {
        let root = temp_root("sweep-stages");
        fs::create_dir_all(&root).unwrap();
        let dead_open = root.join(".doc.txt.999999.0.open.tmp");
        let dead_sealed = root.join(".doc.dsvault.999999.1.dsvault.tmp");
        let dead_bak = root.join(".doc.dsvault.999999.2.bak");
        let live_open = root.join(".doc.txt.4242.3.open.tmp");
        let live_bak = root.join(".doc.dsvault.4242.4.bak");
        let keep = root.join("keep.txt");
        fs::write(&dead_open, b"dead plaintext secret").unwrap();
        fs::write(&dead_sealed, b"dead sealed bytes").unwrap();
        fs::write(&dead_bak, b"dead backup bytes").unwrap();
        fs::write(&live_open, b"live plaintext").unwrap();
        fs::write(&live_bak, b"live backup").unwrap();
        fs::write(&keep, b"keep me").unwrap();

        let cleaned = sweep_orphaned_dsvault_stages_with(&root, |pid| pid == 4242).unwrap();
        assert_eq!(cleaned, 3);
        assert!(!dead_open.exists());
        assert!(!dead_sealed.exists());
        assert!(!dead_bak.exists());
        assert_eq!(fs::read(&live_open).unwrap(), b"live plaintext");
        assert_eq!(fs::read(&live_bak).unwrap(), b"live backup");
        assert_eq!(fs::read(&keep).unwrap(), b"keep me");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn finalize_or_rollback_backup_restores_original_on_post_check_failure() {
        let root = temp_root("rollback-backup");
        fs::create_dir_all(&root).unwrap();

        // (a) post-check failure with a backup restores the original bytes.
        let dst = root.join("a.dsvault");
        let bak = root.join(".a.dsvault.4242.0.bak");
        fs::write(&dst, b"new bytes").unwrap();
        fs::write(&bak, b"original bytes").unwrap();
        let err = finalize_or_rollback_backup(
            &dst,
            Some(bak.clone()),
            Err(DsvaultError::IoError("post-check failed".into())),
        )
        .unwrap_err();
        assert!(matches!(err, DsvaultError::IoError(_)));
        assert_eq!(fs::read(&dst).unwrap(), b"original bytes");
        assert!(!bak.exists());

        // (b) post-check success keeps the new bytes and removes the backup.
        let dst_ok = root.join("b.dsvault");
        let bak_ok = root.join(".b.dsvault.4242.1.bak");
        fs::write(&dst_ok, b"new bytes").unwrap();
        fs::write(&bak_ok, b"previous bytes").unwrap();
        finalize_or_rollback_backup(&dst_ok, Some(bak_ok.clone()), Ok(())).unwrap();
        assert_eq!(fs::read(&dst_ok).unwrap(), b"new bytes");
        assert!(!bak_ok.exists());

        // (c) post-check failure without a backup removes the uncommitted destination.
        let dst_none = root.join("c.dsvault");
        fs::write(&dst_none, b"uncommitted").unwrap();
        let err = finalize_or_rollback_backup(
            &dst_none,
            None,
            Err(DsvaultError::IoError("post-check failed".into())),
        )
        .unwrap_err();
        assert!(matches!(err, DsvaultError::IoError(_)));
        assert!(!dst_none.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn is_process_pid_alive_reports_self_and_rejects_zero() {
        assert!(is_process_pid_alive(std::process::id()));
        assert!(!is_process_pid_alive(0));
    }

    #[test]
    fn copy_file_to_new_restricted_backup_rejects_preplanted_hardlink_without_clobbering_victim() {
        let root = temp_root("backup-hardlink");
        fs::create_dir_all(&root).unwrap();
        let src = root.join("src.bin");
        let victim = root.join("victim.bin");
        let bak = root.join("backup.bin");
        let victim_bytes = b"victim original contents must survive";
        fs::write(&src, b"fresh backup source bytes").unwrap();
        fs::write(&victim, victim_bytes).unwrap();
        fs::hard_link(&victim, &bak).unwrap();

        let err = copy_file_to_new_restricted_backup(&src, &bak).unwrap_err();
        assert!(matches!(err, DsvaultError::IoError(_)));
        assert_eq!(fs::read(&victim).unwrap(), victim_bytes);
        assert_eq!(fs::read(&bak).unwrap(), victim_bytes);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sweep_orphaned_dsvault_stages_continues_past_unremovable_entry() {
        let root = temp_root("sweep-unremovable");
        fs::create_dir_all(&root).unwrap();
        let earlier = root.join(".aaa.txt.999999.0.open.tmp");
        let later = root.join(".zzz.txt.999999.1.open.tmp");
        fs::write(&earlier, b"stuck plaintext").unwrap();
        fs::write(&later, b"later plaintext").unwrap();
        let mut perms = fs::metadata(&earlier).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&earlier, perms).unwrap();

        let (cleaned, errors) = sweep_orphaned_dsvault_stages_detailed(&root, |_| false).unwrap();
        assert_eq!(cleaned, 1);
        assert_eq!(errors.len(), 1);
        assert!(!later.exists());
        assert!(earlier.exists());

        let second = root.join(".yyy.txt.999999.2.open.tmp");
        fs::write(&second, b"second plaintext").unwrap();
        let err = sweep_orphaned_dsvault_stages_with(&root, |_| false).unwrap_err();
        assert!(matches!(err, DsvaultError::IoError(_)));
        assert!(!second.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&earlier, fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(not(unix))]
        {
            #[allow(clippy::permissions_set_readonly_false)]
            {
                let mut perms = fs::metadata(&earlier).unwrap().permissions();
                perms.set_readonly(false);
                fs::set_permissions(&earlier, perms).unwrap();
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn begin_encrypted_edit_session_wipes_dead_pid_orphan_and_marks_recovered_wiped() {
        let root = temp_root("begin-edit-recover");
        let temp_dir = root.join("temp");
        let ledger_dir = root.join("ledger");
        let src = root.join("secret.txt");
        let vault = root.join("secret.txt.dsvault");
        fs::write(&src, b"top secret plaintext").unwrap();
        let config = DsvaultCryptoConfig::fast_for_tests();
        let _sealed = seal_file(&src, &vault, "pw", config).unwrap();

        let dead_pid = [999_999u32, 999_998, 999_997, 999_996]
            .into_iter()
            .find(|&pid| !is_process_pid_alive(pid))
            .expect("find non-running dead pid");
        assert!(!is_process_pid_alive(dead_pid));

        let orphan_dir = temp_dir.join(format!("ds_edit_{dead_pid}_0"));
        fs::create_dir_all(&orphan_dir).unwrap();
        let orphan_plaintext = orphan_dir.join("secret.txt");
        fs::write(&orphan_plaintext, b"orphan secret bytes").unwrap();

        let mut ledger = SessionLedger::default();
        ledger.sessions.push(TempSessionEntry {
            session_id: format!("ds_edit_{dead_pid}_0"),
            pid: dead_pid,
            created_epoch_secs: 1_700_000_000,
            vault_path: vault.clone(),
            temp_plaintext_path: orphan_plaintext.clone(),
            status: TempSessionStatus::Active,
        });
        persist_ledger(&ledger_dir, &ledger).unwrap();

        let session = begin_encrypted_edit_session(&vault, &temp_dir, &ledger_dir, "pw", config)
            .expect("begin edit session");

        assert!(!orphan_plaintext.exists());
        assert!(!orphan_dir.exists());

        let stored = load_ledger(&ledger_dir).unwrap().unwrap();
        let dead_entry = stored
            .sessions
            .iter()
            .find(|entry| entry.session_id == format!("ds_edit_{dead_pid}_0"))
            .expect("dead pid entry present");
        assert_eq!(dead_entry.status, TempSessionStatus::RecoveredWiped);
        let new_entry = stored
            .sessions
            .iter()
            .find(|entry| entry.session_id == session.session_id)
            .expect("new session entry present");
        assert_eq!(new_entry.status, TempSessionStatus::Active);

        assert_no_stage_leftovers(&ledger_dir);

        finalize_encrypted_edit_session(session, false).expect("finalize session");
        assert_no_stage_leftovers(&ledger_dir);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn seal_and_open_tolerate_locked_non_plaintext_orphan_but_reject_locked_open_tmp() {
        let root = temp_root("seal-open-orphan-classification");
        fs::create_dir_all(&root).unwrap();
        let src = root.join("doc.txt");
        let vault = root.join("doc.txt.dsvault");
        let opened = root.join("opened.txt");
        fs::write(&src, b"classified orphan test plaintext").unwrap();
        let config = DsvaultCryptoConfig::fast_for_tests();

        let dead_pid = [999_999u32, 999_998, 999_997, 999_996]
            .into_iter()
            .find(|&pid| !is_process_pid_alive(pid))
            .expect("find non-running dead pid");
        assert!(!is_process_pid_alive(dead_pid));

        let orphan_tmp = root.join(format!(".doc.txt.{dead_pid}.8.dsvault.tmp"));
        let orphan_bak = root.join(format!(".doc.txt.{dead_pid}.8.bak"));
        fs::write(&orphan_tmp, b"sealed temp bytes").unwrap();
        fs::write(&orphan_bak, b"backup bytes").unwrap();
        for path in [&orphan_tmp, &orphan_bak] {
            let mut perms = fs::metadata(path).unwrap().permissions();
            perms.set_readonly(true);
            fs::set_permissions(path, perms).unwrap();
        }

        #[cfg(windows)]
        let (orphan_tmp_handle, orphan_bak_handle) = {
            use std::os::windows::fs::OpenOptionsExt;
            let tmp_h = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&orphan_tmp)
                .expect("lock temp orphan with share_mode(0)");
            let bak_h = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&orphan_bak)
                .expect("lock bak orphan with share_mode(0)");
            (tmp_h, bak_h)
        };

        let outcome = sweep_orphaned_dsvault_stages_classified(&root, is_process_pid_alive)
            .expect("classified sweep should not error");
        assert!(
            outcome.plaintext_errors.is_empty(),
            "non-plaintext orphan failures must not be classified as plaintext errors: {:?}",
            outcome.plaintext_errors
        );
        #[cfg(windows)]
        assert!(
            !outcome.non_plaintext_warnings.is_empty(),
            "locked non-plaintext orphans should produce warnings on Windows"
        );
        assert_eq!(outcome.cleaned + outcome.non_plaintext_warnings.len(), 2);

        seal_file(&src, &vault, "pw", config).expect("seal should tolerate non-plaintext warnings");
        open_file(&vault, &opened, "pw").expect("open should tolerate non-plaintext warnings");
        assert_eq!(fs::read(&opened).unwrap(), fs::read(&src).unwrap());

        let plaintext_orphan = root.join(format!(".doc.txt.{dead_pid}.9.open.tmp"));
        fs::write(&plaintext_orphan, b"orphaned plaintext").unwrap();
        let mut perms = fs::metadata(&plaintext_orphan).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&plaintext_orphan, perms).unwrap();

        let seal_err = seal_file(&src, &vault, "pw", config)
            .expect_err("seal must fail closed when a plaintext orphan cannot be wiped");
        assert!(matches!(seal_err, DsvaultError::IoError(_)));
        let open_err = open_file(&vault, &opened, "pw")
            .expect_err("open must fail closed when a plaintext orphan cannot be wiped");
        assert!(matches!(open_err, DsvaultError::IoError(_)));

        #[cfg(windows)]
        {
            drop(orphan_tmp_handle);
            drop(orphan_bak_handle);
        }

        for path in [&orphan_tmp, &orphan_bak, &plaintext_orphan] {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if path.exists() {
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
                }
            }
            #[cfg(not(unix))]
            {
                if let Ok(meta) = fs::metadata(path) {
                    #[allow(clippy::permissions_set_readonly_false)]
                    {
                        let mut perms = meta.permissions();
                        perms.set_readonly(false);
                        let _ = fs::set_permissions(path, perms);
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&root);
    }
}
