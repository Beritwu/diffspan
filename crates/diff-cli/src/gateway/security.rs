//! Security primitives for the localhost gateway: loopback enforcement, one-time
//! confirmation tokens, path confinement, and host-path redaction.

use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum number of outstanding one-time confirmation tokens.
pub const MAX_CONFIRM_TOKENS: usize = 256;
/// Maximum number of outstanding one-time review tickets.
pub const MAX_REVIEW_TICKETS: usize = 256;
/// Default lifetime, in seconds, for confirmation tokens and review tickets.
pub const DEFAULT_CONFIRM_TTL_SECS: u64 = 300;
/// Default session lifetime, in seconds.
pub const DEFAULT_SESSION_TTL_SECS: u64 = 1800;
/// Minimum session lifetime, in seconds.
pub const MIN_SESSION_TTL_SECS: u64 = 60;
/// Maximum session lifetime, in seconds.
pub const MAX_SESSION_TTL_SECS: u64 = 86_400;
/// Name of the session cookie.
pub const SESSION_COOKIE_NAME: &str = "ds_session";

/// Returns the current Unix time in seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Returns the current Unix time in milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Generates a 64-character lowercase hexadecimal token from the OS CSPRNG.
pub fn generate_token_hex() -> String {
    diff_sdk::dsvault_container::generate_random_token_hex()
}

/// Compares two byte slices without short-circuiting on mismatched bytes.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Returns the lowercase hexadecimal BLAKE3 digest of `bytes`.
pub fn blake3_hex(bytes: &[u8]) -> String {
    let digest = diff_sdk::ContentRevision::of_bytes(bytes).0;
    digest
        .strip_prefix("blake3:")
        .unwrap_or(digest.as_str())
        .to_string()
}

/// Recursively sorts all JSON object keys so serialization is canonical.
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (key, item) in map {
                sorted.insert(key.clone(), canonicalize_json(item));
            }
            let mut out = Map::new();
            for (key, item) in sorted {
                out.insert(key, item);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        _ => value.clone(),
    }
}

/// Computes the canonical digest binding an action name to a JSON payload.
pub fn canonical_payload_digest(action: &str, payload: &Value) -> String {
    let serialized =
        serde_json::to_string(&canonicalize_json(payload)).unwrap_or_else(|_| "null".to_string());
    let material = format!("{action}\n{serialized}");
    blake3_hex(material.as_bytes())
}

/// Validates that the configured bind host is the literal loopback IPv4 address.
pub fn validate_loopback_host(host: &str) -> Result<Ipv4Addr, String> {
    if host == "127.0.0.1" {
        Ok(Ipv4Addr::LOCALHOST)
    } else {
        Err(
            "gateway host must be literal 127.0.0.1; non-loopback and hostname binds are forbidden"
                .to_string(),
        )
    }
}

/// Errors produced when validating one-time confirmation tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmError {
    /// No confirmation token was supplied.
    Missing,
    /// The token was unknown, malformed, or already consumed.
    InvalidOrReplayed,
    /// The token existed but has expired.
    Expired,
    /// The token was valid for a different action or payload.
    PayloadMismatch,
}

impl ConfirmError {
    /// Returns a stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "missing_confirm_token",
            Self::InvalidOrReplayed => "invalid_confirm_token",
            Self::Expired => "expired_confirm_token",
            Self::PayloadMismatch => "confirm_payload_mismatch",
        }
    }

    /// Returns the HTTP status code associated with the error.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Missing => 400,
            Self::InvalidOrReplayed | Self::Expired | Self::PayloadMismatch => 403,
        }
    }
}

impl fmt::Display for ConfirmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("missing confirmation token"),
            Self::InvalidOrReplayed => f.write_str("confirmation token is invalid or already used"),
            Self::Expired => f.write_str("confirmation token has expired"),
            Self::PayloadMismatch => {
                f.write_str("confirmation token does not match the action or payload")
            }
        }
    }
}

impl std::error::Error for ConfirmError {}

/// A pending confirmation token bound to an action and canonical payload digest.
#[derive(Debug, Clone)]
pub struct PendingConfirmToken {
    /// Action that the token authorizes.
    pub action: String,
    /// Canonical payload digest bound to the token.
    pub payload_digest: String,
    /// Expiration time in Unix seconds.
    pub expires_at_unix_secs: u64,
}

/// In-memory store of one-time confirmation tokens.
#[derive(Debug)]
pub struct ConfirmTokenStore {
    entries: Mutex<BTreeMap<String, PendingConfirmToken>>,
    ttl_secs: u64,
}

impl ConfirmTokenStore {
    /// Creates a new confirmation-token store with the given lifetime.
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            ttl_secs,
        }
    }

    fn lock_entries(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, PendingConfirmToken>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Issues a new one-time token bound to `action` and `payload`.
    pub fn issue(&self, action: &str, payload: &Value) -> String {
        let now = now_unix_secs();
        let expires = now.saturating_add(self.ttl_secs);
        let digest = canonical_payload_digest(action, payload);
        let mut entries = self.lock_entries();
        entries.retain(|_, entry| now <= entry.expires_at_unix_secs);
        while entries.len() >= MAX_CONFIRM_TOKENS {
            let oldest = entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at_unix_secs)
                .map(|(token, _)| token.clone());
            if let Some(token) = oldest {
                entries.remove(&token);
            } else {
                break;
            }
        }
        let token = loop {
            let candidate = generate_token_hex();
            if !entries.contains_key(&candidate) {
                break candidate;
            }
        };
        entries.insert(
            token.clone(),
            PendingConfirmToken {
                action: action.to_string(),
                payload_digest: digest,
                expires_at_unix_secs: expires,
            },
        );
        token
    }

    /// Consumes a one-time token, destroying it even when validation fails.
    pub fn consume(
        &self,
        token: Option<&str>,
        expected_action: &str,
        payload: &Value,
    ) -> Result<(), ConfirmError> {
        let raw = match token {
            Some(value) => value.trim(),
            None => return Err(ConfirmError::Missing),
        };
        if raw.is_empty() {
            return Err(ConfirmError::Missing);
        }
        let entry = self
            .lock_entries()
            .remove(raw)
            .ok_or(ConfirmError::InvalidOrReplayed)?;
        if now_unix_secs() > entry.expires_at_unix_secs {
            return Err(ConfirmError::Expired);
        }
        let actual = canonical_payload_digest(expected_action, payload);
        if entry.action != expected_action
            || !constant_time_eq(entry.payload_digest.as_bytes(), actual.as_bytes())
        {
            return Err(ConfirmError::PayloadMismatch);
        }
        Ok(())
    }
}

/// A pending one-time review ticket bound to a session identifier.
#[derive(Debug, Clone)]
pub struct PendingReviewTicket {
    /// Session identifier associated with the ticket.
    pub session_id: String,
    /// Expiration time in Unix seconds.
    pub expires_at_unix_secs: u64,
}

/// Store for one-time review tickets, optionally backed by persisted ticket files.
#[derive(Debug)]
pub struct ReviewTicketStore {
    entries: Mutex<BTreeMap<String, PendingReviewTicket>>,
    ttl_secs: u64,
    ticket_dir: Option<PathBuf>,
}

impl ReviewTicketStore {
    /// Creates a new review-ticket store.
    pub fn new(ttl_secs: u64, ticket_dir: Option<PathBuf>) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            ttl_secs,
            ticket_dir,
        }
    }

    fn lock_entries(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, PendingReviewTicket>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Issues a one-time review ticket for a valid session identifier.
    ///
    /// Invalid session identifiers produce an unusable token and are not stored.
    pub fn issue(&self, session_id: &str) -> String {
        if !is_valid_session_id(session_id) {
            return generate_token_hex();
        }
        let now = now_unix_secs();
        let expires = now.saturating_add(self.ttl_secs);
        let mut entries = self.lock_entries();
        entries.retain(|_, entry| now <= entry.expires_at_unix_secs);
        while entries.len() >= MAX_REVIEW_TICKETS {
            let oldest = entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at_unix_secs)
                .map(|(token, _)| token.clone());
            if let Some(token) = oldest {
                entries.remove(&token);
            } else {
                break;
            }
        }
        let ticket = loop {
            let candidate = generate_token_hex();
            if !entries.contains_key(&candidate) {
                break candidate;
            }
        };
        entries.insert(
            ticket.clone(),
            PendingReviewTicket {
                session_id: session_id.to_string(),
                expires_at_unix_secs: expires,
            },
        );
        ticket
    }

    /// Consumes a one-time review ticket and returns its session identifier.
    pub fn consume(&self, ticket: &str) -> Option<String> {
        if ticket.len() != 64 || !ticket.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let removed = self.lock_entries().remove(ticket);
        if let Some(entry) = removed {
            self.remove_persisted_ticket(ticket);
            if now_unix_secs() <= entry.expires_at_unix_secs
                && is_valid_session_id(&entry.session_id)
            {
                return Some(entry.session_id);
            }
            return None;
        }
        self.consume_persisted_ticket(ticket)
    }

    fn remove_persisted_ticket(&self, ticket: &str) {
        if let Some(dir) = &self.ticket_dir {
            let _ = fs::remove_file(dir.join(format!("ticket_{ticket}.json")));
        }
    }

    fn consume_persisted_ticket(&self, ticket: &str) -> Option<String> {
        let dir = self.ticket_dir.as_ref()?;
        let path = dir.join(format!("ticket_{ticket}.json"));
        let meta = fs::symlink_metadata(&path).ok()?;
        if !meta.file_type().is_file() || is_symlink_or_reparse(&meta) {
            return None;
        }
        if meta.len() > 65_536 {
            return None;
        }
        let raw = fs::read_to_string(&path).ok()?;
        if fs::remove_file(&path).is_err() {
            return None;
        }
        let parsed: Value = serde_json::from_str(&raw).ok()?;
        let session_id = parsed.get("session_id")?.as_str()?;
        let expires = parsed.get("expires_at_unix_secs")?.as_u64()?;
        if !is_valid_session_id(session_id) {
            return None;
        }
        if now_unix_secs() > expires {
            return None;
        }
        Some(session_id.to_string())
    }
}

fn is_valid_session_id(value: &str) -> bool {
    (4..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Errors produced by path confinement checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathGuardError {
    /// The supplied path is syntactically invalid.
    InvalidPath(String),
    /// The path would escape its configured workspace root.
    EscapesRoot(String),
    /// A symlink or Windows reparse point was encountered.
    SymlinkBlocked(String),
    /// The path refers to a protected or secret-bearing location.
    SensitivePathBlocked(String),
    /// The path did not exist.
    NotFound(String),
}

impl PathGuardError {
    /// Returns a stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath(_) => "invalid_path",
            Self::EscapesRoot(_) => "path_escapes_root",
            Self::SymlinkBlocked(_) => "symlink_blocked",
            Self::SensitivePathBlocked(_) => "sensitive_path_blocked",
            Self::NotFound(_) => "not_found",
        }
    }

    /// Returns the HTTP status code associated with the error.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::InvalidPath(_) => 400,
            Self::NotFound(_) => 404,
            Self::EscapesRoot(_) | Self::SymlinkBlocked(_) | Self::SensitivePathBlocked(_) => 403,
        }
    }
}

impl fmt::Display for PathGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(message) => write!(f, "invalid path: {message}"),
            Self::EscapesRoot(message) => write!(f, "path escapes allowed root: {message}"),
            Self::SymlinkBlocked(message) => {
                write!(f, "symlink or reparse point blocked: {message}")
            }
            Self::SensitivePathBlocked(message) => {
                write!(f, "sensitive path blocked: {message}")
            }
            Self::NotFound(message) => write!(f, "path not found: {message}"),
        }
    }
}

impl std::error::Error for PathGuardError {}

/// Removes Windows verbatim path prefixes from a string.
pub fn strip_verbatim_prefix(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with(r#"\\?\unc\"#) {
        return format!(r"\\{}", &raw[8..]);
    }
    if lower.starts_with("//?/unc/") {
        return format!("//{}", &raw[8..]);
    }
    if let Some(stripped) = raw.strip_prefix(r#"\\?\"#) {
        return stripped.to_string();
    }
    if let Some(stripped) = raw.strip_prefix("//?/") {
        return stripped.to_string();
    }
    raw.to_string()
}

/// Returns true when metadata describes a symlink or Windows reparse point.
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(target_os = "macos")]
fn is_macos_system_root_symlink(ancestor: &Path, target: &Path) -> bool {
    if ancestor == target {
        return false;
    }
    let expected = match ancestor.to_str() {
        Some("/var") => "private/var",
        Some("/tmp") => "private/tmp",
        Some("/etc") => "private/etc",
        _ => return false,
    };
    fs::read_link(ancestor)
        .map(|link_target| {
            link_target == Path::new(expected) || link_target == Path::new("/").join(expected)
        })
        .unwrap_or(false)
}

#[cfg(not(target_os = "macos"))]
fn is_macos_system_root_symlink(_ancestor: &Path, _target: &Path) -> bool {
    false
}

/// Rejects symlinks or reparse points anywhere along `path`'s ancestors.
#[allow(dead_code)]
pub(crate) fn check_no_symlink_or_reparse_ancestors(path: &Path) -> Result<(), String> {
    let mut saw_existing = false;
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                saw_existing = true;
                if is_symlink_or_reparse(&meta) && !is_macos_system_root_symlink(ancestor, path) {
                    return Err("symlink or reparse point detected in path ancestors".to_string());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err("directory is not accessible".to_string()),
        }
    }
    if !saw_existing {
        return Err("directory is not accessible".to_string());
    }
    Ok(())
}

/// Validates that `path`, when it already exists, is a real owner-only directory.
///
/// This check is strictly read-only and never modifies directory permissions.
#[allow(dead_code)]
pub(crate) fn validate_existing_owner_only_dir(path: &Path) -> Result<(), String> {
    check_no_symlink_or_reparse_ancestors(path)?;
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("directory is not accessible".to_string()),
    };
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err("path must be a real directory".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != current_unix_uid()? {
            return Err("directory is not owned by the current user".to_string());
        }
        if (meta.mode() & 0o077) != 0 {
            return Err("directory permissions are not restricted to the current user".to_string());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let sid = current_windows_sid()?;
        verify_windows_dir_acl(path, &sid, true)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err("unable to verify directory permissions".to_string())
    }
}

/// Ensures `path` exists as a real directory with owner-only permissions.
///
/// Existing directories are only verified and never have permissions modified.
/// Newly created directories are restricted before being accepted.
#[allow(dead_code)]
pub(crate) fn ensure_owner_only_dir(path: &Path) -> Result<(), String> {
    check_no_symlink_or_reparse_ancestors(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => validate_existing_owner_only_dir(path),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut base: Option<std::path::PathBuf> = None;
            let mut missing: Vec<std::ffi::OsString> = Vec::new();
            for ancestor in path.ancestors() {
                match fs::symlink_metadata(ancestor) {
                    Ok(meta) => {
                        let is_real_dir = if is_macos_system_root_symlink(ancestor, path) {
                            fs::metadata(ancestor).map(|m| m.is_dir()).unwrap_or(false)
                        } else if is_symlink_or_reparse(&meta) {
                            false
                        } else {
                            meta.is_dir()
                        };
                        if !is_real_dir {
                            return Err("path must be a real directory".to_string());
                        }
                        base = Some(ancestor.to_path_buf());
                        break;
                    }
                    Err(inner) if inner.kind() == ErrorKind::NotFound => {
                        if let Some(name) = ancestor.file_name() {
                            missing.push(name.to_os_string());
                        }
                    }
                    Err(_) => return Err("directory is not accessible".to_string()),
                }
            }
            let Some(mut current) = base else {
                return Err("directory is not accessible".to_string());
            };
            missing.reverse();
            for name in missing {
                current.push(name);
                create_verified_owner_only_dir(&current)?;
            }
            check_no_symlink_or_reparse_ancestors(path)?;
            Ok(())
        }
        Err(_) => Err("directory is not accessible".to_string()),
    }
}

#[cfg(unix)]
#[allow(dead_code)]
fn create_verified_owner_only_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;

    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    if builder.create(dir).is_err() {
        return Err("unable to create directory".to_string());
    }
    verify_created_owner_only_dir(dir)
}

#[cfg(unix)]
#[allow(dead_code)]
fn verify_created_owner_only_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|_| "unable to restrict directory permissions".to_string())?;
    let meta = fs::symlink_metadata(dir).map_err(|_| "directory is not accessible".to_string())?;
    let uid = current_unix_uid()?;
    if is_symlink_or_reparse(&meta)
        || !meta.is_dir()
        || meta.uid() != uid
        || (meta.mode() & 0o777) != 0o700
    {
        return Err("unable to restrict directory permissions".to_string());
    }
    Ok(())
}

#[cfg(windows)]
#[allow(dead_code)]
fn create_verified_owner_only_dir(dir: &Path) -> Result<(), String> {
    if fs::create_dir(dir).is_err() {
        return Err("unable to create directory".to_string());
    }
    verify_created_owner_only_dir(dir)
}

#[cfg(windows)]
#[allow(dead_code)]
const WINDOWS_SET_OWNER_ONLY_ACL_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$p = $env:DIFFSPAN_ACL_PATH
$sid = New-Object System.Security.Principal.SecurityIdentifier($env:DIFFSPAN_ACL_SID)
$sec = [System.IO.Directory]::GetAccessControl($p, [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access)
if ($sec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $sid.Value) {
    $sec.SetOwner($sid)
}
$sec.SetAccessRuleProtection($true, $false)
foreach ($r in @($sec.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
    [void]$sec.RemoveAccessRuleSpecific($r)
}
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    $sid,
    [System.Security.AccessControl.FileSystemRights]::FullControl,
    ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$sec.SetAccessRule($rule)
[System.IO.Directory]::SetAccessControl($p, $sec)
"#;

#[cfg(windows)]
#[allow(dead_code)]
fn verify_created_owner_only_dir(dir: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;

    let meta = fs::symlink_metadata(dir).map_err(|_| "directory is not accessible".to_string())?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err("path must be a real directory".to_string());
    }
    let sid = current_windows_sid()?;
    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            WINDOWS_SET_OWNER_ONLY_ACL_SCRIPT,
        ])
        .env("DIFFSPAN_ACL_PATH", windows_path_arg(dir))
        .env("DIFFSPAN_ACL_SID", &sid)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| "unable to restrict directory permissions".to_string())?;
    if !output.status.success() {
        return Err("unable to restrict directory permissions".to_string());
    }
    verify_windows_dir_acl(dir, &sid, false)
}

#[cfg(not(any(unix, windows)))]
#[allow(dead_code)]
fn create_verified_owner_only_dir(_dir: &Path) -> Result<(), String> {
    Err("unable to verify directory permissions".to_string())
}

#[cfg(unix)]
#[allow(dead_code)]
pub(crate) fn current_unix_uid() -> Result<u32, String> {
    static CACHE: std::sync::OnceLock<Result<u32, String>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let output = std::process::Command::new("id")
                .arg("-u")
                .output()
                .map_err(|_| "unable to determine current user".to_string())?;
            if !output.status.success() {
                return Err("unable to determine current user".to_string());
            }
            let text = String::from_utf8_lossy(&output.stdout);
            text.trim()
                .parse::<u32>()
                .map_err(|_| "unable to determine current user".to_string())
        })
        .clone()
}

#[cfg(unix)]
#[allow(dead_code)]
pub(crate) fn current_unix_gid() -> Result<u32, String> {
    static CACHE: std::sync::OnceLock<Result<u32, String>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let output = std::process::Command::new("id")
                .arg("-g")
                .output()
                .map_err(|_| "unable to determine current user".to_string())?;
            if !output.status.success() {
                return Err("unable to determine current user".to_string());
            }
            let text = String::from_utf8_lossy(&output.stdout);
            text.trim()
                .parse::<u32>()
                .map_err(|_| "unable to determine current user".to_string())
        })
        .clone()
}

#[cfg(windows)]
#[allow(dead_code)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
#[allow(dead_code)]
const WINDOWS_ACL_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$p = $env:DIFFSPAN_ACL_PATH
$sec = [System.IO.Directory]::GetAccessControl($p, [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access)
Write-Output ('OWNER=' + $sec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value)
foreach ($r in $sec.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
    if ($r.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) {
        Write-Output ('ALLOW=' + $r.IdentityReference.Value)
    }
}
"#;

/// Converts a Windows path into an argument string without any verbatim prefix.
#[cfg(windows)]
#[allow(dead_code)]
pub(crate) fn windows_path_arg(path: &Path) -> String {
    strip_verbatim_prefix(&path.to_string_lossy())
}

/// Returns the current user's security identifier, cached for the process lifetime.
#[cfg(windows)]
#[allow(dead_code)]
pub(crate) fn current_windows_sid() -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    use std::sync::OnceLock;

    static CACHE: OnceLock<Result<String, String>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let output = std::process::Command::new("whoami")
                .args(["/user", "/fo", "csv", "/nh"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|_| "unable to determine directory owner".to_string())?;
            if !output.status.success() {
                return Err("unable to determine directory owner".to_string());
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let line = stdout
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .ok_or_else(|| "unable to determine directory owner".to_string())?;
            let (_, raw_sid) = line
                .rsplit_once(',')
                .ok_or_else(|| "unable to determine directory owner".to_string())?;
            let sid = raw_sid.trim().trim_matches('"').trim();
            if sid.starts_with("S-1-")
                && sid.len() >= 6
                && sid
                    .bytes()
                    .all(|b| b == b'S' || b == b'-' || b.is_ascii_digit())
            {
                return Ok(sid.to_string());
            }
            Err("unable to determine directory owner".to_string())
        })
        .clone()
}

/// Verifies that the directory is owned by the current user and that every
/// allow entry in its ACL is restricted to the current user (and, when
/// requested, SYSTEM and the Administrators group).
#[cfg(windows)]
#[allow(dead_code)]
fn verify_windows_dir_acl(
    path: &Path,
    current_sid: &str,
    allow_system_admins: bool,
) -> Result<(), String> {
    use std::os::windows::process::CommandExt;

    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            WINDOWS_ACL_SCRIPT,
        ])
        .env("DIFFSPAN_ACL_PATH", windows_path_arg(path))
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| "directory permissions are not restricted to the current user".to_string())?;
    if !output.status.success() {
        return Err("directory permissions are not restricted to the current user".to_string());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut owner: Option<String> = None;
    let mut allowed: Vec<String> = Vec::new();
    for line in stdout.lines().map(str::trim) {
        if let Some(sid) = line.strip_prefix("OWNER=") {
            owner = Some(sid.trim().to_string());
        } else if let Some(sid) = line.strip_prefix("ALLOW=") {
            allowed.push(sid.trim().to_string());
        }
    }

    let owner = owner.ok_or_else(|| "directory is not owned by the current user".to_string())?;
    if !owner.eq_ignore_ascii_case(current_sid) {
        return Err("directory is not owned by the current user".to_string());
    }

    let mut current_user_allowed = false;
    for sid in &allowed {
        let is_current = sid.eq_ignore_ascii_case(current_sid);
        let is_system_or_admins =
            sid.eq_ignore_ascii_case("S-1-5-18") || sid.eq_ignore_ascii_case("S-1-5-32-544");
        if is_current {
            current_user_allowed = true;
        } else if !(allow_system_admins && is_system_or_admins) {
            return Err("directory permissions are not restricted to the current user".to_string());
        }
    }
    if !current_user_allowed {
        return Err("directory permissions are not restricted to the current user".to_string());
    }

    Ok(())
}

/// Validates a relative path and returns a normalized `/`-separated form.
pub fn validate_safe_rel_path(raw: &str) -> Result<String, PathGuardError> {
    if raw.trim().is_empty() {
        return Err(PathGuardError::InvalidPath("path is empty".to_string()));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(PathGuardError::InvalidPath(
            "path contains control characters".to_string(),
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(PathGuardError::EscapesRoot(
            "absolute paths are not allowed".to_string(),
        ));
    }
    if raw.contains(':') {
        return Err(PathGuardError::EscapesRoot(
            "drive letters and colons are not allowed".to_string(),
        ));
    }
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(_) => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PathGuardError::EscapesRoot(
                    "path traversal is not allowed".to_string(),
                ));
            }
            Component::CurDir => {
                return Err(PathGuardError::InvalidPath(
                    "dot segments are not allowed".to_string(),
                ));
            }
        }
    }
    let mut parts = Vec::new();
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() {
            return Err(PathGuardError::InvalidPath(
                "path contains an empty segment".to_string(),
            ));
        }
        if segment == "." {
            return Err(PathGuardError::InvalidPath(
                "dot segments are not allowed".to_string(),
            ));
        }
        if segment == ".." {
            return Err(PathGuardError::EscapesRoot(
                "path traversal is not allowed".to_string(),
            ));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(PathGuardError::InvalidPath(
                "path segment ends with a dot or space".to_string(),
            ));
        }
        if segment
            .bytes()
            .any(|b| matches!(b, b'<' | b'>' | b'"' | b'|' | b'?' | b'*'))
        {
            return Err(PathGuardError::InvalidPath(
                "path segment contains forbidden characters".to_string(),
            ));
        }
        if is_windows_reserved_name(segment) {
            return Err(PathGuardError::InvalidPath(
                "path segment uses a reserved device name".to_string(),
            ));
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        return Err(PathGuardError::InvalidPath("path is empty".to_string()));
    }
    Ok(parts.join("/"))
}

fn is_windows_reserved_name(segment: &str) -> bool {
    let base = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Returns true when a relative path refers to sensitive vault or credential data.
pub fn is_sensitive_rel_path(rel_path: &str) -> bool {
    let normalized = rel_path.replace('\\', "/");
    if diff_sdk::fts5_extract::is_vault_metadata_only(Path::new(&normalized)) {
        return true;
    }
    let lower = normalized.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    for segment in &segments {
        if matches!(*segment, ".git" | ".ssh" | ".gnupg" | ".azure" | ".env") {
            return true;
        }
        if segment.starts_with(".env.") {
            return true;
        }
        if matches!(
            *segment,
            "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | ".git-credentials"
                | ".htpasswd"
                | "credentials.json"
        ) {
            return true;
        }
        if segment.starts_with("service-account") && segment.ends_with(".json") {
            return true;
        }
        if segment.ends_with(".dsvault")
            || segment.ends_with(".ds")
            || segment.ends_with(".pem")
            || segment.ends_with(".key")
            || segment.ends_with(".p12")
            || segment.ends_with(".pfx")
            || segment.ends_with(".kdbx")
            || segment.ends_with(".ppk")
            || segment.ends_with(".jks")
            || segment.ends_with(".tfstate")
            || segment.ends_with(".asc")
            || segment.contains(".tfstate.")
        {
            return true;
        }
    }
    for pair in segments.windows(2) {
        if (pair[0] == ".aws" && pair[1] == "credentials")
            || (pair[0] == ".docker" && pair[1] == "config.json")
            || (pair[0] == ".kube" && pair[1] == "config")
        {
            return true;
        }
    }
    false
}

/// Normalizes a canonical root path into a comparable key.
pub fn normalize_root_key(canon: &Path) -> String {
    let raw = canon.to_string_lossy();
    let mut key = strip_verbatim_prefix(raw.as_ref()).replace('\\', "/");
    while key.len() > 1 && key.ends_with('/') {
        key.pop();
    }
    if cfg!(windows) {
        key.make_ascii_lowercase();
    }
    key
}

/// Shared security state for a gateway session.
pub struct SecurityContext {
    /// TCP port the gateway is bound to.
    pub bound_port: u16,
    /// Secret session token.
    pub session_token: String,
    /// Session expiration time in Unix seconds.
    pub session_expires_at_unix_secs: u64,
    /// Workspace roots accessible through the gateway.
    pub allowed_roots: Vec<PathBuf>,
    /// Opaque labels corresponding to each allowed root.
    pub root_labels: Vec<String>,
    /// Optional state directory for gateway metadata.
    pub state_dir: Option<PathBuf>,
    /// One-time confirmation-token store.
    pub confirm_tokens: ConfirmTokenStore,
    /// One-time review-ticket store.
    pub review_tickets: ReviewTicketStore,
    /// Precomputed path prefixes mapped to scoped redaction placeholders.
    scoped_redact_prefixes: Vec<(String, &'static str)>,
}

impl fmt::Debug for SecurityContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let confirm_tokens = self.confirm_tokens.lock_entries().len();
        let review_tickets = self.review_tickets.lock_entries().len();
        f.debug_struct("SecurityContext")
            .field("bound_port", &self.bound_port)
            .field("session_token", &"<redacted>")
            .field(
                "session_expires_at_unix_secs",
                &self.session_expires_at_unix_secs,
            )
            .field("allowed_roots_count", &self.allowed_roots.len())
            .field("root_labels", &self.root_labels)
            .field("has_state_dir", &self.state_dir.is_some())
            .field("confirm_tokens", &confirm_tokens)
            .field("review_tickets", &review_tickets)
            .finish()
    }
}

impl SecurityContext {
    /// Creates a new security context for a gateway session.
    pub fn new(
        bound_port: u16,
        session_token: String,
        session_ttl_secs: u64,
        allowed_roots: Vec<PathBuf>,
        state_dir: Option<PathBuf>,
    ) -> Self {
        let root_labels = allowed_roots
            .iter()
            .enumerate()
            .map(|(index, _)| {
                let number = index + 1;
                format!("workspace-{number}")
            })
            .collect();
        let store_ttl = DEFAULT_CONFIRM_TTL_SECS.min(session_ttl_secs.max(1));
        let ticket_dir = state_dir.as_ref().map(|dir| dir.join("gateway_tickets"));
        let session_expires_at_unix_secs = now_unix_secs().saturating_add(session_ttl_secs);
        let mut scoped_redact_prefixes: Vec<(String, &'static str)> = Vec::new();
        push_scoped_redact_prefixes(&mut scoped_redact_prefixes, &allowed_roots, "<workspace>");
        if let Some(dir) = state_dir.as_ref() {
            push_scoped_redact_prefixes(
                &mut scoped_redact_prefixes,
                std::slice::from_ref(dir),
                "<state>",
            );
        }
        scoped_redact_prefixes.sort_by(|a, b| {
            b.0.len()
                .cmp(&a.0.len())
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(b.1))
        });
        scoped_redact_prefixes.dedup();
        Self {
            bound_port,
            session_token,
            session_expires_at_unix_secs,
            allowed_roots,
            root_labels,
            state_dir,
            confirm_tokens: ConfirmTokenStore::new(store_ttl),
            review_tickets: ReviewTicketStore::new(store_ttl, ticket_dir),
            scoped_redact_prefixes,
        }
    }

    /// Overrides the confirmation token TTL, in seconds, for integration tests.
    pub fn with_confirm_ttl_secs_for_test(mut self, ttl_secs: u64) -> Self {
        self.confirm_tokens = ConfirmTokenStore::new(ttl_secs);
        self
    }

    /// Returns the exact Host header value expected by this gateway.
    pub fn expected_host(&self) -> String {
        let port = self.bound_port;
        format!("127.0.0.1:{port}")
    }

    /// Returns the exact Origin header value expected by this gateway.
    pub fn expected_origin(&self) -> String {
        let port = self.bound_port;
        format!("http://127.0.0.1:{port}")
    }

    /// Returns true when the session has expired.
    pub fn is_session_expired(&self) -> bool {
        now_unix_secs() > self.session_expires_at_unix_secs
    }

    /// Validates the Host header strictly against the bound loopback authority.
    pub fn validate_host_header(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<(), (u16, &'static str, &'static str)> {
        let expected = self.expected_host();
        match header_value(headers, "host") {
            Some(value) if value == expected => Ok(()),
            _ => Err((403, "forbidden_host", "invalid Host header")),
        }
    }

    /// Validates Origin and Sec-Fetch-Site headers when they are present.
    pub fn validate_origin_and_fetch_site(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<(), (u16, &'static str, &'static str)> {
        if let Some(origin) = header_value(headers, "origin") {
            if origin != self.expected_origin() {
                return Err((403, "forbidden_origin", "cross-origin request denied"));
            }
        }
        if let Some(site) = header_value(headers, "sec-fetch-site") {
            if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
                return Err((403, "forbidden_fetch_site", "cross-site request denied"));
            }
        }
        Ok(())
    }

    /// Extracts the gateway session cookie value from a Cookie header.
    pub fn extract_session_cookie(headers: &BTreeMap<String, String>) -> Option<String> {
        let cookie_header = header_value(headers, "cookie")?;
        for part in cookie_header.split(';') {
            let part = part.trim();
            if let Some((name, value)) = part.split_once('=') {
                if name.trim() == SESSION_COOKIE_NAME {
                    return Some(value.trim().trim_matches('"').to_string());
                }
            }
        }
        None
    }

    /// Validates session authentication, including double-submit CSRF protection.
    pub fn validate_api_auth(
        &self,
        method: &str,
        headers: &BTreeMap<String, String>,
    ) -> Result<(), (u16, &'static str, &'static str)> {
        let header_token =
            header_value(headers, "x-diffspan-token").filter(|value| !value.trim().is_empty());
        let safe_method = method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD");

        if safe_method {
            let cookie_token =
                Self::extract_session_cookie(headers).filter(|value| !value.is_empty());
            if header_token.is_none() && cookie_token.is_none() {
                return Err((401, "unauthorized", "missing session credentials"));
            }
            let header_valid = header_token
                .map(|value| constant_time_eq(value.as_bytes(), self.session_token.as_bytes()))
                .unwrap_or(false);
            let cookie_valid = cookie_token
                .as_deref()
                .map(|value| constant_time_eq(value.as_bytes(), self.session_token.as_bytes()))
                .unwrap_or(false);
            if !header_valid && !cookie_valid {
                return Err((403, "forbidden_token", "invalid session credentials"));
            }
            if self.is_session_expired() {
                return Err((401, "session_expired", "session has expired"));
            }
            return Ok(());
        }

        let token = match header_token {
            Some(value) => value,
            None => return Err((401, "unauthorized", "missing X-DiffSpan-Token header")),
        };
        if !constant_time_eq(token.as_bytes(), self.session_token.as_bytes()) {
            return Err((403, "forbidden_token", "invalid X-DiffSpan-Token"));
        }
        if self.is_session_expired() {
            return Err((401, "session_expired", "session has expired"));
        }
        Ok(())
    }

    /// Selects an allowed root by index, defaulting to the first root.
    pub fn select_root(&self, root_index: Option<usize>) -> Result<&Path, PathGuardError> {
        let index = root_index.unwrap_or(0);
        self.allowed_roots
            .get(index)
            .map(PathBuf::as_path)
            .ok_or_else(|| PathGuardError::InvalidPath("root index out of range".to_string()))
    }

    fn canonical_root(&self, root_index: Option<usize>) -> Result<PathBuf, PathGuardError> {
        let root = self.select_root(root_index)?;
        let canon = fs::canonicalize(root).map_err(|_| {
            PathGuardError::InvalidPath("configured root is unavailable".to_string())
        })?;
        match fs::metadata(&canon) {
            Ok(meta) if meta.is_dir() => Ok(canon),
            _ => Err(PathGuardError::InvalidPath(
                "configured root is not a directory".to_string(),
            )),
        }
    }

    /// Confines an existing regular file to an allowed root without following links.
    pub fn confine_existing_file(
        &self,
        root_index: Option<usize>,
        raw_rel: &str,
    ) -> Result<(PathBuf, PathBuf, String), PathGuardError> {
        let canon_root = self.canonical_root(root_index)?;
        let clean_rel = validate_safe_rel_path(raw_rel)?;
        if is_sensitive_rel_path(&clean_rel) {
            return Err(PathGuardError::SensitivePathBlocked(clean_rel));
        }
        let segments: Vec<&str> = clean_rel.split('/').collect();
        let mut current = canon_root.clone();
        for (index, segment) in segments.iter().enumerate() {
            current.push(segment);
            let meta = match fs::symlink_metadata(&current) {
                Ok(meta) => meta,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(PathGuardError::NotFound(clean_rel));
                }
                Err(_) => {
                    return Err(PathGuardError::InvalidPath(
                        "unable to inspect target path".to_string(),
                    ))
                }
            };
            if is_symlink_or_reparse(&meta) {
                return Err(PathGuardError::SymlinkBlocked(format!(
                    "segment '{segment}' is a symlink or reparse point"
                )));
            }
            let is_last = index + 1 == segments.len();
            if !is_last && !meta.is_dir() {
                return Err(PathGuardError::InvalidPath(
                    "path component is not a directory".to_string(),
                ));
            }
            if is_last && !meta.is_file() {
                return Err(PathGuardError::InvalidPath(
                    "target is not a regular file".to_string(),
                ));
            }
        }
        let canon_target = fs::canonicalize(&current).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                PathGuardError::NotFound(clean_rel.clone())
            } else {
                PathGuardError::InvalidPath("unable to canonicalize target".to_string())
            }
        })?;
        if !canon_target.starts_with(&canon_root) {
            return Err(PathGuardError::EscapesRoot(clean_rel));
        }
        Ok((canon_root, canon_target, clean_rel))
    }

    /// Confines a path that may or may not exist yet to an allowed root.
    pub fn confine_new_or_existing_path(
        &self,
        root_index: Option<usize>,
        raw_rel: &str,
    ) -> Result<(PathBuf, PathBuf, String), PathGuardError> {
        let canon_root = self.canonical_root(root_index)?;
        let clean_rel = validate_safe_rel_path(raw_rel)?;
        if is_sensitive_rel_path(&clean_rel) {
            return Err(PathGuardError::SensitivePathBlocked(clean_rel));
        }
        let segments: Vec<&str> = clean_rel.split('/').collect();
        let mut current = canon_root.clone();
        let mut deepest = canon_root.clone();
        for (index, segment) in segments.iter().enumerate() {
            current.push(segment);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return Err(PathGuardError::SymlinkBlocked(format!(
                            "segment '{segment}' is a symlink or reparse point"
                        )));
                    }
                    if index + 1 < segments.len() && !meta.is_dir() {
                        return Err(PathGuardError::InvalidPath(format!(
                            "segment '{segment}' is not a directory"
                        )));
                    }
                    deepest = current.clone();
                }
                Err(err) if err.kind() == ErrorKind::NotFound => break,
                Err(_) => {
                    return Err(PathGuardError::InvalidPath(
                        "unable to inspect path".to_string(),
                    ))
                }
            }
        }
        let canon_deepest = fs::canonicalize(&deepest).map_err(|_| {
            PathGuardError::InvalidPath("unable to canonicalize existing path".to_string())
        })?;
        if !canon_deepest.starts_with(&canon_root) {
            return Err(PathGuardError::EscapesRoot(clean_rel));
        }
        let target = canon_root.join(&clean_rel);
        Ok((canon_root, target, clean_rel))
    }

    /// Confines an existing directory (or a root when the relative path is empty) to an allowed root.
    pub fn confine_dir_under_roots(
        &self,
        root_index: Option<usize>,
        raw_rel: Option<&str>,
    ) -> Result<(PathBuf, PathBuf, String), PathGuardError> {
        let canon_root = self.canonical_root(root_index)?;
        let is_root_request = match raw_rel {
            None => true,
            Some(value) => value.is_empty() || value == ".",
        };
        if is_root_request {
            return Ok((canon_root.clone(), canon_root, String::new()));
        }
        let raw = raw_rel.unwrap_or("");
        let clean_rel = validate_safe_rel_path(raw)?;
        if is_sensitive_rel_path(&clean_rel) {
            return Err(PathGuardError::SensitivePathBlocked(clean_rel));
        }
        let segments: Vec<&str> = clean_rel.split('/').collect();
        let mut current = canon_root.clone();
        for (index, segment) in segments.iter().enumerate() {
            current.push(segment);
            let meta = match fs::symlink_metadata(&current) {
                Ok(meta) => meta,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(PathGuardError::NotFound(clean_rel));
                }
                Err(_) => {
                    return Err(PathGuardError::InvalidPath(
                        "unable to inspect directory path".to_string(),
                    ))
                }
            };
            if is_symlink_or_reparse(&meta) {
                return Err(PathGuardError::SymlinkBlocked(format!(
                    "segment '{segment}' is a symlink or reparse point"
                )));
            }
            let is_last = index + 1 == segments.len();
            if (is_last || !is_last) && !meta.is_dir() {
                return Err(PathGuardError::InvalidPath(if is_last {
                    "target is not a directory".to_string()
                } else {
                    "path component is not a directory".to_string()
                }));
            }
        }
        let canon_target = fs::canonicalize(&current).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                PathGuardError::NotFound(clean_rel.clone())
            } else {
                PathGuardError::InvalidPath("unable to canonicalize directory".to_string())
            }
        })?;
        if !canon_target.starts_with(&canon_root) {
            return Err(PathGuardError::EscapesRoot(clean_rel));
        }
        Ok((canon_root, canon_target, clean_rel))
    }

    /// Returns true when `candidate` is equal to or lies beneath an allowed root.
    ///
    /// This check is strictly fail-closed: roots that cannot be canonicalized
    /// are skipped, and unresolved paths are accepted only when an existing
    /// ancestor canonicalizes beneath an allowed root and no symlink or reparse
    /// point appears between that ancestor and the root.
    pub fn is_path_under_allowed_roots(&self, candidate: &Path) -> bool {
        if let Ok(cand_canon) = fs::canonicalize(candidate) {
            return self
                .allowed_roots
                .iter()
                .any(|root| match fs::canonicalize(root) {
                    Ok(root_canon) => cand_canon.starts_with(&root_canon),
                    Err(_) => false,
                });
        }
        if candidate
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return false;
        }
        match fs::symlink_metadata(candidate) {
            Ok(_) => return false,
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => return false,
        }
        let mut deepest_existing: Option<PathBuf> = None;
        let mut probe = candidate.parent();
        while let Some(current) = probe {
            match fs::symlink_metadata(current) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                        return false;
                    }
                    deepest_existing = Some(current.to_path_buf());
                    break;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    probe = current.parent();
                }
                Err(_) => return false,
            }
        }
        let Some(deepest_existing) = deepest_existing else {
            return false;
        };
        let Ok(anc_canon) = fs::canonicalize(&deepest_existing) else {
            return false;
        };
        for root in &self.allowed_roots {
            let Ok(root_canon) = fs::canonicalize(root) else {
                continue;
            };
            if !anc_canon.starts_with(&root_canon) {
                continue;
            }
            let mut check = Some(deepest_existing.as_path());
            let mut verified = false;
            while let Some(p) = check {
                match fs::symlink_metadata(p) {
                    Ok(meta) => {
                        if is_symlink_or_reparse(&meta) {
                            break;
                        }
                        let matches_root_canon = match fs::canonicalize(p) {
                            Ok(canonical) => canonical == root_canon,
                            Err(_) => false,
                        };
                        if p == root.as_path() || matches_root_canon {
                            verified = true;
                            break;
                        }
                        check = p.parent();
                    }
                    Err(_) => break,
                }
            }
            if verified {
                return true;
            }
        }
        false
    }

    /// Redacts host-specific paths and account names from an error message.
    pub fn redact_error(&self, raw: &str) -> String {
        let mut out = strip_verbatim_everywhere(raw);
        for (prefix, replacement) in &self.scoped_redact_prefixes {
            out = replace_text(
                &out,
                prefix,
                replacement,
                cfg!(windows) || prefix.starts_with('<'),
            );
        }
        let mut env_variants: Vec<String> = Vec::new();
        for key in ["USERPROFILE", "HOME"] {
            if let Ok(value) = std::env::var(key) {
                if value.len() >= 3 {
                    add_path_variants(&mut env_variants, Path::new(value.as_str()));
                }
            }
        }
        env_variants.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        env_variants.dedup();
        for variant in &env_variants {
            out = replace_text(&out, variant, "<redacted>", cfg!(windows));
        }
        for key in ["USERNAME", "USER"] {
            if let Ok(name) = std::env::var(key) {
                if name.len() >= 3 {
                    out = replace_username_token(&out, &name);
                }
            }
        }
        out = diff_sdk::agent_context_guard::redact_host_paths(&out);
        out = scrub_path_spans(&out);
        out = replace_text(&out, "<HOME>", "<redacted>", true);
        out.replace(r#"\\?\"#, "").replace("//?/", "")
    }

    /// Recursively redacts every string leaf and path-looking key in a JSON value.
    pub fn redact_json_value(&self, value: &mut Value) {
        match value {
            Value::String(text) => {
                *text = self.redact_error(text);
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json_value(item);
                }
            }
            Value::Object(map) => {
                let old = std::mem::take(map);
                let mut new_map = Map::new();
                for (key, mut item) in old {
                    self.redact_json_value(&mut item);
                    let new_key = if is_path_looking_key(&key) {
                        self.redact_error(&key)
                    } else {
                        key
                    };
                    new_map.insert(new_key, item);
                }
                *map = new_map;
            }
            _ => {}
        }
    }
}

fn header_value<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    if let Some(value) = headers.get(name) {
        return Some(value.as_str());
    }
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn is_path_looking_key(key: &str) -> bool {
    if key.contains('/') || key.contains('\\') {
        return true;
    }
    let bytes = key.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn strip_verbatim_everywhere(input: &str) -> String {
    let mut out = input.to_string();
    out = out.replace(r#"\\?\UNC\"#, r"\\");
    out = out.replace(r#"\\?\unc\"#, r"\\");
    out = out.replace("//?/UNC/", "//");
    out = out.replace("//?/unc/", "//");
    out = out.replace(r#"\\?\"#, "");
    out.replace("//?/", "")
}

fn add_path_variants(out: &mut Vec<String>, path: &Path) {
    let raw = path.to_string_lossy();
    add_base_variants(out, &strip_verbatim_prefix(raw.as_ref()));
    if let Ok(canon) = fs::canonicalize(path) {
        let text = canon.to_string_lossy();
        add_base_variants(out, &strip_verbatim_prefix(text.as_ref()));
    }
}

fn add_base_variants(out: &mut Vec<String>, base: &str) {
    let trimmed = base.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || trimmed.chars().count() < 2 {
        return;
    }
    if trimmed.ends_with(':') {
        push_variant_forms(out, &format!("{trimmed}\\"));
        push_variant_forms(out, &format!("{trimmed}/"));
    } else {
        push_variant_forms(out, trimmed);
    }
}

fn push_scoped_redact_prefixes(
    out: &mut Vec<(String, &'static str)>,
    paths: &[PathBuf],
    replacement: &'static str,
) {
    let mut variants: Vec<String> = Vec::new();
    for path in paths {
        add_path_variants(&mut variants, path);
        let raw = path.to_string_lossy();
        let raw_base = strip_verbatim_prefix(raw.as_ref());
        let redacted_raw = diff_sdk::agent_context_guard::redact_host_paths(&raw_base);
        add_base_variants(&mut variants, &redacted_raw);
        if let Ok(canon) = fs::canonicalize(path) {
            let text = canon.to_string_lossy();
            let canon_base = strip_verbatim_prefix(text.as_ref());
            let redacted_canon = diff_sdk::agent_context_guard::redact_host_paths(&canon_base);
            add_base_variants(&mut variants, &redacted_canon);
        }
    }
    for variant in variants {
        out.push((variant, replacement));
    }
}

fn push_variant_forms(out: &mut Vec<String>, base: &str) {
    let forward = base.replace('\\', "/");
    let backslash = base.replace('/', "\\");
    let forms = [
        base.to_string(),
        forward.clone(),
        backslash.clone(),
        format!("\\\\?\\{backslash}"),
        format!("//?/{forward}"),
    ];
    for form in forms {
        if form.len() >= 2 && form != "/" && form != "\\" {
            out.push(form);
        }
    }
}

fn replace_text(haystack: &str, needle: &str, replacement: &str, case_insensitive: bool) -> String {
    if needle.is_empty() || haystack.is_empty() {
        return haystack.to_string();
    }
    if !case_insensitive {
        return haystack.replace(needle, replacement);
    }
    let lower_haystack = haystack.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut position = 0usize;
    while let Some(offset) = lower_haystack[position..].find(&lower_needle) {
        let start = position + offset;
        let end = start + lower_needle.len();
        out.push_str(&haystack[position..start]);
        out.push_str(replacement);
        position = end;
    }
    out.push_str(&haystack[position..]);
    out
}

fn replace_username_token(text: &str, username: &str) -> String {
    if username.len() < 3 {
        return text.to_string();
    }
    let lower_text = text.to_ascii_lowercase();
    let lower_user = username.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut position = 0usize;
    while let Some(offset) = lower_text[position..].find(&lower_user) {
        let start = position + offset;
        let end = start + lower_user.len();
        if is_token_boundary(text.as_bytes(), start, end) {
            out.push_str(&text[position..start]);
            out.push_str("<redacted>");
            position = end;
        } else {
            let next = start
                + text[start..]
                    .chars()
                    .next()
                    .map(|ch| ch.len_utf8())
                    .unwrap_or(1);
            out.push_str(&text[position..next]);
            position = next;
        }
    }
    out.push_str(&text[position..]);
    out
}

fn is_token_boundary(bytes: &[u8], start: usize, end: usize) -> bool {
    let before_ok = start == 0 || !is_identifier_byte(bytes[start - 1]);
    let after_ok = end == bytes.len() || !is_identifier_byte(bytes[end]);
    before_ok && after_ok
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn scrub_path_spans(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = find_path_span_end(bytes, index) {
            out.push_str("<redacted>");
            index = end;
            continue;
        }
        if let Some(ch) = input[index..].chars().next() {
            out.push(ch);
            index += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn find_path_span_end(bytes: &[u8], index: usize) -> Option<usize> {
    let len = bytes.len();
    if index >= len {
        return None;
    }
    if index > 0 && !is_span_boundary_before(bytes[index - 1]) {
        return None;
    }
    let drive = index + 2 < len
        && bytes[index].is_ascii_alphabetic()
        && bytes[index + 1] == b':'
        && matches!(bytes[index + 2], b'\\' | b'/');
    if drive {
        return Some(scan_path_end(bytes, index + 3));
    }
    let tilde = index + 1 < len && bytes[index] == b'~' && matches!(bytes[index + 1], b'/' | b'\\');
    let prefixes: [&[u8]; 6] = [
        b"/users/",
        b"/home/",
        b"/tmp/",
        b"/var/",
        b"/private/var/",
        b"/private/tmp/",
    ];
    let unix_prefix = prefixes
        .iter()
        .any(|&prefix| starts_with_ignore_ascii_case(&bytes[index..], prefix));
    let windows_root_users = starts_with_ignore_ascii_case(&bytes[index..], b"\\users\\");
    let mut traversal_cursor = index;
    let mut saw_parent_traversal = false;
    while traversal_cursor + 3 <= len
        && bytes[traversal_cursor] == b'.'
        && bytes[traversal_cursor + 1] == b'.'
        && matches!(bytes[traversal_cursor + 2], b'/' | b'\\')
    {
        saw_parent_traversal = true;
        traversal_cursor += 3;
    }
    if saw_parent_traversal {
        let traversal_rest = &bytes[traversal_cursor..];
        let user_directories: [&[u8]; 4] = [b"users/", b"users\\", b"home/", b"home\\"];
        if user_directories
            .iter()
            .any(|&prefix| starts_with_ignore_ascii_case(traversal_rest, prefix))
        {
            return Some(scan_path_end(bytes, index));
        }
    }
    if tilde || unix_prefix || windows_root_users {
        return Some(scan_path_end(bytes, index));
    }
    let home_prefixes: [&[u8]; 4] = [b"<home>\\", b"<home>/", b"<user>\\", b"<user>/"];
    if let Some(prefix) = home_prefixes
        .iter()
        .find(|&&prefix| starts_with_ignore_ascii_case(&bytes[index..], prefix))
    {
        return Some(scan_path_end(bytes, index + prefix.len()));
    }
    let unc_back = index + 1 < len && bytes[index] == b'\\' && bytes[index + 1] == b'\\';
    let unc_forward = index + 1 < len
        && bytes[index] == b'/'
        && bytes[index + 1] == b'/'
        && !(index > 0 && bytes[index - 1] == b':');
    if unc_back || unc_forward {
        let end = scan_path_end(bytes, index);
        let separator = if unc_back { b'\\' } else { b'/' };
        let rest = &bytes[index + 2..end];
        if let Some(position) = rest.iter().position(|&b| b == separator) {
            if position > 0 && position + 1 < rest.len() {
                return Some(end);
            }
        }
    }
    None
}

fn scan_path_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && !is_span_delimiter(bytes[end]) {
        end += 1;
    }
    end
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn is_span_boundary_before(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'"' | b'\''
                | 0x60
                | b'('
                | b'['
                | b'{'
                | b'<'
                | b'>'
                | b'='
                | b':'
                | b','
                | b';'
                | b'|'
                | b'/'
                | b'\\'
        )
}

fn is_span_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'"' | b'\'' | 0x60 | b')' | b']' | b'}' | b',' | b';' | b'<' | b'>' | b'|' | b':'
        )
}

#[cfg(test)]
mod owner_dir_tests {
    use super::ensure_owner_only_dir;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn unique_temp_root(label: &str) -> PathBuf {
        let mut root = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        root.push(format!("diffspan-{label}-{}-{nanos}", std::process::id()));
        root
    }

    fn assert_region_has_no_remove_dir(source: &str, signature: &str) {
        let mut offset = 0usize;
        let mut found = false;
        while let Some(rel) = source[offset..].find(signature) {
            found = true;
            let start = offset + rel;
            let rest = &source[start..];
            let end = rest.find("\n}\n").map(|i| i + 3).unwrap_or(rest.len());
            assert!(
                !rest[..end].contains("remove_dir"),
                "{signature} must not remove directories"
            );
            offset = start + signature.len();
        }
        assert!(found, "{signature} must exist");
    }

    #[test]
    fn ensure_owner_only_dir_fails_closed_without_removing_existing_dirs() {
        let root = unique_temp_root("owner-dir");
        fs::create_dir_all(&root).expect("create temp root");
        let blocker = root.join("blocker");
        fs::write(&blocker, b"not a directory").expect("create blocker file");
        let sibling = root.join("sibling");
        fs::create_dir_all(&sibling).expect("create sibling dir");
        let target = blocker.join("nested").join("leaf");

        assert!(ensure_owner_only_dir(&target).is_err());
        assert!(blocker.is_file());
        assert!(sibling.is_dir());

        let _ = fs::remove_dir(&sibling);
        let _ = fs::remove_file(&blocker);
        let _ = fs::remove_dir(&root);
    }

    #[test]
    fn owner_dir_creation_does_not_call_remove_dir() {
        let source = include_str!("security.rs");
        let code = source.split("mod owner_dir_tests").next().unwrap_or(source);
        assert_region_has_no_remove_dir(code, "fn ensure_owner_only_dir");
        assert_region_has_no_remove_dir(code, "fn create_verified_owner_only_dir");
    }

    fn _assert_path_type_used(_: &Path) {}
}
