#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Live-file authorization, freshness verification, and sanitize-first agent
//! context redaction guard.
//!
//! This module provides a safety boundary for agents that read live workspace
//! files: it verifies that a path is a regular (non-symlink, non-reparse) file,
//! checks live workspace authorization against the registry and pending-removal
//! state, and verifies that the bytes on disk still match an expected content
//! revision.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ContentRevision;

/// Policy describing what to do when a live file's content revision differs
/// from the expected revision supplied by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StaleRevisionPolicy {
    /// Reject the read and report a stale-revision error.
    #[default]
    Reject,
    /// Return the freshly read content while recording that it was stale.
    Refresh,
}

/// Machine-readable error codes produced by the agent context guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentGuardErrorCode {
    /// The path is not authorized for live agent access.
    AuthorizationDenied,
    /// The containing project has been marked for removal.
    ProjectRemoved,
    /// The containing project is paused.
    ProjectPaused,
    /// The containing project is archived.
    ProjectArchived,
    /// The file is excluded by a no-scan exclusion rule.
    ExcludedByNoScan,
    /// The file's content revision no longer matches the expected revision.
    StaleContentRevision,
    /// The path is a symlink, reparse point, or otherwise not a regular file.
    SymlinkOrNonRegular,
    /// An I/O or size-limit error occurred while reading the file.
    IoError,
    /// The required compile-time feature is unavailable.
    FeatureUnavailable,
    /// The request contains invalid, ambiguous, or malformed expected revision data.
    InvalidRequest,
}

impl AgentGuardErrorCode {
    /// Return the canonical snake-case string identifier for this error code.
    pub fn as_str(self) -> &'static str {
        match self {
            AgentGuardErrorCode::AuthorizationDenied => "authorization_denied",
            AgentGuardErrorCode::ProjectRemoved => "project_removed",
            AgentGuardErrorCode::ProjectPaused => "project_paused",
            AgentGuardErrorCode::ProjectArchived => "project_archived",
            AgentGuardErrorCode::ExcludedByNoScan => "excluded_by_no_scan",
            AgentGuardErrorCode::StaleContentRevision => "stale_content_revision",
            AgentGuardErrorCode::SymlinkOrNonRegular => "symlink_or_non_regular",
            AgentGuardErrorCode::IoError => "io_error",
            AgentGuardErrorCode::FeatureUnavailable => "feature_unavailable",
            AgentGuardErrorCode::InvalidRequest => "invalid_request",
        }
    }
}

/// Error returned by the agent context guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentGuardError {
    /// Machine-readable error classification.
    pub code: AgentGuardErrorCode,
    /// Human-readable message with host paths redacted.
    pub message: String,
    /// Expected content revision, when relevant.
    pub expected_revision: Option<String>,
    /// Actual content revision, when relevant.
    pub actual_revision: Option<String>,
}

impl AgentGuardError {
    /// Create a new guard error with the given code and message.
    ///
    /// Host paths in the message are redacted before storage.
    pub fn new(code: AgentGuardErrorCode, msg: impl AsRef<str>) -> Self {
        Self {
            code,
            message: redact_host_paths(msg.as_ref()),
            expected_revision: None,
            actual_revision: None,
        }
    }

    /// Create a stale-content-revision error.
    ///
    /// Host paths in the message and revisions are redacted before storage.
    pub fn stale(
        msg: impl AsRef<str>,
        expected: impl Into<String>,
        actual: impl Into<String>,
    ) -> Self {
        Self {
            code: AgentGuardErrorCode::StaleContentRevision,
            message: redact_host_paths(msg.as_ref()),
            expected_revision: Some(redact_host_paths(&expected.into())),
            actual_revision: Some(redact_host_paths(&actual.into())),
        }
    }
}

impl fmt::Display for AgentGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for AgentGuardError {}

/// Normalize a raw `expected_revisions` key into a canonical comparison form.
pub fn normalize_expected_revision_key(raw: &str) -> Result<String, AgentGuardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::InvalidRequest,
            "expected_revisions key must not be empty",
        ));
    }
    if trimmed.contains('\0') {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::InvalidRequest,
            "expected_revisions key must not contain NUL characters",
        ));
    }

    let mut unified = trimmed.replace('\\', "/");
    if let Some(rest) = unified.strip_prefix("//?/") {
        if rest
            .as_bytes()
            .get(0..4)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"unc/"))
        {
            if let Some(unc_tail) = rest.get(4..) {
                unified = format!("//{unc_tail}");
            }
        } else {
            unified = rest.to_string();
        }
    }

    let (prefix, rest) = if let Some(rest) = unified.strip_prefix("//") {
        ("//", rest)
    } else if let Some(rest) = unified.strip_prefix('/') {
        ("/", rest)
    } else {
        ("", unified.as_str())
    };

    let mut out = String::with_capacity(prefix.len() + rest.len());
    out.push_str(prefix);
    let mut has_component = false;
    for segment in rest.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(AgentGuardError::new(
                AgentGuardErrorCode::InvalidRequest,
                "expected_revisions key must not contain '..' path traversal",
            ));
        }
        if has_component {
            out.push('/');
        }
        out.push_str(segment);
        has_component = true;
    }
    if !has_component {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::InvalidRequest,
            "expected_revisions key must contain at least one path component",
        ));
    }

    #[cfg(windows)]
    out.make_ascii_lowercase();

    Ok(out)
}

/// Strict normalized lookup map for `expected_revisions`, rejecting key collisions on insert.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NormalizedExpectedRevisions {
    entries: BTreeMap<String, ContentRevision>,
}

impl NormalizedExpectedRevisions {
    /// Build a normalized expected-revision map from raw string entries.
    ///
    /// Keys are normalized and values are trimmed. Empty values and keys that
    /// collide after normalization are rejected with
    /// [`AgentGuardErrorCode::InvalidRequest`].
    pub fn from_raw_map(raw: &BTreeMap<String, String>) -> Result<Self, AgentGuardError> {
        let mut entries = BTreeMap::new();
        for (raw_key, raw_rev) in raw {
            let norm = normalize_expected_revision_key(raw_key)?;
            let trimmed_rev = raw_rev.trim();
            if trimmed_rev.is_empty() {
                return Err(AgentGuardError::new(
                    AgentGuardErrorCode::InvalidRequest,
                    format!("expected_revisions value must not be empty for key `{raw_key}`"),
                ));
            }
            if entries.contains_key(&norm) {
                return Err(AgentGuardError::new(
                    AgentGuardErrorCode::InvalidRequest,
                    format!("expected_revisions key collision after normalization for `{raw_key}`"),
                ));
            }
            entries.insert(norm, ContentRevision(trimmed_rev.to_string()));
        }
        Ok(Self { entries })
    }

    /// Return `true` when there are no expected revisions.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return the number of normalized expected revisions.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Resolve a target against candidate paths using exact normalized-key matching.
    ///
    /// Returns `Ok(None)` when no candidate matches, `Ok(Some((key, revision)))`
    /// when exactly one distinct normalized key matches, and
    /// [`AgentGuardErrorCode::InvalidRequest`] when multiple distinct keys match.
    /// Suffix and basename fallback are intentionally not performed.
    pub fn resolve_unique(
        &self,
        candidates: &[&str],
    ) -> Result<Option<(String, ContentRevision)>, AgentGuardError> {
        let mut matched = BTreeMap::new();
        for candidate in candidates {
            if candidate.trim().is_empty() {
                continue;
            }
            let Ok(norm) = normalize_expected_revision_key(candidate) else {
                continue;
            };
            if let Some(revision) = self.entries.get(&norm) {
                matched.insert(norm, revision.clone());
            }
        }

        let mut matched_iter = matched.into_iter();
        match (matched_iter.next(), matched_iter.next()) {
            (None, _) => Ok(None),
            (Some((key, revision)), None) => Ok(Some((key, revision))),
            _ => Err(AgentGuardError::new(
                AgentGuardErrorCode::InvalidRequest,
                "ambiguous expected_revisions: multiple distinct keys matched the same target file",
            )),
        }
    }

    /// Ensure every normalized expected-revision key was matched by a target file.
    pub fn ensure_all_matched(
        &self,
        matched_keys: &BTreeSet<String>,
    ) -> Result<(), AgentGuardError> {
        let unmatched: Vec<&str> = self
            .entries
            .keys()
            .filter(|key| !matched_keys.contains(key.as_str()))
            .map(String::as_str)
            .collect();
        if unmatched.is_empty() {
            Ok(())
        } else {
            Err(AgentGuardError::new(
                AgentGuardErrorCode::InvalidRequest,
                format!(
                    "unmatched expected_revisions key(s): {}",
                    unmatched.join(", ")
                ),
            ))
        }
    }
}

/// Options controlling live-file authorization and freshness verification.
#[derive(Debug, Clone)]
pub struct LiveFileGuardOptions<'a> {
    /// Optional workspace state directory used for live authorization checks.
    pub state_dir: Option<&'a Path>,
    /// Optional expected content revision for freshness verification.
    pub expected_revision: Option<&'a ContentRevision>,
    /// Policy applied when the live content revision differs from the expected one.
    pub stale_policy: StaleRevisionPolicy,
    /// Require the file to be under a registered workspace project root.
    pub require_registered: bool,
    /// Maximum number of bytes allowed to be read from the live file.
    pub max_bytes: u64,
}

impl Default for LiveFileGuardOptions<'_> {
    fn default() -> Self {
        Self {
            state_dir: None,
            expected_revision: None,
            stale_policy: StaleRevisionPolicy::Reject,
            require_registered: false,
            max_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Result of a successful live-file verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLiveFile {
    /// Canonicalized path of the verified regular file.
    pub canonical_path: PathBuf,
    /// Bounded bytes read from the live file.
    pub bytes: Vec<u8>,
    /// Content revision of the bytes that were read.
    pub revision: ContentRevision,
    /// Whether the content was refreshed because it was stale.
    pub refreshed_from_stale: bool,
    /// The expected revision that was stale, when refreshed.
    pub previous_revision: Option<ContentRevision>,
    /// Whether live workspace authorization was actually checked.
    pub authorization_checked: bool,
}

/// Redact host-specific paths and user names from `input`.
///
/// This replaces occurrences of `USERPROFILE` and `HOME` (in forward-slash,
/// backslash, and `\\?\`-prefixed forms, ASCII case-insensitively) with
/// `<HOME>`, masks remaining common user-home path prefixes with `<HOME>`, and
/// masks `USERNAME` and `USER` (length >= 3, ASCII case-insensitively on
/// non-alphanumeric boundaries) with `<user>`.
pub fn redact_host_paths(input: &str) -> String {
    let mut out = input.to_string();

    let mut home_variants: Vec<String> = Vec::new();
    for key in ["USERPROFILE", "HOME"] {
        if let Ok(value) = std::env::var(key) {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                continue;
            }
            let forward = trimmed.replace('\\', "/");
            let backward = trimmed.replace('/', "\\");
            for base in [trimmed.to_string(), forward, backward] {
                if base.is_empty() {
                    continue;
                }
                home_variants.push(base.clone());
                home_variants.push(format!("\\\\?\\{}", base));
                home_variants.push(format!("//?/{}", base));
            }
        }
    }
    home_variants.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    home_variants.dedup();
    for variant in &home_variants {
        out = replace_ascii_case_insensitive(&out, variant, "<HOME>");
    }

    out = mask_home_prefixes(&out);

    let mut user_variants: Vec<String> = Vec::new();
    for key in ["USERNAME", "USER"] {
        if let Ok(value) = std::env::var(key) {
            let trimmed = value.trim();
            if trimmed.len() >= 3 {
                user_variants.push(trimmed.to_string());
            }
        }
    }
    user_variants.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    user_variants.dedup();
    for variant in &user_variants {
        out = replace_word_ascii_case_insensitive(&out, variant, "<user>");
    }

    out
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let hay: Vec<char> = haystack.chars().collect();
    let needle_lower: Vec<char> = needle.chars().map(|c| c.to_ascii_lowercase()).collect();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while i < hay.len() {
        if i + needle_lower.len() <= hay.len()
            && hay[i..i + needle_lower.len()]
                .iter()
                .zip(needle_lower.iter())
                .all(|(h, n)| h.to_ascii_lowercase() == *n)
        {
            out.push_str(replacement);
            i += needle_lower.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

fn replace_word_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let hay: Vec<char> = haystack.chars().collect();
    let needle_lower: Vec<char> = needle.chars().map(|c| c.to_ascii_lowercase()).collect();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while i < hay.len() {
        let end = i + needle_lower.len();
        let matches = end <= hay.len()
            && hay[i..end]
                .iter()
                .zip(needle_lower.iter())
                .all(|(h, n)| h.to_ascii_lowercase() == *n);
        let before_ok = i == 0 || !hay[i - 1].is_alphanumeric();
        let after_ok = end >= hay.len() || !hay[end].is_alphanumeric();
        if matches && before_ok && after_ok {
            out.push_str(replacement);
            i = end;
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

fn mask_home_prefixes(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let lower: Vec<char> = chars.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if let Some((replacement, end)) = match_home_prefix(&chars, &lower, i) {
            out.push_str(replacement);
            i = end;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn match_home_prefix(
    chars: &[char],
    lower: &[char],
    start: usize,
) -> Option<(&'static str, usize)> {
    let can_start = if start == 0 {
        true
    } else {
        let p = chars[start - 1];
        !p.is_alphanumeric() && p != '/' && p != '\\' && p != ':'
    };
    if !can_start {
        return None;
    }

    // Optional \\?\ or //?/ prefix followed by UNC or a drive user-home path.
    if start + 4 <= chars.len()
        && ((chars[start] == '\\' && chars[start + 1] == '\\')
            || (chars[start] == '/' && chars[start + 1] == '/'))
        && chars[start + 2] == '?'
        && (chars[start + 3] == '\\' || chars[start + 3] == '/')
    {
        if start + 8 <= chars.len()
            && lower[start + 4] == 'u'
            && lower[start + 5] == 'n'
            && lower[start + 6] == 'c'
            && (chars[start + 7] == '\\' || chars[start + 7] == '/')
        {
            if let Some(end) = match_unc_tail(chars, start + 8) {
                return Some(("<UNC>", end));
            }
        }
        if let Some(end) = match_drive_prefix(chars, lower, start + 4) {
            return Some(("<HOME>", end));
        }
    }

    // Plain UNC \\<host>\<share> (or //<host>/<share>).
    if start + 2 <= chars.len()
        && ((chars[start] == '\\' && chars[start + 1] == '\\')
            || (chars[start] == '/' && chars[start + 1] == '/'))
    {
        if let Some(end) = match_unc_tail(chars, start + 2) {
            return Some(("<UNC>", end));
        }
    }

    if let Some(end) = match_drive_prefix(chars, lower, start) {
        return Some(("<HOME>", end));
    }

    // /Users/<name>
    if start + 7 <= chars.len()
        && lower[start] == '/'
        && lower[start + 1] == 'u'
        && lower[start + 2] == 's'
        && lower[start + 3] == 'e'
        && lower[start + 4] == 'r'
        && lower[start + 5] == 's'
        && lower[start + 6] == '/'
    {
        if let Some(end) = consume_username(chars, start + 7) {
            return Some(("<HOME>", end));
        }
    }

    // /home/<name>
    if start + 6 <= chars.len()
        && lower[start] == '/'
        && lower[start + 1] == 'h'
        && lower[start + 2] == 'o'
        && lower[start + 3] == 'm'
        && lower[start + 4] == 'e'
        && lower[start + 5] == '/'
    {
        if let Some(end) = consume_username(chars, start + 6) {
            return Some(("<HOME>", end));
        }
    }

    // /root or /root/...
    if start + 5 <= chars.len()
        && lower[start] == '/'
        && lower[start + 1] == 'r'
        && lower[start + 2] == 'o'
        && lower[start + 3] == 'o'
        && lower[start + 4] == 't'
        && is_home_segment_end(chars, start + 5)
    {
        return Some(("<HOME>", start + 5));
    }

    // /private/var...
    if start + 12 <= chars.len()
        && lower[start] == '/'
        && lower[start + 1] == 'p'
        && lower[start + 2] == 'r'
        && lower[start + 3] == 'i'
        && lower[start + 4] == 'v'
        && lower[start + 5] == 'a'
        && lower[start + 6] == 't'
        && lower[start + 7] == 'e'
        && lower[start + 8] == '/'
        && lower[start + 9] == 'v'
        && lower[start + 10] == 'a'
        && lower[start + 11] == 'r'
        && is_home_segment_end(chars, start + 12)
    {
        return Some(("<PRIVATE_VAR>", start + 12));
    }

    // ~/
    if start + 1 < chars.len()
        && chars[start] == '~'
        && (chars[start + 1] == '/' || chars[start + 1] == '\\')
    {
        return Some(("<HOME>", start + 1));
    }

    // Drive-less \Users\<name>
    if start + 7 <= chars.len()
        && chars[start] == '\\'
        && lower[start + 1] == 'u'
        && lower[start + 2] == 's'
        && lower[start + 3] == 'e'
        && lower[start + 4] == 'r'
        && lower[start + 5] == 's'
        && chars[start + 6] == '\\'
    {
        if let Some(end) = consume_username(chars, start + 7) {
            return Some(("<HOME>", end));
        }
    }

    None
}

fn is_home_segment_end(chars: &[char], idx: usize) -> bool {
    if idx >= chars.len() {
        return true;
    }
    let c = chars[idx];
    !c.is_alphanumeric() && !matches!(c, '_' | '-' | '.')
}

fn match_unc_tail(chars: &[char], start: usize) -> Option<usize> {
    if start >= chars.len() || matches!(chars[start], '?' | '.') {
        return None;
    }
    let host_end = consume_username(chars, start)?;
    if host_end >= chars.len() {
        return None;
    }
    let sep = chars[host_end];
    if sep != '\\' && sep != '/' {
        return None;
    }
    consume_username(chars, host_end + 1)
}

fn match_drive_prefix(chars: &[char], lower: &[char], start: usize) -> Option<usize> {
    if start + 9 > chars.len() {
        return None;
    }
    if !lower[start].is_ascii_alphabetic() || lower[start + 1] != ':' {
        return None;
    }
    let sep1 = lower[start + 2];
    if sep1 != '\\' && sep1 != '/' {
        return None;
    }
    if lower[start + 3] != 'u'
        || lower[start + 4] != 's'
        || lower[start + 5] != 'e'
        || lower[start + 6] != 'r'
        || lower[start + 7] != 's'
    {
        return None;
    }
    let sep2 = lower[start + 8];
    if sep2 != '\\' && sep2 != '/' {
        return None;
    }
    consume_username(chars, start + 9)
}

fn consume_username(chars: &[char], start: usize) -> Option<usize> {
    let mut k = start;
    while k < chars.len() {
        let c = chars[k];
        if c == '\\'
            || c == '/'
            || c.is_whitespace()
            || matches!(c, '"' | '\'' | '<' | '>' | ':' | ';')
        {
            break;
        }
        k += 1;
    }
    if k > start {
        Some(k)
    } else {
        None
    }
}

fn is_symlink_or_reparse_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0000_0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn path_is_symlink_or_reparse(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => is_symlink_or_reparse_meta(&meta),
        Err(_) => false,
    }
}

fn normalize_for_match(path: &str) -> String {
    let mut s = path.to_string();
    if let Some(rest_ref) = s.strip_prefix("\\\\?\\").or_else(|| s.strip_prefix("//?/")) {
        let rest = rest_ref.to_string();
        let is_extended_unc = rest.as_bytes().get(0..4).is_some_and(|b| {
            b.get(0..3).is_some_and(|p| p.eq_ignore_ascii_case(b"unc"))
                && matches!(b.get(3), Some(b'\\' | b'/'))
        });
        if is_extended_unc {
            if let Some(tail) = rest.get(4..) {
                let mut combined = String::with_capacity(tail.len() + 2);
                combined.push_str("//");
                combined.push_str(tail);
                s = combined;
            }
        } else {
            s = rest;
        }
    }
    let mut out = s.replace('\\', "/");
    while out.ends_with('/') && out.len() > 1 && out != "//" {
        out.pop();
    }
    #[cfg(any(windows, target_os = "macos"))]
    out.make_ascii_lowercase();
    out
}

fn path_contains(root_norm: &str, target_norm: &str) -> bool {
    if root_norm.is_empty() || root_norm == "/" || root_norm == "//" {
        return false;
    }
    let b = root_norm.as_bytes();
    if (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        || (b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/')
    {
        return false;
    }
    target_norm == root_norm
        || target_norm
            .strip_prefix(root_norm)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(target_os = "macos")]
pub(crate) fn is_macos_system_root_symlink(ancestor: &Path, full_path: &Path) -> bool {
    if ancestor == full_path {
        return false;
    }
    let expected = match ancestor.to_str() {
        Some("/var") => "private/var",
        Some("/tmp") => "private/tmp",
        Some("/etc") => "private/etc",
        _ => return false,
    };
    fs::read_link(ancestor)
        .map(|target| target == Path::new(expected) || target == Path::new("/").join(expected))
        .unwrap_or(false)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn is_macos_system_root_symlink(_ancestor: &Path, _full_path: &Path) -> bool {
    false
}

/// Validate that neither `path` nor any existing ancestor between `path` and
/// `stop_at` is a symbolic link or Windows reparse point.
///
/// When `stop_at` is supplied, components above it are not inspected, so
/// platform aliases such as macOS `/var` -> `/private/var` do not produce
/// false positives. The `stop_at` path itself is still checked if it exists.
pub fn validate_no_symlink_or_reparse_in_chain(
    path: &Path,
    stop_at: Option<&Path>,
) -> Result<(), AgentGuardError> {
    if let Some(stop) = stop_at {
        match fs::symlink_metadata(stop) {
            Ok(meta) if is_symlink_or_reparse_meta(&meta) => {
                return Err(AgentGuardError::new(
                    AgentGuardErrorCode::SymlinkOrNonRegular,
                    "path contains a symlink or reparse point in its ancestor chain",
                ));
            }
            _ => {}
        }

        if let Ok(rel) = path.strip_prefix(stop) {
            let mut cur = stop.to_path_buf();
            for component in rel.components() {
                cur.push(component.as_os_str());
                if matches!(component, std::path::Component::Normal(_)) {
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) if is_symlink_or_reparse_meta(&meta) => {
                            return Err(AgentGuardError::new(
                                AgentGuardErrorCode::SymlinkOrNonRegular,
                                "path contains a symlink or reparse point in its ancestor chain",
                            ));
                        }
                        _ => {}
                    }
                }
            }
            return Ok(());
        }
    }

    let mut cur = std::path::PathBuf::new();
    let mut saw_normal = false;
    for component in path.components() {
        cur.push(component.as_os_str());
        if matches!(component, std::path::Component::Normal(_)) {
            saw_normal = true;
        }
        if saw_normal {
            match fs::symlink_metadata(&cur) {
                Ok(meta)
                    if is_symlink_or_reparse_meta(&meta)
                        && !is_macos_system_root_symlink(&cur, path) =>
                {
                    return Err(AgentGuardError::new(
                        AgentGuardErrorCode::SymlinkOrNonRegular,
                        "path contains a symlink or reparse point in its ancestor chain",
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Verify that a live file is authorized for agent access and is fresh.
///
/// The path must be a regular file (not a symlink, Windows reparse point, or
/// non-file). When live authorization is requested or implied by the presence
/// of workspace registry/pending-removal state, the canonical path must be
/// inside a registered, non-paused, non-archived workspace project and must not
/// be pending removal or excluded by no-scan rules. Finally, the file is read
/// with a bounded size limit and checked against `opts.expected_revision`.
pub fn verify_live_file_authorization_and_freshness(
    path: &Path,
    opts: &LiveFileGuardOptions<'_>,
) -> Result<VerifiedLiveFile, AgentGuardError> {
    verify_live_file_authorization_and_freshness_under_root(path, None, opts)
}

/// Verify that a live file is authorized for agent access, is fresh, and stays
/// beneath `allowed_root` when one is supplied.
///
/// The path must be a regular file (not a symlink, Windows reparse point, or
/// non-file). When `allowed_root` is supplied, neither the file nor the root
/// may traverse symlinks or reparse points, and the canonical file path must
/// remain inside the canonical root. When live authorization is requested or
/// implied by the presence of workspace registry/pending-removal state, the
/// canonical path must be inside a registered, online, non-paused workspace
/// project and must not be pending removal or excluded by no-scan rules.
/// Finally, the file is read with a bounded size limit and checked against
/// `opts.expected_revision`.
pub fn verify_live_file_authorization_and_freshness_under_root(
    path: &Path,
    allowed_root: Option<&Path>,
    opts: &LiveFileGuardOptions<'_>,
) -> Result<VerifiedLiveFile, AgentGuardError> {
    validate_no_symlink_or_reparse_in_chain(path, allowed_root)?;

    let meta = fs::symlink_metadata(path).map_err(|e| {
        AgentGuardError::new(
            AgentGuardErrorCode::IoError,
            format!("failed to stat live file: {e}"),
        )
    })?;
    if is_symlink_or_reparse_meta(&meta) || !meta.file_type().is_file() {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::SymlinkOrNonRegular,
            "live file must be a regular file and must not be a symlink or reparse point",
        ));
    }

    let canonical_path = fs::canonicalize(path).map_err(|e| {
        AgentGuardError::new(
            AgentGuardErrorCode::IoError,
            format!("failed to canonicalize live file: {e}"),
        )
    })?;
    let canonical_meta = fs::symlink_metadata(&canonical_path).map_err(|e| {
        AgentGuardError::new(
            AgentGuardErrorCode::IoError,
            format!("failed to stat canonical live file: {e}"),
        )
    })?;
    if is_symlink_or_reparse_meta(&canonical_meta) || !canonical_meta.file_type().is_file() {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::SymlinkOrNonRegular,
            "canonical live file target must be a regular file and must not be a symlink or reparse point",
        ));
    }

    if let Some(root) = allowed_root {
        let root_meta = fs::symlink_metadata(root).map_err(|e| {
            AgentGuardError::new(
                AgentGuardErrorCode::IoError,
                format!("failed to stat allowed root: {e}"),
            )
        })?;
        if is_symlink_or_reparse_meta(&root_meta) || !root_meta.is_dir() {
            return Err(AgentGuardError::new(
                AgentGuardErrorCode::SymlinkOrNonRegular,
                "allowed root must be a directory and must not be a symlink or reparse point",
            ));
        }

        let canon_root = fs::canonicalize(root).map_err(|e| {
            AgentGuardError::new(
                AgentGuardErrorCode::IoError,
                format!("failed to canonicalize allowed root: {e}"),
            )
        })?;
        let canon_root_meta = fs::symlink_metadata(&canon_root).map_err(|e| {
            AgentGuardError::new(
                AgentGuardErrorCode::IoError,
                format!("failed to stat canonical allowed root: {e}"),
            )
        })?;
        if is_symlink_or_reparse_meta(&canon_root_meta) {
            return Err(AgentGuardError::new(
                AgentGuardErrorCode::SymlinkOrNonRegular,
                "canonical allowed root must not be a symlink or reparse point",
            ));
        }

        let canon_root_norm = normalize_for_match(&canon_root.to_string_lossy());
        let canonical_norm = normalize_for_match(&canonical_path.to_string_lossy());
        if !path_contains(&canon_root_norm, &canonical_norm) {
            return Err(AgentGuardError::new(
                AgentGuardErrorCode::AuthorizationDenied,
                "path escapes authorized root",
            ));
        }
    }

    #[cfg(feature = "directory")]
    let mut authorization_checked = false;
    #[cfg(not(feature = "directory"))]
    let authorization_checked = false;
    if let Some(state_dir) = opts.state_dir {
        let registry_file = state_dir.join("workspace_registry.json");
        let pending_file = state_dir.join("pending_removals.json");
        if opts.require_registered || registry_file.exists() || pending_file.exists() {
            if path_is_symlink_or_reparse(state_dir)
                || path_is_symlink_or_reparse(&registry_file)
                || path_is_symlink_or_reparse(&pending_file)
            {
                return Err(AgentGuardError::new(
                    AgentGuardErrorCode::AuthorizationDenied,
                    "workspace state files must not be symlinks or reparse points",
                ));
            }

            #[cfg(not(feature = "directory"))]
            {
                return Err(AgentGuardError::new(
                    AgentGuardErrorCode::FeatureUnavailable,
                    "directory feature required for live workspace authorization",
                ));
            }

            #[cfg(feature = "directory")]
            {
                use std::collections::BTreeMap;

                use crate::workspace_lifecycle::{ExclusionKind, MountState, WorkspaceRegistry};

                let canonical_norm = normalize_for_match(&canonical_path.to_string_lossy());

                if pending_file.exists() {
                    let pending_contents = fs::read_to_string(&pending_file).map_err(|e| {
                        AgentGuardError::new(
                            AgentGuardErrorCode::AuthorizationDenied,
                            format!("failed to read pending removals: {e}"),
                        )
                    })?;
                    let removals: BTreeMap<String, String> =
                        serde_json::from_str(&pending_contents).map_err(|e| {
                            AgentGuardError::new(
                                AgentGuardErrorCode::AuthorizationDenied,
                                format!("invalid pending_removals.json: {e}"),
                            )
                        })?;
                    for root_path in removals.values() {
                        let mut candidates = vec![normalize_for_match(root_path)];
                        if let Ok(canon) = fs::canonicalize(root_path) {
                            candidates.push(normalize_for_match(&canon.to_string_lossy()));
                        }
                        if candidates
                            .iter()
                            .any(|candidate| path_contains(candidate, &canonical_norm))
                        {
                            return Err(AgentGuardError::new(
                                AgentGuardErrorCode::ProjectRemoved,
                                "project containing live file has been marked for removal",
                            ));
                        }
                    }
                }

                let registry = WorkspaceRegistry::load_or_default(&registry_file).map_err(|e| {
                    AgentGuardError::new(
                        AgentGuardErrorCode::AuthorizationDenied,
                        format!("failed to load workspace registry: {e}"),
                    )
                })?;

                let mut best_root: Option<String> = None;
                let mut best_project = None;
                for project in registry.projects.iter() {
                    let mut candidates =
                        vec![normalize_for_match(&project.root_path.to_string_lossy())];
                    if let Ok(canon) = fs::canonicalize(&project.root_path) {
                        candidates.push(normalize_for_match(&canon.to_string_lossy()));
                    }
                    for candidate in candidates {
                        if path_contains(&candidate, &canonical_norm) {
                            let is_longer = best_root
                                .as_ref()
                                .is_none_or(|current| candidate.len() > current.len());
                            if is_longer {
                                best_root = Some(candidate);
                                best_project = Some(project);
                            }
                        }
                    }
                }

                let (project, root_norm) = match (best_project, best_root) {
                    (Some(project), Some(root)) => (project, root),
                    _ => {
                        return Err(AgentGuardError::new(
                            AgentGuardErrorCode::AuthorizationDenied,
                            "live file path is not under any registered workspace project root",
                        ));
                    }
                };

                if project.paused {
                    return Err(AgentGuardError::new(
                        AgentGuardErrorCode::ProjectPaused,
                        "workspace project containing live file is paused",
                    ));
                }
                if project.mount_state != MountState::Online {
                    return Err(AgentGuardError::new(
                        AgentGuardErrorCode::ProjectArchived,
                        "workspace project containing live file is not online",
                    ));
                }

                let patterns: Vec<String> = project
                    .rules
                    .iter()
                    .filter(|rule| rule.enabled && rule.kind == ExclusionKind::NoScan)
                    .map(|rule| rule.pattern.clone())
                    .collect();
                let rel_path = canonical_norm
                    .strip_prefix(&root_norm)
                    .unwrap_or("")
                    .trim_start_matches('/')
                    .to_string();
                if crate::fts5_search::is_full_root_excluded(&patterns)
                    || crate::fts5_search::is_excluded_rel(&rel_path, &patterns)
                {
                    return Err(AgentGuardError::new(
                        AgentGuardErrorCode::ExcludedByNoScan,
                        "live file is excluded by a no-scan rule",
                    ));
                }

                authorization_checked = true;
            }
        }
    }

    if meta.len() > opts.max_bytes {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::IoError,
            "live file exceeds the maximum allowed size",
        ));
    }
    let file = fs::File::open(&canonical_path).map_err(|e| {
        AgentGuardError::new(
            AgentGuardErrorCode::IoError,
            format!("failed to open live file: {e}"),
        )
    })?;
    let mut bytes = Vec::new();
    let mut handle = file.take(opts.max_bytes.saturating_add(1));
    handle.read_to_end(&mut bytes).map_err(|e| {
        AgentGuardError::new(
            AgentGuardErrorCode::IoError,
            format!("failed to read live file: {e}"),
        )
    })?;
    if bytes.len() as u64 > opts.max_bytes {
        return Err(AgentGuardError::new(
            AgentGuardErrorCode::IoError,
            "live file exceeds the maximum allowed size",
        ));
    }

    let actual = ContentRevision::of_bytes(&bytes);
    let (refreshed_from_stale, previous_revision) = match opts.expected_revision {
        Some(expected) if actual != *expected => match opts.stale_policy {
            StaleRevisionPolicy::Reject => {
                return Err(AgentGuardError::stale(
                    "content revision changed since observation",
                    expected.as_str(),
                    actual.as_str(),
                ));
            }
            StaleRevisionPolicy::Refresh => (true, Some(expected.clone())),
        },
        _ => (false, None),
    };

    Ok(VerifiedLiveFile {
        canonical_path,
        bytes,
        revision: actual,
        refreshed_from_stale,
        previous_revision,
        authorization_checked,
    })
}

/// Options controlling agent-context extraction and sensitive-span redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRedactionOptions {
    /// Whether sensitive spans are scanned and redacted before text is returned.
    pub redact_secrets: bool,
    /// Optional directory containing OCR model files for PDF extraction.
    pub ocr_model_dir: Option<std::path::PathBuf>,
    /// Optional cap on image pixels processed during OCR.
    pub ocr_max_image_pixels: Option<u64>,
    /// Optional cap on images processed per PDF page.
    pub ocr_max_images_per_page: Option<usize>,
}

impl Default for AgentRedactionOptions {
    fn default() -> Self {
        Self {
            redact_secrets: true,
            ocr_model_dir: None,
            ocr_max_image_pixels: None,
            ocr_max_images_per_page: None,
        }
    }
}

/// Redacted, extractable text produced from an agent-context artifact.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RedactedAgentContent {
    /// Extracted visible text after optional redaction.
    pub text: String,
    /// Whether the artifact was structurally sanitized before extraction.
    pub sanitized_before_redaction: bool,
    /// Whether extraction could not cover the whole artifact.
    pub coverage_incomplete: bool,
    /// Number of sensitive spans (or structural findings) redacted from the text.
    pub redacted_finding_count: usize,
    /// Optional human-readable summary of stripped structural parts.
    pub stripped_summary: Option<String>,
    /// Redacted diagnostics produced during extraction.
    pub diagnostics: Vec<String>,
}

/// Redact multi-line PEM private key blocks, returning the rewritten text and block count.
fn redact_pem_blocks(text: &str) -> (String, usize, bool) {
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut unterminated = false;
    let mut remainder = text;
    loop {
        let Some(begin_idx) = remainder.find("-----BEGIN ") else {
            out.push_str(remainder);
            break;
        };
        let Some(after_begin) = remainder.get(begin_idx..) else {
            out.push_str(remainder);
            break;
        };
        let header_line_end = after_begin.find('\n');
        let header_line = match header_line_end {
            Some(index) => after_begin.get(..index).unwrap_or(after_begin),
            None => after_begin,
        };
        if !header_line.contains("PRIVATE KEY-----") {
            let copy_len = begin_idx + "-----BEGIN ".len();
            out.push_str(remainder.get(..copy_len).unwrap_or(remainder));
            remainder = remainder.get(copy_len..).unwrap_or("");
            continue;
        }
        let search_start = header_line_end
            .map(|index| index + 1)
            .unwrap_or(after_begin.len());
        let Some(after_header) = after_begin.get(search_start..) else {
            out.push_str(remainder);
            break;
        };

        let end_rel = after_header.find("-----END ");
        let next_begin_rel = after_header.find("-----BEGIN ");
        let valid_end = end_rel.and_then(|end_idx| {
            if next_begin_rel.map(|next| next < end_idx).unwrap_or(false) {
                return None;
            }
            let after_end = after_header.get(end_idx..)?;
            let end_line_end = after_end.find('\n').unwrap_or(after_end.len());
            let end_line = after_end.get(..end_line_end)?;
            if end_line.contains("PRIVATE KEY-----") {
                Some(end_idx + end_line_end)
            } else {
                None
            }
        });

        out.push_str(remainder.get(..begin_idx).unwrap_or(""));
        if let Some(block_end_rel) = valid_end {
            out.push_str("[REDACTED:private_key_pem]");
            count += 1;
            let advance = begin_idx + search_start + block_end_rel;
            remainder = remainder.get(advance..).unwrap_or("");
        } else {
            out.push_str("[REDACTED:private_key_pem_unterminated]");
            count += 1;
            unterminated = true;
            let advance = match next_begin_rel {
                Some(next_begin) => begin_idx + search_start + next_begin,
                None => remainder.len(),
            };
            remainder = remainder.get(advance..).unwrap_or("");
        }
    }
    (out, count, unterminated)
}

fn redact_sensitive_spans_detailed(text: &str) -> (String, usize, bool, Vec<String>) {
    let (mut working, mut count, unterminated_pem) = redact_pem_blocks(text);
    let mut incomplete = false;
    let mut diagnostics = Vec::new();
    if unterminated_pem {
        incomplete = true;
        diagnostics.push(
            "unterminated or mismatched PEM private key block redacted fail-closed".to_string(),
        );
    }

    let mut raw_secrets: Vec<String> = Vec::new();
    let findings =
        crate::leak_text_scan::scan_text_for_leaks("agent_context", &working, &mut raw_secrets);
    if raw_secrets.len() != findings.len() {
        incomplete = true;
        diagnostics.push(
            "sensitive span scanner raw/finding count mismatch; coverage marked incomplete"
                .to_string(),
        );
    }

    let mut pairs: Vec<(String, String)> = Vec::new();
    for (index, finding) in findings.iter().enumerate() {
        let raw = raw_secrets
            .get(index)
            .map(String::as_str)
            .unwrap_or_default();
        if raw.is_empty() {
            incomplete = true;
            diagnostics.push(format!(
                "sensitive span finding {} missing raw match; coverage marked incomplete",
                finding.category.name()
            ));
            continue;
        }
        if raw.starts_with("[REDACTED:") {
            continue;
        }
        pairs.push((raw.to_string(), finding.category.name().to_string()));
    }
    pairs.sort_by(|left, right| {
        right
            .0
            .len()
            .cmp(&left.0.len())
            .then_with(|| left.0.cmp(&right.0))
    });
    pairs.dedup();

    for (raw, category) in &pairs {
        if raw.is_empty() {
            continue;
        }
        let parts: Vec<&str> = working.split(raw.as_str()).collect();
        let occurrences = parts.len().saturating_sub(1);
        if occurrences > 0 {
            working = parts.join(&format!("[REDACTED:{category}]"));
            count += occurrences;
        }
    }

    (working, count, incomplete, diagnostics)
}

/// Redact sensitive spans in `text`, returning the redacted text and replacement count.
pub fn redact_sensitive_spans_in_text(text: &str) -> (String, usize) {
    let (redacted, count, _, _) = redact_sensitive_spans_detailed(text);
    (redacted, count)
}

fn fail_closed_extraction(diagnostic: String, sanitized: bool) -> RedactedAgentContent {
    RedactedAgentContent {
        text: String::new(),
        sanitized_before_redaction: sanitized,
        coverage_incomplete: true,
        redacted_finding_count: 0,
        stripped_summary: None,
        diagnostics: vec![diagnostic],
    }
}

fn ooxml_receipt_blocked(
    logical_name: &str,
    receipt: &crate::outbound_leak_gate::SanitizedOoxmlReceipt,
) -> bool {
    use crate::leak_detectors::LeakCategory;

    let report = &receipt.verification_report;
    let is_macro_free_xlsm = receipt.source_format == "xlsm"
        && !receipt.contains_macros
        && report.proof_bundle.errors.is_empty()
        && receipt.unreferenced_shared_strings == 0
        && receipt.uncached_baked_cells.is_empty()
        && receipt.error_baked_cells.is_empty();

    let mut has_top_level_xlsm_notice = false;
    for finding in &report.findings {
        if finding.category.is_hidden_content_category()
            || matches!(finding.category, LeakCategory::UncoveredArchiveBudget)
        {
            return true;
        }
        if matches!(
            finding.category,
            LeakCategory::UnsupportedOrUnverifiedFormat
        ) {
            if is_macro_free_xlsm && finding.location == redact_host_paths(logical_name) {
                has_top_level_xlsm_notice = true;
            } else {
                return true;
            }
        }
    }

    if receipt.contains_macros
        || receipt.source_format == "pptm"
        || !report.proof_bundle.errors.is_empty()
        || receipt.unreferenced_shared_strings > 0
        || !receipt.uncached_baked_cells.is_empty()
        || !receipt.error_baked_cells.is_empty()
    {
        return true;
    }

    if report.coverage_incomplete || !report.proof_bundle.coverage_complete {
        return !(is_macro_free_xlsm && has_top_level_xlsm_notice);
    }

    false
}

fn is_safe_plaintext_extension(ext: &str) -> bool {
    matches!(
        ext,
        "" | "txt"
            | "md"
            | "markdown"
            | "csv"
            | "tsv"
            | "json"
            | "jsonl"
            | "yaml"
            | "yml"
            | "toml"
            | "ini"
            | "cfg"
            | "conf"
            | "log"
            | "rs"
            | "py"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "go"
            | "java"
            | "c"
            | "h"
            | "cpp"
            | "hpp"
            | "cc"
            | "hh"
            | "cs"
            | "rb"
            | "php"
            | "sh"
            | "bash"
            | "zsh"
            | "ps1"
            | "sql"
            | "css"
            | "scss"
            | "less"
            | "dockerfile"
            | "makefile"
            | "gradle"
            | "properties"
            | "env"
            | "gitignore"
            | "editorconfig"
            | "lock"
            | "rst"
            | "adoc"
            | "tf"
            | "hcl"
            | "proto"
            | "graphql"
            | "gql"
            | "lua"
            | "swift"
            | "kt"
            | "kts"
            | "scala"
            | "r"
            | "m"
            | "mm"
            | "zig"
            | "nim"
            | "ex"
            | "exs"
            | "erl"
            | "hs"
            | "ml"
            | "mli"
            | "clj"
            | "dart"
            | "vue"
            | "svelte"
    )
}

/// Extract visible agent text from an artifact, sanitizing OOXML and redacting secrets.
pub fn extract_redacted_agent_text(
    logical_name: &str,
    bytes: &[u8],
    opts: &AgentRedactionOptions,
) -> RedactedAgentContent {
    let extension = std::path::Path::new(logical_name)
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();

    let is_ooxml_ext = matches!(
        extension.as_str(),
        "docx" | "xlsx" | "xlsm" | "pptx" | "pptm"
    );
    let is_ooxml = is_ooxml_ext
        || (bytes.starts_with(b"PK\x03\x04")
            && (diff_formats::document::is_pptx_package(bytes)
                || diff_formats::archive::scan_archive_members(
                    bytes,
                    &diff_formats::archive::ArchiveLimits::default(),
                )
                .members
                .iter()
                .any(|member| {
                    matches!(
                        member.path.as_str(),
                        "word/document.xml" | "xl/workbook.xml" | "ppt/presentation.xml"
                    )
                })));

    if is_ooxml {
        let sanitize_options = crate::outbound_leak_gate::OoxmlSanitizeOptions::default();
        let (sanitized_bytes, receipt) = match crate::outbound_leak_gate::sanitize_ooxml_bytes(
            logical_name,
            bytes,
            &sanitize_options,
        ) {
            Ok(pair) => pair,
            Err(error) => {
                return fail_closed_extraction(
                    redact_host_paths(&format!("ooxml sanitization failed: {error}")),
                    true,
                );
            }
        };

        if ooxml_receipt_blocked(logical_name, &receipt) {
            return fail_closed_extraction(
                redact_host_paths("ooxml sanitization blocked: hidden or unverifiable structure"),
                true,
            );
        }

        let limits = diff_formats::document::DocumentExtractLimits::default();
        let (visible_text, mut coverage_incomplete) =
            if matches!(receipt.source_format.as_str(), "xlsx" | "xlsm") {
                let workbook = match diff_formats::xlsx::read_workbook(
                    &sanitized_bytes,
                    &diff_formats::xlsx::XlsxLimits::default(),
                    diff_formats::xlsx::XlsxSide::Left,
                ) {
                    Ok(value) => value,
                    Err(error) => {
                        return fail_closed_extraction(
                            redact_host_paths(&format!("xlsx extraction failed: {error}")),
                            true,
                        );
                    }
                };
                let mut sheet_chunks: Vec<String> = Vec::new();
                for sheet in &workbook.sheets {
                    let mut lines: Vec<String> = vec![format!("[Sheet: {}]", sheet.name)];
                    let mut rows: std::collections::BTreeMap<
                        usize,
                        Vec<&diff_formats::xlsx::Cell>,
                    > = std::collections::BTreeMap::new();
                    for cell in &sheet.cells {
                        rows.entry(cell.row).or_default().push(cell);
                    }
                    for (_row, mut cells) in rows {
                        cells.sort_by_key(|cell| cell.col);
                        let rendered = cells
                            .iter()
                            .filter_map(|cell| cell.display_value())
                            .collect::<Vec<_>>()
                            .join("\t");
                        if !rendered.trim().is_empty() {
                            lines.push(rendered);
                        }
                    }
                    sheet_chunks.push(lines.join("\n"));
                }
                (
                    sheet_chunks.join("\n\n"),
                    receipt.verification_report.coverage_incomplete,
                )
            } else if receipt.source_format == "pptx" {
                let extraction =
                    match diff_formats::document::extract_pptx_parts(&sanitized_bytes, &limits) {
                        Ok(value) => value,
                        Err(error) => {
                            return fail_closed_extraction(
                                redact_host_paths(&format!("pptx extraction failed: {error}")),
                                true,
                            );
                        }
                    };
                let incomplete = extraction.truncated
                    || !matches!(
                        extraction.coverage,
                        diff_formats::document::DocumentCoverage::Complete
                    );
                let text = extraction
                    .parts
                    .iter()
                    .filter(|part| {
                        part.part_name
                            .to_ascii_lowercase()
                            .starts_with("ppt/slides/")
                    })
                    .map(|part| part.visible_text.trim())
                    .filter(|value| !value.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n\n");
                (text, incomplete)
            } else {
                let extraction =
                    match diff_formats::document::extract_docx_parts(&sanitized_bytes, &limits) {
                        Ok(value) => value,
                        Err(error) => {
                            return fail_closed_extraction(
                                redact_host_paths(&format!("docx extraction failed: {error}")),
                                true,
                            );
                        }
                    };
                let incomplete = extraction.truncated
                    || !matches!(
                        extraction.coverage,
                        diff_formats::document::DocumentCoverage::Complete
                    );
                let text = extraction
                    .parts
                    .iter()
                    .map(|part| part.visible_text.trim())
                    .filter(|value| !value.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n\n");
                (text, incomplete)
            };

        let stripped_summary = Some(format!(
            "format={} removed_parts={} comments={} revisions={} hidden_sheets={} speaker_notes={}",
            receipt.source_format,
            receipt.removed_parts.len(),
            receipt.stripped_comment_elements,
            receipt.stripped_tracked_revisions,
            receipt.stripped_hidden_sheets.len(),
            receipt.stripped_speaker_notes
        ));

        if receipt.source_format == "xlsm" {
            coverage_incomplete = true;
        }

        let (text, redacted_finding_count, redact_incomplete, redact_diags) = if opts.redact_secrets
        {
            redact_sensitive_spans_detailed(&visible_text)
        } else {
            (visible_text, 0, false, Vec::new())
        };
        coverage_incomplete |= redact_incomplete;
        let mut diagnostics: Vec<String> = Vec::new();
        diagnostics.extend(redact_diags);

        return RedactedAgentContent {
            text,
            sanitized_before_redaction: true,
            coverage_incomplete,
            redacted_finding_count,
            stripped_summary,
            diagnostics,
        };
    }

    if extension == "pdf" || bytes.starts_with(b"%PDF-") {
        let mut ocr_config = diff_formats::ocr::OcrConfig::default();
        if let Some(model_dir) = &opts.ocr_model_dir {
            ocr_config.model_dir = Some(model_dir.clone());
        }
        if let Some(max_pixels) = opts.ocr_max_image_pixels {
            ocr_config.max_image_pixels = max_pixels.max(1);
        }
        if let Some(max_images) = opts.ocr_max_images_per_page {
            ocr_config.max_images_per_page = max_images.max(1);
        }

        let mut diagnostics: Vec<String> = Vec::new();
        let mut coverage_incomplete = false;
        let mut page_chunks: Vec<String> = Vec::new();
        match diff_formats::document::try_extract_pdf_pages_with_hybrid_ocr(
            bytes,
            &diff_formats::document::DocumentExtractLimits::default(),
            &ocr_config,
        ) {
            Ok(pages) => {
                if pages.is_empty() {
                    coverage_incomplete = true;
                    diagnostics.push("pdf extraction produced no pages".to_string());
                }
                for page in &pages {
                    let trimmed = page.text.trim();
                    if !trimmed.is_empty() {
                        page_chunks.push(trimmed.to_string());
                    }
                    if page.undecodable {
                        coverage_incomplete = true;
                        let detail = page
                            .diagnostic
                            .as_deref()
                            .map(str::trim)
                            .filter(|value| !value.is_empty());
                        let message = match detail {
                            Some(value) => redact_host_paths(&format!("{}: {}", page.scope, value)),
                            None => format!("{}: pdf page is undecodable", page.scope),
                        };
                        diagnostics.push(message);
                    }
                }
            }
            Err(error) => {
                coverage_incomplete = true;
                diagnostics.push(redact_host_paths(&format!(
                    "pdf extraction failed: {error}"
                )));
            }
        }

        let visible_text = page_chunks.join("\n\n");
        let (text, redacted_finding_count, redact_incomplete, redact_diags) = if opts.redact_secrets
        {
            redact_sensitive_spans_detailed(&visible_text)
        } else {
            (visible_text, 0, false, Vec::new())
        };
        coverage_incomplete |= redact_incomplete;
        diagnostics.extend(redact_diags);

        return RedactedAgentContent {
            text,
            sanitized_before_redaction: false,
            coverage_incomplete,
            redacted_finding_count,
            stripped_summary: None,
            diagnostics,
        };
    }

    if extension == "doc" || diff_formats::document::is_legacy_doc_package(bytes) {
        let mut diagnostics: Vec<String> = Vec::new();
        let mut part_chunks: Vec<String> = Vec::new();
        let mut coverage_incomplete = match diff_formats::document::extract_doc_parts(
            bytes,
            &diff_formats::document::DocumentExtractLimits::default(),
        ) {
            Ok(extraction) => {
                for part in &extraction.parts {
                    let trimmed = part.visible_text.trim();
                    if !trimmed.is_empty() {
                        part_chunks.push(trimmed.to_string());
                    }
                }
                extraction.truncated
                    || !matches!(
                        extraction.coverage,
                        diff_formats::document::DocumentCoverage::Complete
                    )
            }
            Err(error) => {
                diagnostics.push(redact_host_paths(&format!(
                    "legacy doc extraction failed: {error}"
                )));
                true
            }
        };

        let visible_text = part_chunks.join("\n\n");
        let (text, redacted_finding_count, redact_incomplete, redact_diags) = if opts.redact_secrets
        {
            redact_sensitive_spans_detailed(&visible_text)
        } else {
            (visible_text, 0, false, Vec::new())
        };
        coverage_incomplete |= redact_incomplete;
        diagnostics.extend(redact_diags);

        return RedactedAgentContent {
            text,
            sanitized_before_redaction: false,
            coverage_incomplete,
            redacted_finding_count,
            stripped_summary: None,
            diagnostics,
        };
    }

    let binary_extensions = [
        "png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "xls", "ppt", "odt", "ods",
        "odp", "7z", "rar", "zip", "tar", "gz", "tgz", "dsvault", "dskv", "ds", "exe", "dll", "so",
        "dylib", "bin",
    ];
    let is_known_binary = binary_extensions.contains(&extension.as_str());
    if is_known_binary || bytes.contains(&0) || std::str::from_utf8(bytes).is_err() {
        return fail_closed_extraction(
            "unsupported or binary format cannot be safely extracted".to_string(),
            false,
        );
    }

    let visible_text = match std::str::from_utf8(bytes) {
        Ok(value) => value,
        Err(_) => {
            return fail_closed_extraction(
                "unsupported or binary format cannot be safely extracted".to_string(),
                false,
            );
        }
    };

    let mut coverage_incomplete = false;
    let mut diagnostics: Vec<String> = Vec::new();
    if !is_safe_plaintext_extension(&extension) {
        coverage_incomplete = true;
        diagnostics.push(
            "unparsed structured markup/document format; hidden markup may remain".to_string(),
        );
    }

    let (text, redacted_finding_count, redact_incomplete, redact_diags) = if opts.redact_secrets {
        redact_sensitive_spans_detailed(visible_text)
    } else {
        (visible_text.to_string(), 0, false, Vec::new())
    };
    coverage_incomplete |= redact_incomplete;
    diagnostics.extend(redact_diags);

    RedactedAgentContent {
        text,
        sanitized_before_redaction: false,
        coverage_incomplete,
        redacted_finding_count,
        stripped_summary: None,
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_freshness_detects_same_size_same_mtime_overwrite() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diff_sdk_freshness_{}_{}.bin",
            std::process::id(),
            unique
        ));

        std::fs::write(&path, b"AAAA").unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let original_modified = metadata.modified().unwrap();

        let initial = super::verify_live_file_authorization_and_freshness(
            &path,
            &LiveFileGuardOptions {
                stale_policy: StaleRevisionPolicy::Reject,
                ..Default::default()
            },
        )
        .expect("initial verification should succeed");
        assert_eq!(&initial.bytes[..], &b"AAAA"[..]);

        std::fs::write(&path, b"BBBB").unwrap();
        let handle = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        handle.set_modified(original_modified).unwrap();
        drop(handle);

        let reject = super::verify_live_file_authorization_and_freshness(
            &path,
            &LiveFileGuardOptions {
                expected_revision: Some(&initial.revision),
                stale_policy: StaleRevisionPolicy::Reject,
                ..Default::default()
            },
        );
        let err = reject.expect_err("overwrite with identical size and mtime must be rejected");
        assert_eq!(err.code, AgentGuardErrorCode::StaleContentRevision);

        let refreshed = super::verify_live_file_authorization_and_freshness(
            &path,
            &LiveFileGuardOptions {
                expected_revision: Some(&initial.revision),
                stale_policy: StaleRevisionPolicy::Refresh,
                ..Default::default()
            },
        )
        .expect("refresh policy must accept stale content");
        assert!(refreshed.refreshed_from_stale);
        assert_eq!(&refreshed.bytes[..], &b"BBBB"[..]);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn redact_host_paths_masks_unix_and_windows_paths() {
        let unix = redact_host_paths("failed at /home/alice/secret/file.txt during scan");
        assert!(
            !unix.contains("/home/alice/secret"),
            "unix path leaked: {unix}"
        );
        assert!(unix.contains("<HOME>"), "expected home marker: {unix}");

        #[cfg(windows)]
        {
            let windows = redact_host_paths(r"failed at \\?\C:\Users\alice\secret.txt during scan");
            assert!(!windows.contains("alice"), "windows path leaked: {windows}");
            assert!(
                windows.contains("<HOME>"),
                "expected home marker: {windows}"
            );
        }
    }

    #[test]
    fn redact_sensitive_spans_masks_dynamic_tokens_and_preserves_prose() {
        let token = format!("{}_{}_{}", "sk", "live", "CanaryUnit998877");
        let pem_begin = format!("{}{}", "-----BEGIN RSA ", "PRIVATE KEY-----");
        let pem_end = format!("{}{}", "-----END RSA ", "PRIVATE KEY-----");
        let input = format!(
            "Clause A amount 100 and 30 for BODY_SECRET_VALUE_4242.\nToken: {token}\n{pem_begin}\nMIIBOgIBAAJBAK\n{pem_end}\nDone."
        );

        let (redacted, count) = redact_sensitive_spans_in_text(&input);
        assert!(count >= 1, "expected at least one redacted span");
        assert!(
            !redacted.contains(&token),
            "token was not redacted: {redacted}"
        );
        assert!(
            redacted.contains("[REDACTED:private_key_pem]"),
            "expected pem marker: {redacted}"
        );
        assert!(
            redacted.contains("Clause A"),
            "prose was altered: {redacted}"
        );
        assert!(redacted.contains("100"), "number was altered: {redacted}");
        assert!(
            redacted.contains("BODY_SECRET_VALUE_4242"),
            "benign identifier was altered: {redacted}"
        );
    }

    #[test]
    fn binary_bytes_fail_closed_with_coverage_incomplete() {
        let opts = AgentRedactionOptions::default();
        let content = extract_redacted_agent_text("blob.bin", &[0u8, 1, 2, 3], &opts);
        assert!(content.text.is_empty());
        assert!(!content.sanitized_before_redaction);
        assert!(content.coverage_incomplete);
        assert_eq!(content.redacted_finding_count, 0);
        assert!(!content.diagnostics.is_empty());
    }

    #[cfg(feature = "directory")]
    #[test]
    fn live_registry_auth_checks_active_paused_archived_noscan_and_pending_removal() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "diff_sdk_live_registry_{}_{}",
            std::process::id(),
            unique
        ));
        let root_path = base.join("workspace");
        let state_dir = base.join("state");
        std::fs::create_dir_all(&root_path).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        let file_path = root_path.join("file.txt");
        std::fs::write(&file_path, b"hello").unwrap();

        use crate::workspace_lifecycle::{
            ExclusionKind, ExclusionRule, MountState, WorkspaceRegistry,
        };
        let mut registry = WorkspaceRegistry::default();
        registry.register_project("proj", &root_path).unwrap();
        let save_registry = |registry: &WorkspaceRegistry| {
            std::fs::write(
                state_dir.join("workspace_registry.json"),
                serde_json::to_vec(registry).unwrap(),
            )
            .unwrap();
        };
        save_registry(&registry);

        let opts = LiveFileGuardOptions {
            state_dir: Some(&state_dir),
            require_registered: true,
            stale_policy: StaleRevisionPolicy::Reject,
            ..Default::default()
        };

        let active = super::verify_live_file_authorization_and_freshness(&file_path, &opts)
            .expect("active project should verify");
        assert!(active.authorization_checked);

        registry.projects[0].paused = true;
        save_registry(&registry);
        let paused = super::verify_live_file_authorization_and_freshness(&file_path, &opts)
            .expect_err("paused project must fail authorization");
        assert_eq!(paused.code, AgentGuardErrorCode::ProjectPaused);

        registry.projects[0].paused = false;
        registry.projects[0].mount_state = MountState::Archived;
        save_registry(&registry);
        let archived = super::verify_live_file_authorization_and_freshness(&file_path, &opts)
            .expect_err("archived project must fail authorization");
        assert_eq!(archived.code, AgentGuardErrorCode::ProjectArchived);

        registry.projects[0].mount_state = MountState::Online;
        registry.projects[0].rules.push(ExclusionRule {
            id: "r1".into(),
            kind: ExclusionKind::NoScan,
            pattern: "secret/".into(),
            enabled: true,
        });
        save_registry(&registry);
        let secret_path = root_path.join("secret").join("file.txt");
        std::fs::create_dir_all(secret_path.parent().unwrap()).unwrap();
        std::fs::write(&secret_path, b"hidden").unwrap();
        let noscan = super::verify_live_file_authorization_and_freshness(&secret_path, &opts)
            .expect_err("no-scan rule must exclude file");
        assert_eq!(noscan.code, AgentGuardErrorCode::ExcludedByNoScan);

        registry.projects[0].rules.clear();
        save_registry(&registry);
        let pending_removals = serde_json::json!({ "p1": root_path.to_string_lossy().to_string() });
        std::fs::write(
            state_dir.join("pending_removals.json"),
            serde_json::to_vec(&pending_removals).unwrap(),
        )
        .unwrap();
        let removed = super::verify_live_file_authorization_and_freshness(&file_path, &opts)
            .expect_err("pending removal must fail authorization");
        assert_eq!(removed.code, AgentGuardErrorCode::ProjectRemoved);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(not(feature = "directory"))]
    #[test]
    fn live_registry_auth_fails_closed_without_directory_feature() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "diff_sdk_live_registry_no_dir_{}_{}",
            std::process::id(),
            unique
        ));
        let root_path = base.join("workspace");
        let state_dir = base.join("state");
        std::fs::create_dir_all(&root_path).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        let file_path = root_path.join("file.txt");
        std::fs::write(&file_path, b"hello").unwrap();

        let opts = LiveFileGuardOptions {
            state_dir: Some(&state_dir),
            require_registered: true,
            stale_policy: StaleRevisionPolicy::Reject,
            ..Default::default()
        };

        let err = super::verify_live_file_authorization_and_freshness(&file_path, &opts)
            .expect_err("directory feature unavailable must fail closed");
        assert_eq!(err.code, AgentGuardErrorCode::FeatureUnavailable);

        let _ = std::fs::remove_dir_all(&base);
    }

    fn unique_scratch_base(tag: &str) -> std::path::PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "diff_sdk_{}_{}_{}",
            tag,
            std::process::id(),
            unique
        ))
    }

    #[test]
    fn unterminated_and_mismatched_pem_blocks_fail_closed() {
        let begin = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
        let raw_body = "MIIBOgIBAAJBAK";
        let truncated = format!("{}\n{}", begin, raw_body);
        let mismatched = format!("{}\n{}\n-----END CERTIFICATE-----\nTail", begin, raw_body);

        for input in [truncated, mismatched] {
            let content = super::extract_redacted_agent_text(
                "key.txt",
                input.as_bytes(),
                &super::AgentRedactionOptions::default(),
            );
            assert!(content
                .text
                .contains("[REDACTED:private_key_pem_unterminated]"));
            assert!(!content.text.contains(raw_body));
            assert!(content.coverage_incomplete);
            assert!(!content.diagnostics.is_empty());
        }
    }

    #[test]
    fn allowed_root_blocks_escape_and_accepts_descendant() {
        let base = unique_scratch_base("allowed_root");
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let inside = root.join("inside.txt");
        let outside = base.join("outside.txt");
        std::fs::write(&inside, b"inside").unwrap();
        std::fs::write(&outside, b"outside").unwrap();

        let ok = super::verify_live_file_authorization_and_freshness_under_root(
            &inside,
            Some(&root),
            &LiveFileGuardOptions::default(),
        );
        assert!(
            ok.is_ok(),
            "descendant inside allowed root must be accepted"
        );

        let outside_err = match super::verify_live_file_authorization_and_freshness_under_root(
            &outside,
            Some(&root),
            &LiveFileGuardOptions::default(),
        ) {
            Ok(_) => panic!("outside allowed root must be rejected"),
            Err(e) => e,
        };
        assert_eq!(outside_err.code, AgentGuardErrorCode::AuthorizationDenied);

        #[cfg(unix)]
        {
            let outside_dir = base.join("outside_dir");
            std::fs::create_dir_all(&outside_dir).unwrap();
            let escaped_file = outside_dir.join("secret.txt");
            std::fs::write(&escaped_file, b"secret").unwrap();
            let link = root.join("link");
            std::os::unix::fs::symlink(&outside_dir, &link).unwrap();
            let via_link = link.join("secret.txt");

            let link_err = match super::verify_live_file_authorization_and_freshness_under_root(
                &via_link,
                Some(&root),
                &LiveFileGuardOptions::default(),
            ) {
                Ok(_) => panic!("symlinked parent escape must be rejected"),
                Err(e) => e,
            };
            assert_eq!(link_err.code, AgentGuardErrorCode::SymlinkOrNonRegular);
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn normalize_for_match_unc_and_path_contains_broad_root_rejection() {
        assert_eq!(
            super::normalize_for_match(r"\\?\UNC\filesrv\share\proj"),
            super::normalize_for_match(r"\\filesrv\share\proj")
        );

        assert!(!super::path_contains("", "/a"));
        assert!(!super::path_contains("/", "/a"));
        assert!(!super::path_contains("//", "//a"));
        assert!(!super::path_contains("c:/", "c:/a"));
        assert!(!super::path_contains("c:", "c:/a"));

        assert!(super::path_contains(
            "c:/work/proj",
            "c:/work/proj/file.txt"
        ));
        assert!(!super::path_contains(
            "c:/work/proj",
            "c:/work/proj2/file.txt"
        ));
    }

    #[test]
    fn markup_formats_mark_coverage_incomplete_while_redacting_secrets() {
        let token = format!("{}_{}_{}", "sk", "live", "MarkupCanary776655");

        let html = format!("<html><body>{}</body></html>", token);
        let rtf = format!("{{\\rtf1 {}}}", token);

        for (name, body) in [("page.html", html), ("note.rtf", rtf)] {
            let content = super::extract_redacted_agent_text(
                name,
                body.as_bytes(),
                &super::AgentRedactionOptions::default(),
            );
            assert!(!content.text.contains(&token));
            assert!(content.redacted_finding_count >= 1);
            assert!(content.coverage_incomplete);
            assert!(!content.diagnostics.is_empty());
        }

        let plain = format!("plain {}", token);
        let content = super::extract_redacted_agent_text(
            "note.txt",
            plain.as_bytes(),
            &super::AgentRedactionOptions::default(),
        );
        assert!(!content.text.contains(&token));
        assert!(!content.coverage_incomplete);
    }

    #[test]
    fn redact_host_paths_covers_all_drives_unc_and_unix_prefixes() {
        let drive = super::redact_host_paths(r"D:\Users\alice\doc.txt");
        assert!(!drive.contains("alice"));
        assert!(drive.contains("<HOME>"));

        for raw in [
            r"\\?\UNC\filesrv\share\secret.txt",
            r"\\filesrv\share\secret.txt",
        ] {
            let unc = super::redact_host_paths(raw);
            assert!(!unc.contains("filesrv"));
            assert!(unc.contains("<UNC>"));
        }

        let root_home = super::redact_host_paths("/root/.ssh/config");
        assert!(root_home.contains("<HOME>"));
        assert!(!root_home.contains("/root/"));

        let private_var = super::redact_host_paths("/private/var/tmp/x");
        assert!(private_var.contains("<PRIVATE_VAR>"));
        assert!(!private_var.contains("/private/var/"));

        let tilde = super::redact_host_paths("~/secret.txt");
        assert!(tilde.contains("<HOME>"));
        assert!(!tilde.contains("~/"));

        let windows_user = super::redact_host_paths(r"\Users\bob\notes.txt");
        assert!(!windows_user.contains("bob"));
        assert!(windows_user.contains("<HOME>"));
    }

    #[test]
    fn pdf_branch_passes_through_undecodable_page_diagnostic() {
        let content_stream = "q 64 0 0 64 10 10 cm /Im1 Do Q\n";
        let mut objects: Vec<String> = Vec::new();
        objects.push("<< /Type /Catalog /Pages 2 0 R >>".to_string());
        objects.push("<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string());
        objects.push(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /XObject << /Im1 5 0 R >> >> /Contents 4 0 R >>"
                .to_string(),
        );
        objects.push(format!(
            "<< /Length {} >>\nstream\n{}endstream",
            content_stream.len(),
            content_stream
        ));
        objects.push(
            "<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 0 >>\nstream\n\nendstream"
                .to_string(),
        );

        let mut pdf = String::from("%PDF-1.4\n");
        let mut offsets = Vec::new();
        for (idx, object) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.push_str(&format!("{} 0 obj\n{}\nendobj\n", idx + 1, object));
        }
        let xref_pos = pdf.len();
        pdf.push_str(&format!("xref\n0 {}\n", objects.len() + 1));
        pdf.push_str("0000000000 65535 f \n");
        for offset in &offsets {
            pdf.push_str(&format!("{:010} 00000 n \n", offset));
        }
        pdf.push_str(&format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            objects.len() + 1,
            xref_pos
        ));
        let pdf_bytes = pdf.into_bytes();

        let missing_model_dir = unique_scratch_base("missing_ocr_model").join("absent");
        let opts = super::AgentRedactionOptions {
            ocr_model_dir: Some(missing_model_dir),
            ..Default::default()
        };

        let content = super::extract_redacted_agent_text("hybrid.pdf", &pdf_bytes, &opts);
        assert!(content.coverage_incomplete);
        assert!(!content.diagnostics.is_empty());
        assert!(content.diagnostics.iter().any(|d| {
            d != "pdf page is undecodable"
                && (d.contains("XObject")
                    || d.contains("OCR")
                    || d.contains("image")
                    || d.contains("hybrid"))
        }));
    }

    #[test]
    fn normalized_expected_revisions_rejects_key_collisions() {
        let raw = std::collections::BTreeMap::from([
            ("./dir/a.txt".to_string(), "rev1".to_string()),
            (r"dir\a.txt".to_string(), "rev2".to_string()),
        ]);
        let err = super::NormalizedExpectedRevisions::from_raw_map(&raw)
            .expect_err("normalized key collision should be rejected");
        assert_eq!(err.code, super::AgentGuardErrorCode::InvalidRequest);

        #[cfg(windows)]
        {
            let raw = std::collections::BTreeMap::from([
                ("Dir/A.txt".to_string(), "rev1".to_string()),
                ("dir/a.txt".to_string(), "rev2".to_string()),
            ]);
            let err = super::NormalizedExpectedRevisions::from_raw_map(&raw)
                .expect_err("case-insensitive Windows key collision should be rejected");
            assert_eq!(err.code, super::AgentGuardErrorCode::InvalidRequest);
        }

        for bad_key in ["../escape.txt", "", "   "] {
            let raw = std::collections::BTreeMap::from([(bad_key.to_string(), "rev".to_string())]);
            let err = super::NormalizedExpectedRevisions::from_raw_map(&raw)
                .expect_err("invalid normalized key should be rejected");
            assert_eq!(err.code, super::AgentGuardErrorCode::InvalidRequest);
        }
    }

    #[test]
    fn normalized_expected_revisions_rejects_ambiguous_or_suffix_broadcast() {
        let raw = std::collections::BTreeMap::from([("a.txt".to_string(), "rev1".to_string())]);
        let normalized = super::NormalizedExpectedRevisions::from_raw_map(&raw)
            .expect("valid expected_revisions map should normalize");
        assert!(normalized
            .resolve_unique(&["x/a.txt"])
            .expect("resolution should not error")
            .is_none());
        assert!(normalized
            .resolve_unique(&["y/a.txt"])
            .expect("resolution should not error")
            .is_none());
        assert!(normalized
            .resolve_unique(&["x/a.txt", "y/a.txt"])
            .expect("resolution should not error")
            .is_none());

        let err = normalized
            .ensure_all_matched(&std::collections::BTreeSet::new())
            .expect_err("unmatched expected_revisions should be rejected");
        assert_eq!(err.code, super::AgentGuardErrorCode::InvalidRequest);

        let raw = std::collections::BTreeMap::from([
            ("x/a.txt".to_string(), "rev1".to_string()),
            ("/repo/x/a.txt".to_string(), "rev2".to_string()),
        ]);
        let normalized = super::NormalizedExpectedRevisions::from_raw_map(&raw)
            .expect("distinct expected_revisions keys should normalize");
        let err = normalized
            .resolve_unique(&["x/a.txt", "/repo/x/a.txt"])
            .expect_err("ambiguous expected_revisions resolution should be rejected");
        assert_eq!(err.code, super::AgentGuardErrorCode::InvalidRequest);
    }

    #[test]
    fn normalized_expected_revisions_unmatched_error_redacts_host_paths() {
        let raw = std::collections::BTreeMap::from([
            (
                r"C:\Users\alice\secret\doc.txt".to_string(),
                "rev1".to_string(),
            ),
            ("/home/alice/secret/doc.txt".to_string(), "rev2".to_string()),
        ]);
        let normalized = super::NormalizedExpectedRevisions::from_raw_map(&raw)
            .expect("host-looking keys should still normalize");
        let err = normalized
            .ensure_all_matched(&std::collections::BTreeSet::new())
            .expect_err("unmatched expected_revisions should be rejected");
        assert_eq!(err.code, super::AgentGuardErrorCode::InvalidRequest);

        let display = err.to_string();
        for forbidden in ["alice", r"C:\Users\alice", "/home/alice"] {
            assert!(
                !err.message.contains(forbidden),
                "message must redact {forbidden:?}: {}",
                err.message
            );
            assert!(
                !display.contains(forbidden),
                "display must redact {forbidden:?}: {display}"
            );
        }
    }

    #[test]
    fn normalize_expected_revision_key_handles_non_ascii_verbatim_drive_path() {
        let raw_key = r"\\?\C:\中文\a.txt";
        let expected = if cfg!(windows) {
            "c:/中文/a.txt"
        } else {
            "C:/中文/a.txt"
        };
        let normalized = super::normalize_expected_revision_key(raw_key)
            .expect("verbatim drive path should normalize");
        assert_eq!(normalized, expected);

        let raw = std::collections::BTreeMap::from([(raw_key.to_string(), "rev1".to_string())]);
        let expected_revisions = super::NormalizedExpectedRevisions::from_raw_map(&raw)
            .expect("non-ASCII verbatim drive key should be accepted");
        let resolved = expected_revisions
            .resolve_unique(&[r"C:\中文\a.txt", "C:/中文/a.txt"])
            .expect("resolution should not error");
        assert!(
            resolved.is_some(),
            "non-ASCII drive path candidates should resolve uniquely"
        );
    }

    #[test]
    fn normalize_expected_revision_key_handles_non_ascii_verbatim_unc_path() {
        let raw_key = r"\\?\UNC\中文共享\目录\a.txt";
        let normalized = super::normalize_expected_revision_key(raw_key)
            .expect("verbatim UNC path should normalize");
        assert_eq!(normalized, "//中文共享/目录/a.txt");

        let raw = std::collections::BTreeMap::from([(raw_key.to_string(), "rev1".to_string())]);
        let expected_revisions = super::NormalizedExpectedRevisions::from_raw_map(&raw)
            .expect("non-ASCII verbatim UNC key should be accepted");
        let resolved = expected_revisions
            .resolve_unique(&[r"\\中文共享\目录\a.txt", "//中文共享/目录/a.txt"])
            .expect("resolution should not error");
        assert!(
            resolved.is_some(),
            "non-ASCII UNC path candidates should resolve uniquely"
        );
    }

    #[test]
    fn redact_pem_blocks_handles_multibyte_cjk_and_emoji_adjacent_to_markers() {
        let begin = concat!("-----", "BEGIN PRIVATE KEY-----");
        let end = concat!("-----", "END PRIVATE KEY-----");
        let cert_begin = concat!("-----", "BEGIN CERTIFICATE-----");

        let terminated = format!("中文前缀🔒{begin}\nsecretbody123\n{end}\n🚀中文后缀");
        let (out, count, unterminated) = super::redact_pem_blocks(&terminated);
        assert_eq!(count, 1);
        assert!(!unterminated);
        assert!(out.contains("[REDACTED:private_key_pem]"));
        assert!(!out.contains("secretbody123"));
        assert!(out.contains("中文前缀🔒"));
        assert!(out.contains("🚀中文后缀"));

        let unterminated_text = format!("中文前缀🔒{begin}\nsecretbody456\n🚀中文后缀");
        let (out, count, unterminated) = super::redact_pem_blocks(&unterminated_text);
        assert_eq!(count, 1);
        assert!(unterminated);
        assert!(out.contains("[REDACTED:private_key_pem_unterminated]"));
        assert!(!out.contains("secretbody456"));
        assert!(out.contains("中文前缀🔒"));

        let certificate = format!("🚀中文前缀{cert_begin}\nbody\n中文后缀🔒");
        let (out, count, unterminated) = super::redact_pem_blocks(&certificate);
        assert_eq!(count, 0);
        assert!(!unterminated);
        assert_eq!(out, certificate);
    }

    #[test]
    fn normalize_for_match_handles_non_ascii_and_emoji_unc_paths() {
        assert_eq!(
            super::normalize_for_match(r"\\?\UNC\服务器🚀\中文目录\文件.txt"),
            "//服务器🚀/中文目录/文件.txt"
        );
        let drive = super::normalize_for_match(r"\\?\D:\测试😀\报告.md");
        assert!(
            !drive.starts_with("\\\\?\\"),
            "extended-length prefix should be stripped: {drive}"
        );
        assert!(
            drive.contains("测试😀/报告.md"),
            "non-ASCII drive path should retain its unicode components: {drive}"
        );
    }
}
