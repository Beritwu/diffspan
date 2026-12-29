//! Unified dispatcher and shared helpers for the formal DiffSpan CLI
//! operation subcommands.
//!
//! Each of the ten operation subcommands lives in its own module and shares
//! the redaction and output helpers defined here. Every error message is
//! passed through [`redact_text`] before it is written to stderr or stdout,
//! regardless of whether `--redact-paths` was passed.

mod backup_restore_cli;
mod batch_merge;
mod drafts_dup;
mod outbound_cli;
mod quarantine_cli;
mod search_watch_cli;

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

/// Exit code returned when an operation succeeds.
pub const EXIT_OK: u8 = 0;

/// Exit code returned when an operation fails (I/O error, invalid data,
/// unresolved conflicts, blocked path, and similar execution failures).
pub const EXIT_FAIL: u8 = 1;

/// Exit code returned when the command line invocation itself is invalid.
pub const EXIT_USAGE: u8 = 2;

/// Returns `true` when `command` is one of the formal operation subcommands.
pub fn is_ops_subcommand(command: &str) -> bool {
    matches!(
        command,
        "batch"
            | "merge"
            | "drafts"
            | "dup"
            | "quarantine"
            | "search"
            | "watch"
            | "backup"
            | "restore"
            | "outbound"
    )
}

/// Dispatches one formal operation subcommand with its argument list.
///
/// Unknown subcommands emit a redacted usage error and return [`EXIT_USAGE`].
pub fn run_subcommand(command: &str, args: &[String]) -> ExitCode {
    match command {
        "batch" => batch_merge::run_batch(args),
        "merge" => batch_merge::run_merge(args),
        "drafts" => drafts_dup::run_drafts(args),
        "dup" => drafts_dup::run_dup(args),
        "quarantine" => quarantine_cli::run_quarantine(args),
        "search" => search_watch_cli::run_search(args),
        "watch" => search_watch_cli::run_watch(args),
        "backup" => backup_restore_cli::run_backup(args),
        "restore" => backup_restore_cli::run_restore(args),
        "outbound" => outbound_cli::run_outbound(args),
        other => emit_error(
            "ops",
            EXIT_USAGE,
            "unknown_subcommand",
            &format!("unknown subcommand `{other}`"),
            false,
            wants_redact_paths(args),
        ),
    }
}

/// Strips a Windows verbatim (extended-length) path prefix from `raw`, if present,
/// and normalizes UNC verbatim paths (`\\?\UNC\...`) back to `\\...` form.
pub(crate) fn strip_verbatim_prefix_str(raw: &str) -> String {
    raw.replace(r"\\?\UNC\", r"\\")
        .replace(r"//?/UNC/", "//")
        .replace(r"\\?\", "")
        .replace(r"//?/", "")
}

/// Returns `path` as a forward-slash-normalized string with any verbatim prefix removed.
pub(crate) fn strip_verbatim_prefix(path: &Path) -> String {
    strip_verbatim_prefix_str(&path.to_string_lossy()).replace('\\', "/")
}

/// Redacts host paths from `input` using the SDK agent context guard.
pub(crate) fn redact_text(input: &str) -> String {
    let stripped = strip_verbatim_prefix_str(input);
    diff_sdk::agent_context_guard::redact_host_paths(&stripped)
}

/// Recursively redacts host paths from every string value in `value`.
///
/// JSON schema field names are kept intact; object keys that look like paths
/// are redacted as well so path-keyed maps cannot leak host locations. If
/// redaction collides with an existing key, a numeric suffix is appended.
pub(crate) fn redact_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => {
            let redacted = redact_text(text);
            if redacted != *text {
                *text = redacted;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            let existing = std::mem::take(map);
            for (key, mut item) in existing {
                redact_json_value(&mut item);
                let new_key = if looks_like_path_key(&key) {
                    let base = redact_text(&key);
                    if map.contains_key(&base) {
                        let mut n = 2;
                        loop {
                            let cand = format!("{base}#{n}");
                            if !map.contains_key(&cand) {
                                break cand;
                            }
                            n += 1;
                        }
                    } else {
                        base
                    }
                } else {
                    key
                };
                map.insert(new_key, item);
            }
        }
        _ => {}
    }
}

/// Returns `true` when a JSON object key looks like a filesystem path rather
/// than a schema field name.
fn looks_like_path_key(key: &str) -> bool {
    if key.contains('/') || key.contains('\\') {
        return true;
    }
    let bytes = key.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

/// Writes `content` to stdout and flushes it.
///
/// The returned error message is already redacted.
pub(crate) fn write_stdout(content: &str) -> Result<(), String> {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    handle
        .write_all(content.as_bytes())
        .and_then(|()| handle.flush())
        .map_err(|err| redact_text(&format!("failed to write stdout: {err}")))
}

/// Emits `value` as JSON on stdout, redacting it first when `redact_paths` is
/// set, and returns `ExitCode::from(exit_code)`.
pub(crate) fn emit_json_value(
    command: &str,
    mut value: serde_json::Value,
    redact_paths: bool,
    pretty: bool,
    exit_code: u8,
) -> ExitCode {
    if redact_paths {
        redact_json_value(&mut value);
    }
    let serialized = if pretty {
        serde_json::to_string_pretty(&value)
    } else {
        serde_json::to_string(&value)
    };
    match serialized {
        Ok(mut body) => {
            body.push('\n');
            if let Err(err) = write_stdout(&body) {
                let safe = redact_text(&err);
                eprintln!("diffspan {command}: {safe}");
            }
        }
        Err(err) => {
            let safe = redact_text(&format!("failed to serialize output: {err}"));
            eprintln!("diffspan {command}: {safe}");
        }
    }
    ExitCode::from(exit_code)
}

/// Emits plain text on stdout, redacting it first when `redact_paths` is set,
/// and returns `ExitCode::from(exit_code)`.
pub(crate) fn emit_text(command: &str, text: &str, redact_paths: bool, exit_code: u8) -> ExitCode {
    let mut payload = if redact_paths {
        redact_text(text)
    } else {
        text.to_string()
    };
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    if let Err(err) = write_stdout(&payload) {
        let safe = redact_text(&err);
        eprintln!("diffspan {command}: {safe}");
    }
    ExitCode::from(exit_code)
}

/// Returns `true` when a token resembling a Windows 8.3 short-name path
/// (e.g. `ALICE~1`) is present.
fn is_short_name_path(core: &str) -> bool {
    let bytes = core.as_bytes();
    bytes.iter().enumerate().any(|(index, byte)| {
        *byte == b'~'
            && bytes
                .get(index + 1)
                .is_some_and(|next| next.is_ascii_digit())
    })
}

/// Returns `true` when `core` looks like a filesystem path.
fn looks_like_path(core: &str) -> bool {
    if core.is_empty() {
        return false;
    }
    let bytes = core.as_bytes();
    let has_drive_prefix = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if has_drive_prefix || core.contains('/') || core.contains('\\') || core.starts_with('~') {
        return true;
    }
    is_short_name_path(core)
}

/// Replaces a single whitespace-delimited token with `<redacted>` when its
/// core looks like a path, preserving surrounding punctuation and quotes.
fn redact_token(token: &str) -> String {
    let bytes = token.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    let leading = |byte: u8| {
        matches!(
            byte,
            b'"' | b'\'' | b'`' | b'(' | b'[' | b'{' | b'<' | b',' | b';'
        )
    };
    let trailing = |byte: u8| {
        matches!(
            byte,
            b'"' | b'\'' | b'`' | b')' | b']' | b'}' | b'>' | b',' | b';' | b'.'
        )
    };
    while start < end && leading(bytes[start]) {
        start += 1;
    }
    while end > start {
        let last = bytes[end - 1];
        let is_drive_colon = last == b':' && end - start == 2 && bytes[start].is_ascii_alphabetic();
        if trailing(last) || (last == b':' && !is_drive_colon) {
            end -= 1;
        } else {
            break;
        }
    }
    let core = &token[start..end];
    if !looks_like_path(core) {
        return token.to_string();
    }
    let mut out = String::with_capacity(token.len());
    out.push_str(&token[..start]);
    out.push_str("<redacted>");
    out.push_str(&token[end..]);
    out
}

const PATH_OPENING_DELIMS: &str = "\"'`([{<,;:";
const PATH_TERMINATOR_PUNCT: &str = "\"'`<>()[]{};,，。；：（）【】「」《》";

/// Returns the length of an inline placeholder token starting at `index`.
fn inline_placeholder_len(chars: &[char], index: usize) -> Option<usize> {
    const PLACEHOLDERS: [&str; 4] = ["<HOME>", "<USER>", "<UNC>", "<PRIVATE_VAR>"];
    for placeholder in PLACEHOLDERS {
        let len = placeholder.len();
        let Some(candidate) = chars.get(index..index + len) else {
            continue;
        };
        let mut matched = true;
        for (offset, expected) in placeholder.chars().enumerate() {
            if candidate[offset].to_ascii_uppercase() != expected {
                matched = false;
                break;
            }
        }
        if matched {
            return Some(len);
        }
    }
    None
}

fn placeholder_path_prefix_len(chars: &[char], index: usize) -> Option<usize> {
    let len = inline_placeholder_len(chars, index)?;
    matches!(chars.get(index + len), Some(&'\\') | Some(&'/')).then_some(len + 1)
}

/// Returns `true` when `chars[index]` starts a filesystem path span.
fn is_path_span_start(chars: &[char], index: usize) -> bool {
    if index > 0 {
        let prev = chars[index - 1];
        if !prev.is_whitespace() && !PATH_OPENING_DELIMS.contains(prev) {
            return false;
        }
    }
    if placeholder_path_prefix_len(chars, index).is_some() {
        return true;
    }
    let ch = chars[index];
    let next = chars.get(index + 1).copied();
    let next_next = chars.get(index + 2).copied();
    if ch.is_ascii_alphabetic() && next == Some(':') && matches!(next_next, Some('\\') | Some('/'))
    {
        return true;
    }
    if (ch == '\\' || ch == '/') && next == Some(ch) {
        return next_next.is_some_and(|c| !c.is_whitespace());
    }
    if ch == '/' {
        return next.is_some_and(|c| !c.is_whitespace());
    }
    ch == '~' && matches!(next, Some('/') | Some('\\'))
}

fn is_path_hard_terminator(chars: &[char], index: usize, start: usize) -> bool {
    let ch = chars[index];
    if PATH_TERMINATOR_PUNCT.contains(ch) || (ch != ' ' && ch.is_whitespace()) {
        return true;
    }
    if ch == ':' && index > start + 1 {
        let boundary = match chars.get(index + 1).copied() {
            None => true,
            Some(next) => next.is_whitespace() || PATH_TERMINATOR_PUNCT.contains(next),
        };
        if boundary {
            return true;
        }
    }
    if ch == ' ' {
        let double_space = chars.get(index + 1) == Some(&' ');
        let cli_flag = chars.get(index + 1) == Some(&'-') && chars.get(index + 2) == Some(&'-');
        if double_space || cli_flag {
            return true;
        }
    }
    false
}

fn scan_path_span(chars: &[char], start: usize) -> Option<usize> {
    let mut end = start + placeholder_path_prefix_len(chars, start).unwrap_or(0);
    while end < chars.len() {
        if let Some(placeholder_len) = inline_placeholder_len(chars, end) {
            end += placeholder_len;
            continue;
        }
        if is_path_hard_terminator(chars, end, start) {
            break;
        }
        end += 1;
    }
    while end > start && matches!(chars[end - 1], ' ' | '\t' | '.' | ':') {
        end -= 1;
    }
    (end > start).then_some(end)
}

fn is_token_boundary(chars: &[char], index: usize) -> bool {
    if index == 0 {
        return true;
    }
    let prev = chars[index - 1];
    prev.is_whitespace() || PATH_OPENING_DELIMS.contains(prev)
}

fn is_token_terminator(ch: char) -> bool {
    ch.is_whitespace() || ch == ':' || PATH_TERMINATOR_PUNCT.contains(ch)
}

fn redact_error_line(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut index = 0usize;
    while index < chars.len() {
        let path_end = if is_path_span_start(&chars, index) {
            scan_path_span(&chars, index)
        } else {
            None
        };
        if let Some(end) = path_end {
            out.push_str("<redacted>");
            index = end;
            continue;
        }
        if is_token_boundary(&chars, index) && !is_token_terminator(chars[index]) {
            let mut end = index;
            while end < chars.len() && !is_token_terminator(chars[end]) {
                end += 1;
            }
            let token: String = chars[index..end].iter().collect();
            out.push_str(&redact_token(&token));
            index = end;
            continue;
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

/// Replaces path-like tokens in an error message with `<redacted>`, preserving
/// newlines and spaces inside path names.
fn redact_error_path_segments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (line_index, line) in input.split('\n').enumerate() {
        if line_index > 0 {
            out.push('\n');
        }
        let stripped = strip_verbatim_prefix_str(line);
        out.push_str(&redact_error_line(&stripped));
    }
    redact_text(&out)
}

/// Emits a redacted error for `command` and returns `ExitCode::from(exit_code)`.
///
/// The message is always redacted before being written to stderr. When
/// `json_mode` is set, a single-line JSON error object is also written to
/// stdout.
fn redact_error_message(message: &str, redact_paths: bool) -> String {
    if redact_paths {
        let pass1 = redact_error_path_segments(message);
        let pass2 = redact_text(&pass1);
        redact_error_path_segments(&pass2)
    } else {
        redact_text(message)
    }
}

pub(crate) fn emit_error(
    command: &str,
    exit_code: u8,
    error_code: &str,
    message: &str,
    json_mode: bool,
    redact_paths: bool,
) -> ExitCode {
    let safe = redact_error_message(message, redact_paths);
    eprintln!("diffspan {command}: {safe}");
    if json_mode {
        let payload = serde_json::json!({
            "ok": false,
            "command": command,
            "error_code": error_code,
            "error": safe,
        });
        if let Ok(mut line) = serde_json::to_string(&payload) {
            line.push('\n');
            let _ = write_stdout(&line);
        }
    }
    ExitCode::from(exit_code)
}

/// Returns `true` when `--json` is present in `args`.
pub(crate) fn wants_json(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--json")
}

/// Returns `true` when `--redact-paths` is present in `args`.
pub(crate) fn wants_redact_paths(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--redact-paths")
}

/// Returns `true` when `--help` or `-h` is present in `args`.
pub(crate) fn wants_help(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--help" || arg == "-h")
}

/// Handles a `directory`-gated subcommand in a slim build.
///
/// `--help` prints `usage` and succeeds; any other invocation fails with
/// `feature_disabled`.
#[cfg(not(feature = "directory"))]
pub(crate) fn emit_directory_disabled(command: &str, args: &[String], usage: &str) -> ExitCode {
    if wants_help(args) {
        return emit_text(command, usage, false, EXIT_OK);
    }
    emit_error(
        command,
        EXIT_USAGE,
        "feature_disabled",
        "directory feature is disabled in this build",
        wants_json(args),
        wants_redact_paths(args),
    )
}

/// Returns the current Unix timestamp in whole seconds (or `0` when the clock
/// is before the Unix epoch).
#[cfg(feature = "directory")]
pub(crate) fn now_unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Normalizes path separators to `/` for stable relative path labels.
pub(crate) fn normalize_slash_path(path: &Path) -> String {
    strip_verbatim_prefix(path).replace('\\', "/")
}

/// Reports whether filesystem metadata denotes a symlink or a Windows reparse point.
pub(crate) fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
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

/// Validates a user-supplied relative path and returns it normalized with `/` separators.
#[cfg(any(feature = "directory", test))]
pub(crate) fn validate_safe_rel_path(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err("path is empty".to_string());
    }
    if raw.chars().any(char::is_control) {
        return Err("path contains control characters".to_string());
    }
    if raw.contains(':') {
        return Err("path contains ':'".to_string());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err("path must be relative".to_string());
    }

    let forward = raw.replace('\\', "/");
    let is_reserved_or_malformed = |segment: &str| -> bool {
        if segment.is_empty() || segment.ends_with('.') || segment.ends_with(' ') {
            return true;
        }
        let stem = segment.split('.').next().unwrap_or(segment);
        let upper = stem.to_ascii_uppercase();
        matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (upper.len() == 4
                && (upper.starts_with("COM") || upper.starts_with("LPT"))
                && matches!(upper.as_bytes()[3], b'1'..=b'9'))
    };

    for source in [raw, forward.as_str()] {
        for component in Path::new(source).components() {
            match component {
                std::path::Component::Normal(part) => {
                    let segment = part.to_string_lossy();
                    if is_reserved_or_malformed(&segment) {
                        return Err(format!("path contains a disallowed segment: {segment}"));
                    }
                }
                _ => return Err("path contains an unsafe component".to_string()),
            }
        }
    }

    let mut segments = Vec::new();
    for component in Path::new(forward.as_str()).components() {
        if let std::path::Component::Normal(part) = component {
            segments.push(part.to_string_lossy().into_owned());
        }
    }
    Ok(segments.join("/"))
}

#[cfg(feature = "directory")]
pub(crate) fn ensure_no_symlink_in_rel_path(
    canon_root: &Path,
    rel: &str,
) -> Result<std::path::PathBuf, String> {
    let clean_rel = validate_safe_rel_path(rel)?;
    let mut current = canon_root.to_path_buf();
    let mut deepest_existing: Option<std::path::PathBuf> = None;
    for seg in clean_rel.split('/') {
        current.push(seg);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(format!(
                        "refusing to traverse symlink or reparse point: {clean_rel}"
                    ));
                }
                deepest_existing = Some(current.clone());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!("failed to inspect {clean_rel}: {err}"));
            }
        }
    }
    if let Some(existing) = deepest_existing {
        let canon_existing = existing
            .canonicalize()
            .map_err(|err| format!("failed to canonicalize {clean_rel}: {err}"))?;
        if !canon_existing.starts_with(canon_root) {
            return Err("path escapes root".to_string());
        }
    }
    Ok(current)
}

/// Returns `true` when `rel_path` points at a sensitive or credential-bearing
/// file that must never be read or compared.
///
/// The check is segment- and suffix-based, case-insensitive, and also defers
/// to the SDK vault metadata classifier.
pub(crate) fn is_sensitive_or_credential_rel_path(rel_path: &str) -> bool {
    if diff_sdk::fts5_extract::is_vault_metadata_only(Path::new(rel_path)) {
        return true;
    }
    let normalized = rel_path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').filter(|seg| !seg.is_empty()).collect();
    if segments.iter().any(|seg| {
        matches!(*seg, ".git" | ".ssh" | ".gnupg" | ".azure")
            || *seg == ".env"
            || seg.starts_with(".env.")
    }) {
        return true;
    }
    if segments.windows(2).any(|pair| {
        (pair[0] == ".aws" && pair[1] == "credentials")
            || (pair[0] == ".docker" && pair[1] == "config.json")
            || (pair[0] == ".kube" && pair[1] == "config")
    }) {
        return true;
    }
    let Some(file) = segments.last().copied() else {
        return false;
    };
    if file == ".env" || file.starts_with(".env.") {
        return true;
    }
    if matches!(
        file,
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
    if file.starts_with("service-account") && file.ends_with(".json") {
        return true;
    }
    const SENSITIVE_SUFFIXES: [&str; 11] = [
        ".dsvault", ".ds", ".pem", ".key", ".p12", ".pfx", ".kdbx", ".ppk", ".jks", ".tfstate",
        ".asc",
    ];
    SENSITIVE_SUFFIXES
        .iter()
        .any(|suffix| file.ends_with(suffix))
        || file.contains(".tfstate.")
}

#[cfg(test)]
mod tests {
    use super::*;

    trait Allowed {
        fn allowed(&self) -> bool;
    }

    impl Allowed for bool {
        fn allowed(&self) -> bool {
            *self
        }
    }

    impl<T, E> Allowed for Result<T, E> {
        fn allowed(&self) -> bool {
            self.is_ok()
        }
    }

    #[test]
    fn validate_safe_rel_path_blocks_unsafe_forms() {
        assert!(validate_safe_rel_path("sub/file.txt").allowed());
        for bad in [
            "../x",
            "./x",
            "/abs",
            "C:/Windows/Temp/x",
            "C:x",
            "a.txt:evil",
            "CON",
            "CON.txt",
            "NUL",
            "foo.",
            "foo ",
            "a\0b",
        ] {
            assert!(
                !validate_safe_rel_path(bad).allowed(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn strip_verbatim_and_redact_keys_work() {
        let drive = strip_verbatim_prefix_str(r"\\?\C:\foo");
        assert!(drive == r"C:\foo" || drive == "C:/foo", "got {drive:?}");
        let drive_fwd = strip_verbatim_prefix_str("//?/C:/foo");
        assert!(
            drive_fwd == "C:/foo" || drive_fwd == r"C:\foo",
            "got {drive_fwd:?}"
        );
        let unc = strip_verbatim_prefix_str(r"\\?\UNC\srv\share");
        assert!(
            unc == r"\\srv\share" || unc == "//srv/share" || unc == r"UNC\srv\share",
            "got {unc:?}"
        );

        assert!(!looks_like_path_key("urn:example:1"));
        assert!(!looks_like_path_key("blake3:abc"));

        for path in [
            ".docker/config.json",
            ".kube/config",
            ".git-credentials",
            ".azure/profile",
            "key.ppk",
            "store.jks",
            "terraform.tfstate",
            "sig.asc",
            ".htpasswd",
            ".env/config.json",
        ] {
            assert!(
                is_sensitive_or_credential_rel_path(path),
                "expected sensitive path: {path}"
            );
        }
    }

    #[test]
    fn redact_error_path_segments_masks_paths_and_keeps_words() {
        let verbatim = super::redact_error_path_segments(
            r"failed to inspect \\?\C:\Users\alice\proj\link: access denied",
        );
        assert_eq!(verbatim, "failed to inspect <redacted>: access denied");

        let short =
            super::redact_error_path_segments(r"failed to inspect C:\USERS\ALICE~1\PROJ\file");
        assert_eq!(short, "failed to inspect <redacted>");

        let unix =
            super::redact_error_path_segments("failed to read `/Users/alice/proj/file`: missing");
        assert_eq!(unix, "failed to read `<redacted>`: missing");

        let flags = super::redact_error_path_segments(
            "--state-dir is required and --redact-paths was accepted",
        );
        assert_eq!(
            flags,
            "--state-dir is required and --redact-paths was accepted"
        );
    }

    #[test]
    fn m2_redact_error_path_segments_handles_spaced_paths_and_preserves_newlines() {
        let input = concat!(
            "error on C:\\Users\\alice\\My Games\\proj\\file.txt\n",
            "second line: \\\\server\\My Share\\a.txt\n",
            "posix: /Users/alice/My Docs/a.txt\n",
            "short83: C:\\PROGRA~1\\My App\\x.txt"
        );
        let output = super::redact_error_path_segments(input);
        assert_eq!(
            output.matches('\n').count(),
            3,
            "newlines must be preserved: {output}"
        );
        let lines: Vec<&str> = output.split('\n').collect();
        assert_eq!(lines.len(), 4, "line structure must be preserved: {output}");
        for leaked in [
            "alice", "Games", "My Games", "Share", "Docs", "PROGRA~1", "My App", "file.txt",
            "a.txt", "x.txt",
        ] {
            assert!(!output.contains(leaked), "leaked {leaked}: {output}");
        }
        for (index, line) in lines.iter().enumerate() {
            assert!(
                line.contains("<redacted>"),
                "line {index} was not redacted: {output}"
            );
        }
    }

    #[test]
    fn m2_redact_error_path_segments_handles_home_placeholder_spans_and_bidirectional_pipeline() {
        let home_backslash = concat!(
            "<HOME>\\AppData\\Local\\Temp\\secret-client-acme-9911",
            "\\My Games Style\\ws-box\\secret.txt"
        );
        assert_eq!(redact_error_path_segments(home_backslash), "<redacted>");

        let home_slash = concat!(
            "<HOME>/AppData/Local/Temp/secret-client-acme-9911",
            "/My Games Style/ws-box/secret.txt"
        );
        assert_eq!(redact_error_path_segments(home_slash), "<redacted>");
        assert_eq!(
            redact_error_path_segments("<USER>\\My Games\\file.txt"),
            "<redacted>"
        );
        assert_eq!(
            redact_error_path_segments("<user>/My Games/file.txt"),
            "<redacted>"
        );

        let windows_path = concat!(
            "C:\\Users\\alice\\AppData\\Local\\Temp\\secret-client-acme-9911",
            "\\My Games Style\\ws-box\\secret.txt"
        );
        assert_eq!(
            redact_error_path_segments(&redact_text(windows_path)),
            "<redacted>"
        );
        assert_eq!(redact_error_message(windows_path, true), "<redacted>");

        let multiline = concat!(
            "<HOME>\\AppData\\Local\\Temp\\secret-client-acme-9911",
            "\\My Games Style\\ws-box\\secret.txt\n",
            "C:\\Users\\alice\\AppData\\Local\\Temp\\secret-client-acme-9911",
            "\\My Games Style\\ws-box\\secret.txt"
        );
        let output = redact_error_message(multiline, true);
        assert_eq!(
            multiline.matches('\n').count(),
            output.matches('\n').count()
        );
        for line in output.split('\n') {
            assert!(
                line.contains("<redacted>"),
                "line was not redacted: {output}"
            );
        }
        for needle in [
            "secret-client-acme-9911",
            "My Games",
            "Games",
            "alice",
            "ws-box",
            "secret.txt",
        ] {
            assert!(!output.contains(needle), "leaked {needle}: {output}");
        }
        assert_eq!(
            redact_error_message("failed to inspect <redacted>: access denied", true),
            "failed to inspect <redacted>: access denied"
        );
    }
}
