//! Canonical change-facts schema, relative disclosure checks, and replay verifier.
//!
//! A [`ChangeFactsEnvelope`] is the canonical, machine-checkable summary of one
//! completed comparison: schema and algorithm versions, the verified
//! [`ContentRevision`] of both inputs and of the rule set, coverage and
//! cancellation flags, located [`LocatorRef`] entries, machine error codes and
//! sanitized relative diagnostics.
//!
//! [`build_facts_envelope`] assembles the envelope from raw facts and refuses
//! to emit one when any invariant is broken (unknown rule version, `covered_full`
//! combined with missing pages or cancellation, invalid spans, absolute host
//! paths in locators, non-machine error codes). Sanitizable diagnostics are
//! rewritten to machine codes instead; public exports never carry absolute
//! user paths, environment secrets, or raw sensitive text.
//!
//! [`verify_facts_replay`] is the cross-process verifier. It re-hashes supplied
//! source and rule bytes with [`ContentRevision::of_bytes`] and recomputes the
//! envelope's own [`ChangeFactsEnvelope::output_digest`] over its length-prefixed
//! canonical encoding, so a rule change, a side swap, a non-BMP key change, or
//! even a single-byte change in any covered field always alters the digest and
//! is reported as [`ReplayVerdict::TamperDetected`]. `VerifiedFullRecomputation`
//! is only ever returned when every recomputation precondition holds; missing
//! coverage, missing pages, cancellation, an unknown rule version, or withheld
//! sources downgrade the verdict cleanly instead of over-claiming.

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Version of the change-facts envelope schema written into every envelope.
pub const FACTS_SCHEMA_VERSION: &str = "diff-sdk/change-facts/1";

/// Placeholder substituted for diagnostics that failed the disclosure check.
/// Kept as a machine code so exports never carry absolute host paths.
pub const REDACTED_ABSOLUTE_PATH_CODE: &str = "[REDACTED_ABS_PATH]";

/// One located change against a relative source identifier.
///
/// The span `[start, end)` is a zero-based half-open byte range into the
/// original input, matching `diff-core`'s byte-span convention. `key` is the
/// optional record key; non-BMP keys (for example `🔑`) and duplicate-key
/// preservation tokens are preserved verbatim and never re-encoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocatorRef {
    /// Relative path or caller label of the source. Absolute host paths are
    /// refused by [`build_facts_envelope`].
    pub rel_path: String,
    /// First byte offset of the span, inclusive, zero-based.
    pub start: u64,
    /// Byte offset just past the last byte, exclusive.
    pub end: u64,
    /// Optional record key; kept verbatim, including non-BMP characters.
    pub key: Option<String>,
}

/// The canonical, machine-checkable summary of one comparison run.
///
/// All digests are [`ContentRevision`] values (`blake3:<hex>`).
/// [`ChangeFactsEnvelope::output_digest`] is computed by
/// [`build_facts_envelope`] over the length-prefixed canonical encoding of
/// every other field, so it changes whenever the rule set, either side, the
/// locators (including non-BMP or duplicate-key entries), or any flag changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeFactsEnvelope {
    /// Schema version of this envelope; set to [`FACTS_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Version of the algorithm that produced the facts.
    pub algorithm_version: String,
    /// Verified content revision of the left input.
    pub left_revision: ContentRevision,
    /// Verified content revision of the right input.
    pub right_revision: ContentRevision,
    /// Verified content revision of the canonical rule set.
    pub rule_digest: ContentRevision,
    /// Whether every page of the comparison was covered by the run.
    pub covered_full: bool,
    /// Number of pages that were not covered; must be `0` when `covered_full`.
    pub missing_pages: usize,
    /// Whether the run was cancelled before finishing.
    pub cancelled: bool,
    /// Whether the applied rule version is known to the verifier.
    pub known_rule_version: bool,
    /// Digest of the canonical encoding of this envelope's other fields.
    pub output_digest: ContentRevision,
    /// Located changes with relative identifiers.
    pub locators: Vec<LocatorRef>,
    /// Machine error codes observed during the run; free text is refused.
    pub error_codes: Vec<String>,
    /// Sanitized, relative-only diagnostics; absolute host paths are rewritten
    /// to [`REDACTED_ABSOLUTE_PATH_CODE`].
    pub relative_diagnostics: Vec<String>,
}

/// How much material a replay verification is allowed to consume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayMode {
    /// Verify the envelope's self-consistency without recomputing anything.
    SummaryOnly,
    /// Recompute the left/right input revisions; no rule material.
    WithSources,
    /// Recompute the left/right input revisions and the rule digest.
    WithSourcesAndRules,
}

/// Outcome of [`verify_facts_replay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum ReplayVerdict {
    /// Every recomputation precondition held and all digests matched.
    VerifiedFullRecomputation,
    /// Envelope self-consistency passed, but sources or rules were withheld,
    /// so no recomputation claim can be made.
    SummaryValidOnly,
    /// The envelope blocks a full-recomputation claim; the reason is machine
    /// readable and carries no host paths.
    CannotClaimFullRecomputation {
        /// Why the claim is blocked.
        reason: String,
    },
    /// A covered field, source, or rule no longer hashes to its recorded
    /// revision; `field` names the mismatching field.
    TamperDetected {
        /// Name of the field whose digest mismatched.
        field: String,
    },
}

/// A raw fact passed to [`build_facts_envelope`].
///
/// Fields carrying sensitive raw material (absolute-path locators, unsanitized
/// diagnostics, raw sensitive text in error codes) are either rejected or
/// rewritten to machine codes; the builder never propagates them.
#[derive(Debug, Clone, Default)]
pub struct FactsInput {
    /// Version of the algorithm that produced the facts.
    pub algorithm_version: String,
    /// Raw left input bytes; hashed into [`ChangeFactsEnvelope::left_revision`].
    pub left_bytes: Vec<u8>,
    /// Raw right input bytes; hashed into [`ChangeFactsEnvelope::right_revision`].
    pub right_bytes: Vec<u8>,
    /// Raw canonical rule bytes; hashed into [`ChangeFactsEnvelope::rule_digest`].
    pub rule_bytes: Vec<u8>,
    /// Whether every page was covered.
    pub covered_full: bool,
    /// Number of uncovered pages.
    pub missing_pages: usize,
    /// Whether the run was cancelled.
    pub cancelled: bool,
    /// Whether the applied rule version is known to the verifier.
    pub known_rule_version: bool,
    /// Located changes to embed; validated and disclosure-checked.
    pub locators: Vec<LocatorRef>,
    /// Raw diagnostic lines to sanitize into
    /// [`ChangeFactsEnvelope::relative_diagnostics`].
    pub diagnostics: Vec<String>,
    /// Machine error codes; must already be code-shaped (see [`is_machine_code`]).
    pub error_codes: Vec<String>,
}

/// Whether `code` is machine-code shaped (ASCII letters, digits, `_`, `-`,
/// `.`, `/`, `:`) and therefore safe to publish without disclosure checks.
pub fn is_machine_code(code: &str) -> bool {
    !code.is_empty()
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':'))
}

/// One raw diagnostic line rewritten to safe, relative-only text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedDiagnostic {
    /// The sanitized line, with leaks replaced by machine codes.
    pub sanitized: String,
    /// Whether any leak was detected and replaced.
    pub was_redacted: bool,
}

/// Scan one diagnostic line for absolute host paths, environment-secret
/// assignments, or long non-ASCII runs, and rewrite them to machine codes.
///
/// Windows drive roots (`C:\` or `C:/`, case-insensitive), UNC roots
/// (`\\host\`), and Unix absolute paths (`/Users/`, `/home/`, `/root/`,
/// `/etc/`, `/var/`, `/private/`, `/tmp/`, and other system roots) are
/// replaced with [`REDACTED_ABSOLUTE_PATH_CODE`]; the whole path token (up to
/// the next whitespace, `;`, or quote) is consumed, so no user name or file
/// name survives. Paths containing spaces are only redacted up to the first
/// space (documented edge). Case-insensitive assignments of secret-shaped
/// environment variables (`API_KEY=...`, `TOKEN: ...`, `SECRET="..."`,
/// `api_key='...'`) are replaced with `[REDACTED_SECRET]`; values wrapped in
/// balanced single or double quotes are consumed whole, including the closing
/// quote, so the quoted secret never leaks. Quoted JSON/YAML/JavaScript object
/// pairs such as `"password": "..."` or `'api_key': '...'` are matched from
/// the opening key quote through the end of the value and replaced whole, so
/// neither the secret nor stray key/value quotes survive. Runs of eight or
/// more non-ASCII bytes (raw sensitive text) are replaced with
/// `[REDACTED_RAW_TEXT]`.
///
/// Non-BMP keys, duplicate-key preservation tokens, and exact base-10 decimal
/// strings are ASCII or short code points and survive untouched; the scan is
/// character-aware, so valid UTF-8 (including non-BMP) never panics.
pub fn sanitize_diagnostic(line: &str) -> SanitizedDiagnostic {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut redacted = false;
    let mut i = 0usize;
    while i < bytes.len() {
        // Windows drive root: "<letter>:\" or "<letter>:/", case-insensitive.
        // The whole path token (up to the next delimiter) is consumed so no
        // user name or file name survives; paths containing spaces are only
        // redacted up to the first space (documented edge).
        if bytes[i].is_ascii_alphabetic()
            && i + 2 < bytes.len()
            && bytes[i + 1] == b':'
            && matches!(bytes[i + 2], b'\\' | b'/')
        {
            redacted = true;
            i += 3;
            while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b';' | b'"')
            {
                i += 1;
            }
            out.push_str(REDACTED_ABSOLUTE_PATH_CODE);
            continue;
        }
        // UNC root: "\\" followed by host and share path, consumed whole.
        if i + 1 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'\\' {
            redacted = true;
            i += 2;
            while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b';' | b'"')
            {
                i += 1;
            }
            out.push_str(REDACTED_ABSOLUTE_PATH_CODE);
            continue;
        }
        // Unix absolute path: common home/system roots, case-sensitive; the
        // whole path token is consumed. Matching an explicit root list keeps
        // relative forward-slash identifiers such as `src/main.rs` intact.
        if let Some(root_len) = unix_absolute_root_len(&line[i..]) {
            redacted = true;
            i += root_len;
            while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b';' | b'"')
            {
                i += 1;
            }
            out.push_str(REDACTED_ABSOLUTE_PATH_CODE);
            continue;
        }
        // Case-insensitive environment-secret assignment.
        if let Some(end) = try_match_secret(bytes, i) {
            redacted = true;
            i = end;
            out.push_str("[REDACTED_SECRET]");
            continue;
        }
        // Long non-ASCII runs are treated as raw sensitive text.
        if bytes[i] >= 0x80 {
            let start = i;
            while i < bytes.len() && bytes[i] >= 0x80 {
                i += 1;
            }
            if (start..i).count() >= 8 {
                redacted = true;
                out.push_str("[REDACTED_RAW_TEXT]");
                continue;
            }
            out.push_str(&line[start..i]);
            continue;
        }
        // Plain ASCII byte passes through. Non-ASCII is only reachable above.
        out.push(bytes[i] as char);
        i += 1;
    }
    SanitizedDiagnostic {
        sanitized: out,
        was_redacted: redacted,
    }
}

/// Whether `name` is secret-shaped (`KEY`, `TOKEN`, `SECRET`, `PASS`, `CRED`,
/// case-insensitive) and within the maximum identifier length.
fn is_secret_shaped_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 48 {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    let Ok(upper) = std::str::from_utf8(&upper) else {
        return false;
    };
    upper.contains("KEY")
        || upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASS")
        || upper.contains("CRED")
}

/// Try to match a secret-shaped key/value pair at byte `start`; on success
/// return the byte index just past the value run.
///
/// Both unquoted keys (`SECRET=val`, `api_key: val`) and quoted JSON/YAML/JS
/// object keys (`"password": "xxx"`, `'api_key': 'xxx'`) are recognized. The
/// key must be secret-shaped (`KEY`, `TOKEN`, `SECRET`, `PASS`, `CRED`,
/// case-insensitive) and be followed by `=` or `:` and a non-empty value run.
/// Quoted values are consumed whole (including the closing quote) so no
/// secret bytes or stray quotes leak; unquoted values stop at whitespace,
/// `;`, `,`, `}`, `]`, or either quote character.
fn try_match_secret(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len() {
        return None;
    }
    let mut cursor = if matches!(bytes[start], b'"' | b'\'') {
        let quote = bytes[start];
        let name_start = start + 1;
        let name_end = bytes[name_start..]
            .iter()
            .position(|b| !b.is_ascii_alphanumeric() && *b != b'_')
            .map(|position| name_start + position)?;
        if name_end == name_start
            || name_end - name_start > 48
            || name_end >= bytes.len()
            || bytes[name_end] != quote
            || !is_secret_shaped_name(&bytes[name_start..name_end])
        {
            return None;
        }
        name_end + 1
    } else {
        let name_end = bytes[start..]
            .iter()
            .position(|b| !b.is_ascii_alphanumeric() && *b != b'_')
            .map(|position| start + position)?;
        if name_end == start
            || name_end - start > 48
            || !is_secret_shaped_name(&bytes[start..name_end])
        {
            return None;
        }
        name_end
    };
    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
        cursor += 1;
    }
    if cursor >= bytes.len() || !matches!(bytes[cursor], b'=' | b':') {
        return None;
    }
    cursor += 1;
    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
        cursor += 1;
    }
    if cursor >= bytes.len() {
        return None;
    }
    // Quoted value: consume the opening quote, the whole quoted body, and the
    // matching closing quote (with backslash escapes) so the secret cannot
    // leak and no stray quote survives. An unterminated quote runs to the end
    // of the line.
    if matches!(bytes[cursor], b'"' | b'\'') {
        let quote = bytes[cursor];
        cursor += 1;
        let value_start = cursor;
        while cursor < bytes.len() {
            if bytes[cursor] == b'\\' && cursor + 1 < bytes.len() {
                cursor += 2;
                continue;
            }
            if bytes[cursor] == quote {
                break;
            }
            if matches!(bytes[cursor], b'\n' | b'\r') {
                break;
            }
            cursor += 1;
        }
        if cursor == value_start {
            return None;
        }
        // Consume the closing quote when present; otherwise stop at the line end.
        if cursor < bytes.len() && bytes[cursor] == quote {
            cursor += 1;
        }
        return Some(cursor);
    }
    let value_start = cursor;
    while cursor < bytes.len()
        && !matches!(
            bytes[cursor],
            b' ' | b'\t' | b'\n' | b'\r' | b';' | b',' | b'}' | b']' | b'"' | b'\''
        )
    {
        cursor += 1;
    }
    if cursor == value_start {
        return None;
    }
    Some(cursor)
}

/// Redact secret-shaped `name=value`, `name: value` and quoted JSON/YAML-style
/// `"name": "value"` pairs from `text`.
///
/// Unlike [`sanitize_diagnostic`], this helper does **not** rewrite absolute
/// host paths or long non-ASCII runs, so callers that already gate access by
/// path and scope can strip credentials from authorized text without
/// clobbering legitimate non-ASCII content such as CJK text. When nothing
/// matches, the returned text equals `text`.
pub fn redact_secrets_in_text(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied_until = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(end) = try_match_secret(bytes, i) {
            out.push_str(&text[copied_until..i]);
            out.push_str("[REDACTED_SECRET]");
            i = end;
            copied_until = end;
            continue;
        }
        // Advance a whole UTF-8 scalar so slicing stays on char boundaries.
        let char_len = text[i..].chars().next().map_or(1, char::len_utf8);
        i += char_len;
    }
    out.push_str(&text[copied_until..]);
    out
}

/// Byte length of a sensitive Unix absolute root prefix at the start of
/// `text`, if any. Only leading system/home roots are matched here (not
/// arbitrary slashes) so relative paths and fractions are not misclassified.
fn unix_absolute_root_len(text: &str) -> Option<usize> {
    const ROOTS: &[&str] = &[
        "/Users/",
        "/home/",
        "/root/",
        "/etc/",
        "/var/",
        "/private/",
        "/tmp/",
        "/opt/",
        "/usr/",
        "/srv/",
        "/proc/",
        "/sys/",
        "/mnt/",
        "/media/",
        "/dev/",
        "/bin/",
        "/sbin/",
        "/lib/",
    ];
    ROOTS
        .iter()
        .find(|root| text.starts_with(**root))
        .map(|root| root.len())
}

/// Build the canonical envelope from raw facts, enforcing disclosure and
/// coverage invariants, then hash its canonical encoding into
/// [`ChangeFactsEnvelope::output_digest`].
///
/// # Errors
///
/// Returns `Err` with a machine-readable reason when:
///
/// * `known_rule_version` is `false` — the verifier could never recompute;
/// * `covered_full` is set while `missing_pages > 0` or `cancelled` is set;
/// * any locator carries an absolute host path or an inverted span
///   (`start > end`);
/// * any `error_codes` entry is not machine-code shaped (raw sensitive text).
///
/// Diagnostics are never rejected: each leak is rewritten by
/// [`sanitize_diagnostic`] instead.
pub fn build_facts_envelope(input: &FactsInput) -> Result<ChangeFactsEnvelope, String> {
    if !input.known_rule_version {
        return Err("unknown_rule_version".to_string());
    }
    if input.covered_full && (input.missing_pages > 0 || input.cancelled) {
        return Err("coverage_inconsistent".to_string());
    }
    for locator in &input.locators {
        if contains_absolute_path(&locator.rel_path) {
            return Err("absolute_path_in_locator".to_string());
        }
        if locator.start > locator.end {
            return Err("invalid_locator_span".to_string());
        }
    }
    for code in &input.error_codes {
        if !is_machine_code(code) {
            return Err("non_machine_error_code".to_string());
        }
    }
    let mut envelope = ChangeFactsEnvelope {
        schema_version: FACTS_SCHEMA_VERSION.to_string(),
        algorithm_version: input.algorithm_version.clone(),
        left_revision: ContentRevision::of_bytes(&input.left_bytes),
        right_revision: ContentRevision::of_bytes(&input.right_bytes),
        rule_digest: ContentRevision::of_bytes(&input.rule_bytes),
        covered_full: input.covered_full,
        missing_pages: input.missing_pages,
        cancelled: input.cancelled,
        known_rule_version: input.known_rule_version,
        output_digest: ContentRevision(String::new()),
        locators: input.locators.clone(),
        error_codes: input.error_codes.clone(),
        relative_diagnostics: input
            .diagnostics
            .iter()
            .map(|line| sanitize_diagnostic(line).sanitized)
            .collect(),
    };
    envelope.output_digest = compute_output_digest(&envelope);
    Ok(envelope)
}

/// Verify one envelope against supplied material in the given replay mode.
///
/// The envelope's own [`ChangeFactsEnvelope::output_digest`] is always
/// recomputed over its length-prefixed canonical encoding; a mismatch means any
/// covered field (versions, revisions, flags, locators, codes, diagnostics) was
/// altered and yields [`ReplayVerdict::TamperDetected`] with
/// `field = "output_digest"`. A locator carrying an absolute host path is
/// treated the same way with `field = "locators"`.
///
/// In [`ReplayMode::WithSources`] and [`ReplayMode::WithSourcesAndRules`],
/// supplied source bytes are re-hashed and compared; a mismatch — including a
/// single-byte change — yields `TamperDetected` with `field = "left_revision"`
/// or `"right_revision"`. In [`ReplayMode::WithSourcesAndRules`] the same
/// applies to rule bytes with `field = "rule_digest"`.
///
/// When the envelope blocks full coverage (`!covered_full`, `missing_pages > 0`,
/// `cancelled`) or the rule version is unknown, the verdict is downgraded to
/// [`ReplayVerdict::CannotClaimFullRecomputation`] — but only after
/// self-consistency holds, so tampering is always detected first. Withheld
/// sources or rules in a mode that needs them, on an otherwise consistent and
/// fully-covering envelope, yield [`ReplayVerdict::SummaryValidOnly`];
/// [`ReplayMode::SummaryOnly`] with a consistent envelope also yields
/// `SummaryValidOnly`, since nothing was recomputed.
pub fn verify_facts_replay(
    env: &ChangeFactsEnvelope,
    mode: ReplayMode,
    left_bytes: Option<&[u8]>,
    right_bytes: Option<&[u8]>,
    rule_bytes: Option<&[u8]>,
) -> ReplayVerdict {
    // Self-consistency: re-hash the canonical encoding and compare.
    if compute_output_digest(env) != env.output_digest {
        return ReplayVerdict::TamperDetected {
            field: "output_digest".to_string(),
        };
    }
    // Disclosure re-check: an exported locator must stay relative.
    if env
        .locators
        .iter()
        .any(|locator| contains_absolute_path(&locator.rel_path))
    {
        return ReplayVerdict::TamperDetected {
            field: "locators".to_string(),
        };
    }
    // Coverage and rule-version preconditions block full-recomputation claims.
    if let Some(reason) = coverage_block_reason(env) {
        return ReplayVerdict::CannotClaimFullRecomputation { reason };
    }
    // Summary-only verification never recomputes, so it can only confirm the
    // summary is self-consistent.
    if mode == ReplayMode::SummaryOnly {
        return ReplayVerdict::SummaryValidOnly;
    }
    // Source recomputation (WithSources and WithSourcesAndRules).
    match left_bytes {
        Some(bytes) if ContentRevision::of_bytes(bytes) == env.left_revision => {}
        Some(_) => {
            return ReplayVerdict::TamperDetected {
                field: "left_revision".to_string(),
            }
        }
        None => return ReplayVerdict::SummaryValidOnly,
    }
    match right_bytes {
        Some(bytes) if ContentRevision::of_bytes(bytes) == env.right_revision => {}
        Some(_) => {
            return ReplayVerdict::TamperDetected {
                field: "right_revision".to_string(),
            }
        }
        None => return ReplayVerdict::SummaryValidOnly,
    }
    // Rule recomputation (WithSourcesAndRules only).
    if mode == ReplayMode::WithSourcesAndRules {
        match rule_bytes {
            Some(bytes) if ContentRevision::of_bytes(bytes) == env.rule_digest => {}
            Some(_) => {
                return ReplayVerdict::TamperDetected {
                    field: "rule_digest".to_string(),
                }
            }
            None => return ReplayVerdict::SummaryValidOnly,
        }
    }
    ReplayVerdict::VerifiedFullRecomputation
}

/// Why the envelope blocks a full-recomputation claim, if it does.
fn coverage_block_reason(env: &ChangeFactsEnvelope) -> Option<String> {
    if env.cancelled {
        Some("cancelled_run".to_string())
    } else if !env.known_rule_version {
        Some("unknown_rule_version".to_string())
    } else if env.missing_pages > 0 {
        Some("missing_pages".to_string())
    } else if !env.covered_full {
        Some("partial_coverage".to_string())
    } else {
        None
    }
}

/// Whether `text` starts with an absolute host path: a Windows drive root
/// (`C:\` or `C:/`, case-insensitive), a UNC root (`\\host`), or a Unix
/// absolute path starting with `/` (covering `/Users/`, `/home/`, `/root/`,
/// `/etc/`, `/var/`, `/private/`, and every other Unix root). Only the path
/// *prefix* is matched, so relative names or keys that merely contain such a
/// substring (for example `note:C:\` inside a key) are not flagged.
fn contains_absolute_path(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    if bytes.len() >= 2 && bytes[0] == b'\\' && bytes[1] == b'\\' {
        return true;
    }
    text.starts_with('/')
}

/// Append a length-prefixed UTF-8 field to the canonical digest buffer.
fn push_field(buffer: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    buffer.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buffer.extend_from_slice(bytes);
}

/// Compute the canonical [`ContentRevision`] digest of an envelope: every
/// field except `output_digest` itself, encoded as length-prefixed UTF-8 fields
/// in a fixed order, with each list (`locators`, `error_codes`,
/// `relative_diagnostics`) prefixed by its big-endian element count. The
/// length prefixes make the encoding unambiguous, so re-serialization, side
/// swaps, cross-list shifts, non-BMP changes, and single-byte changes all
/// alter the digest.
fn compute_output_digest(env: &ChangeFactsEnvelope) -> ContentRevision {
    let mut buffer = Vec::new();
    buffer.extend_from_slice(FACTS_SCHEMA_VERSION.as_bytes());
    push_field(&mut buffer, &env.schema_version);
    push_field(&mut buffer, &env.algorithm_version);
    push_field(&mut buffer, env.left_revision.as_str());
    push_field(&mut buffer, env.right_revision.as_str());
    push_field(&mut buffer, env.rule_digest.as_str());
    buffer.push(u8::from(env.covered_full));
    buffer.extend_from_slice(&env.missing_pages.to_be_bytes());
    buffer.push(u8::from(env.cancelled));
    buffer.push(u8::from(env.known_rule_version));
    // Every list is preceded by its big-endian element count so that shifting
    // an item between lists can never collide with the sequential fields.
    buffer.extend_from_slice(&(env.locators.len() as u64).to_be_bytes());
    for locator in &env.locators {
        push_field(&mut buffer, &locator.rel_path);
        buffer.extend_from_slice(&locator.start.to_be_bytes());
        buffer.extend_from_slice(&locator.end.to_be_bytes());
        match &locator.key {
            Some(key) => {
                buffer.push(1);
                push_field(&mut buffer, key);
            }
            None => buffer.push(0),
        }
    }
    buffer.extend_from_slice(&(env.error_codes.len() as u64).to_be_bytes());
    for code in &env.error_codes {
        push_field(&mut buffer, code);
    }
    buffer.extend_from_slice(&(env.relative_diagnostics.len() as u64).to_be_bytes());
    for diagnostic in &env.relative_diagnostics {
        push_field(&mut buffer, diagnostic);
    }
    ContentRevision::of_bytes(&buffer)
}

fn error_code_slug(code: diff_core::ErrorCode) -> &'static str {
    use diff_core::ErrorCode;
    match code {
        ErrorCode::UnsupportedFormat => "unsupported_format",
        ErrorCode::DecodeError => "decode_error",
        ErrorCode::AmbiguousKey => "ambiguous_key",
        ErrorCode::LimitExceeded => "limit_exceeded",
        ErrorCode::ReadError => "read_error",
        ErrorCode::StaleRevision => "stale_revision",
        ErrorCode::InvalidCursor => "invalid_cursor",
        ErrorCode::InvalidRule => "invalid_rule",
        ErrorCode::InvalidRequest => "invalid_request",
    }
}

/// Assemble a canonical [`ChangeFactsEnvelope`] directly from a locator pair
/// report (`crate::locators::LocatorPairReport`) and source/rule bytes.
///
/// Preview-truncated or paginated reports force `covered_full = false` and
/// record non-zero `missing_pages` so callers cannot promote partial checks to
/// full-recomputation verdicts.
pub fn facts_from_locator_report(
    algorithm_version: &str,
    report: &crate::locators::LocatorPairReport,
    left_bytes: &[u8],
    right_bytes: &[u8],
    rule_bytes: &[u8],
    diagnostics: &[String],
    error_codes: &[String],
) -> Result<ChangeFactsEnvelope, String> {
    use crate::locators::CoverageScope;
    let (covered_full, missing_pages) = match report.coverage {
        CoverageScope::FullObject => (true, 0),
        CoverageScope::PreviewLines { truncated_tail, .. } => (false, usize::from(truncated_tail)),
        CoverageScope::PaginatedSlice { has_more, .. } => (false, usize::from(has_more)),
        CoverageScope::UnknownScope => (false, 1),
    };
    let mut locators = Vec::new();
    for (left_opt, right_opt, _) in &report.diffs {
        for loc in [left_opt, right_opt].into_iter().flatten() {
            locators.push(LocatorRef {
                rel_path: loc.rel_path.clone(),
                start: loc.byte_span.start,
                end: loc.byte_span.end,
                key: loc.record_key.clone(),
            });
        }
    }
    let input = FactsInput {
        algorithm_version: algorithm_version.to_string(),
        left_bytes: left_bytes.to_vec(),
        right_bytes: right_bytes.to_vec(),
        rule_bytes: rule_bytes.to_vec(),
        covered_full,
        missing_pages,
        cancelled: false,
        known_rule_version: true,
        locators,
        diagnostics: diagnostics.to_vec(),
        error_codes: error_codes.to_vec(),
    };
    build_facts_envelope(&input)
}

/// Assemble a canonical [`ChangeFactsEnvelope`] from one [`crate::CompareResponse`]
/// together with the compared side bytes and canonical rule payload.
pub fn facts_from_compare_response(
    response: &crate::CompareResponse,
    left_bytes: &[u8],
    right_bytes: &[u8],
    rule_bytes: &[u8],
) -> Result<ChangeFactsEnvelope, String> {
    match &response.outcome {
        crate::CompareOutcome::Pair { result } => {
            let cancelled = result.state == diff_core::RunState::Cancelled;
            let partial = result.changes_truncated
                || result.has_more
                || result.coverage.state != diff_core::CoverageState::Complete;
            let covered_full =
                result.state == diff_core::RunState::Completed && !partial && !cancelled;
            let missing_pages = usize::from(partial);
            let mut locators = Vec::new();
            for change in &result.changes {
                for side_loc in [&change.left, &change.right].into_iter().flatten() {
                    locators.push(LocatorRef {
                        rel_path: result.scope.clone(),
                        start: side_loc.span.start,
                        end: side_loc.span.end,
                        key: change.row_key.clone(),
                    });
                }
            }
            let error_codes: Vec<String> = result
                .errors
                .iter()
                .map(|err| error_code_slug(err.code).to_string())
                .collect();
            let diagnostics: Vec<String> = result
                .errors
                .iter()
                .map(|err| err.message.clone())
                .collect();
            let input = FactsInput {
                algorithm_version: result
                    .adapter_version
                    .clone()
                    .unwrap_or_else(|| "diff-core/1".to_string()),
                left_bytes: left_bytes.to_vec(),
                right_bytes: right_bytes.to_vec(),
                rule_bytes: rule_bytes.to_vec(),
                covered_full,
                missing_pages,
                cancelled,
                known_rule_version: true,
                locators,
                diagnostics,
                error_codes,
            };
            build_facts_envelope(&input)
        }
        crate::CompareOutcome::Error { error } => {
            let code = serde_json::to_value(error.code)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| "invalid_request".to_string());
            let input = FactsInput {
                algorithm_version: "diff-sdk/1".to_string(),
                left_bytes: left_bytes.to_vec(),
                right_bytes: right_bytes.to_vec(),
                rule_bytes: rule_bytes.to_vec(),
                covered_full: false,
                missing_pages: 1,
                cancelled: false,
                known_rule_version: true,
                locators: Vec::new(),
                diagnostics: vec![error.message.clone()],
                error_codes: vec![code],
            };
            build_facts_envelope(&input)
        }
        #[cfg(feature = "directory")]
        crate::CompareOutcome::Directory { report } => {
            let cancelled = report.state == diff_local::scan::DirectoryState::Cancelled;
            let covered_full = report.state == diff_local::scan::DirectoryState::Complete;
            let missing_pages = usize::from(!covered_full);
            let diagnostics: Vec<String> = report
                .scan_issues
                .iter()
                .map(|issue| issue.message.clone())
                .collect();
            let input = FactsInput {
                algorithm_version: report.adapter_version.clone(),
                left_bytes: left_bytes.to_vec(),
                right_bytes: right_bytes.to_vec(),
                rule_bytes: rule_bytes.to_vec(),
                covered_full,
                missing_pages,
                cancelled,
                known_rule_version: true,
                locators: Vec::new(),
                diagnostics,
                error_codes: Vec::new(),
            };
            build_facts_envelope(&input)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALGO: &str = "compare-all/1";
    const LEFT: &[u8] = b"alpha\nbeta\n";
    const RIGHT: &[u8] = b"alpha\ngamma\n";
    const RULES: &[u8] = b"rules v1";

    fn locator(rel: &str, key: Option<&str>) -> LocatorRef {
        LocatorRef {
            rel_path: rel.to_string(),
            start: 0,
            end: 16,
            key: key.map(str::to_string),
        }
    }

    fn base_input() -> FactsInput {
        FactsInput {
            algorithm_version: ALGO.to_string(),
            left_bytes: LEFT.to_vec(),
            right_bytes: RIGHT.to_vec(),
            rule_bytes: RULES.to_vec(),
            covered_full: true,
            missing_pages: 0,
            cancelled: false,
            known_rule_version: true,
            locators: vec![
                locator("data/left.csv", Some("row-1")),
                locator("data/right.csv", None),
            ],
            diagnostics: vec!["column total changed by 1".to_string()],
            error_codes: vec!["E1001".to_string()],
        }
    }

    #[test]
    fn envelope_roundtrips_and_digest_is_stable() {
        let env = build_facts_envelope(&base_input()).expect("valid facts");
        let json = serde_json::to_string(&env).unwrap();
        let decoded: ChangeFactsEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, env);
        assert_eq!(decoded.schema_version, FACTS_SCHEMA_VERSION);
        // Same inputs, same canonical encoding, same digest.
        let again = build_facts_envelope(&base_input()).unwrap();
        assert_eq!(again.output_digest, env.output_digest);
    }

    #[test]
    fn non_bmp_keys_survive_verbatim() {
        let mut input = base_input();
        input.locators = vec![
            locator("data/t.csv", Some("🔑")),
            locator("data/t.csv", Some("\u{1F600}")),
        ];
        let env = build_facts_envelope(&input).unwrap();
        assert_eq!(env.locators[0].key.as_deref(), Some("🔑"));
        assert_eq!(env.locators[1].key.as_deref(), Some("\u{1F600}"));
        let json = serde_json::to_string(&env).unwrap();
        let decoded: ChangeFactsEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.locators[0].key, env.locators[0].key);
        // The digest covers the exact UTF-8 bytes of the key.
        assert_eq!(decoded.output_digest, env.output_digest);
    }

    #[test]
    fn key_change_alters_output_digest() {
        let mut input = base_input();
        let before = build_facts_envelope(&input).unwrap();
        input.locators[0].key = Some("row-2".to_string());
        let after = build_facts_envelope(&input).unwrap();
        assert_ne!(before.output_digest, after.output_digest);
    }

    #[test]
    fn duplicate_key_preservation_tokens_stay_distinct() {
        let mut input = base_input();
        input.locators = vec![
            locator("data/t.csv", Some("dup#1")),
            locator("data/t.csv", Some("dup#1")),
            locator("data/t.csv", Some("dup#2")),
        ];
        let env = build_facts_envelope(&input).unwrap();
        assert_eq!(env.locators.len(), 3);
        // Duplicate tokens are preserved positionally; the digest covers each.
        assert_eq!(env.locators[0].key, env.locators[1].key);
        assert_ne!(env.locators[0].key, env.locators[2].key);
        let mut swapped = env.clone();
        swapped.locators[1].key = Some("dup#3".to_string());
        assert_ne!(compute_output_digest(&swapped), swapped.output_digest);
    }

    #[test]
    fn side_swap_and_single_byte_source_change_alter_digests() {
        let input = base_input();
        let env = build_facts_envelope(&input).unwrap();
        // Side swap: left/right revisions exchange places.
        let mut swapped = env.clone();
        std::mem::swap(&mut swapped.left_revision, &mut swapped.right_revision);
        swapped.output_digest = compute_output_digest(&swapped);
        assert_ne!(swapped.output_digest, env.output_digest);
        // Single-byte source change alters left_revision and the digest.
        let mut one_byte = input.clone();
        one_byte.left_bytes[0] = b'b';
        let rebuilt = build_facts_envelope(&one_byte).unwrap();
        assert_ne!(rebuilt.left_revision, env.left_revision);
        assert_ne!(rebuilt.output_digest, env.output_digest);
        // Rule change alters rule_digest and the output digest.
        let mut rule_change = input.clone();
        rule_change.rule_bytes = b"rules v2".to_vec();
        let rule_rebuilt = build_facts_envelope(&rule_change).unwrap();
        assert_ne!(rule_rebuilt.rule_digest, env.rule_digest);
        assert_ne!(rule_rebuilt.output_digest, env.output_digest);
    }

    #[test]
    fn exact_decimal_strings_are_preserved() {
        let mut input = base_input();
        input.diagnostics = vec![
            "total 10000000000000000000000000000001.0".to_string(),
            "total 10000000000000000000000000000002.0".to_string(),
        ];
        let env = build_facts_envelope(&input).unwrap();
        assert_eq!(env.relative_diagnostics[0], input.diagnostics[0]);
        assert_eq!(env.relative_diagnostics[1], input.diagnostics[1]);
    }

    #[test]
    fn absolute_paths_in_diagnostics_are_redacted() {
        let mut input = base_input();
        input.diagnostics = vec![
            "failed reading C:\\Users\\alice\\secret.csv".to_string(),
            "failed reading c:/data/one.csv".to_string(),
            "failed reading /Users/bob/two.csv".to_string(),
            "failed reading /home/carol/three.csv".to_string(),
            "relative data/four.csv is fine".to_string(),
            // Whole-token consumption: the trailing part after the first
            // space is preserved, the path token is fully redacted.
            "failed reading C:\\Users\\alice my doc\\x.csv next".to_string(),
        ];
        let env = build_facts_envelope(&input).unwrap();
        for line in &env.relative_diagnostics {
            assert!(!line.contains("C:\\") && !line.contains("c:/"));
            assert!(!line.contains("/Users/") && !line.contains("/home/"));
            assert!(!line.contains("alice") && !line.contains("secret.csv"));
        }
        assert_eq!(
            env.relative_diagnostics[0],
            format!("failed reading {REDACTED_ABSOLUTE_PATH_CODE}")
        );
        assert_eq!(
            env.relative_diagnostics[4],
            "relative data/four.csv is fine"
        );
        // Documented edge: a path with spaces is redacted up to the first
        // space; the remainder stays visible (callers should pre-sanitize).
        assert_eq!(
            env.relative_diagnostics[5],
            format!("failed reading {REDACTED_ABSOLUTE_PATH_CODE} my doc\\x.csv next")
        );
    }

    #[test]
    fn environment_secrets_are_redacted() {
        let mut input = base_input();
        input.diagnostics = vec!["API_KEY=sk-9f8e7d6c5b exported".to_string()];
        let env = build_facts_envelope(&input).unwrap();
        assert_eq!(env.relative_diagnostics[0], "[REDACTED_SECRET] exported");
        let sanitized = sanitize_diagnostic("token: abc123 done");
        assert!(sanitized.was_redacted);
        assert_eq!(sanitized.sanitized, "[REDACTED_SECRET] done");
    }

    #[test]
    fn non_bmp_diagnostics_never_panic_and_short_runs_survive() {
        // The scanner is character-aware: a lone non-BMP key in a diagnostic
        // is preserved, and an 8+ byte non-ASCII run is redacted.
        let kept = sanitize_diagnostic("key 🔑 matched");
        assert!(!kept.was_redacted);
        assert_eq!(kept.sanitized, "key 🔑 matched");
        let raw = sanitize_diagnostic("payload 这是一个非常长的原始敏感文本片段");
        assert!(raw.was_redacted);
        assert!(raw.sanitized.contains("[REDACTED_RAW_TEXT]"));
    }

    #[test]
    fn absolute_paths_in_locators_are_refused() {
        let mut input = base_input();
        input.locators = vec![locator("C:\\Users\\alice\\x.csv", None)];
        assert_eq!(
            build_facts_envelope(&input).unwrap_err(),
            "absolute_path_in_locator"
        );
        let mut input = base_input();
        input.locators = vec![locator("/home/bob/x.csv", None)];
        assert_eq!(
            build_facts_envelope(&input).unwrap_err(),
            "absolute_path_in_locator"
        );
        // A key that merely contains a path-like substring is not a locator
        // path and must not be refused.
        let mut input = base_input();
        input.locators = vec![locator("data/x.csv", Some("note:C:\\x"))];
        assert!(build_facts_envelope(&input).is_ok());
    }

    #[test]
    fn builder_rejects_inconsistent_and_unsafe_facts() {
        let mut input = base_input();
        input.known_rule_version = false;
        assert_eq!(
            build_facts_envelope(&input).unwrap_err(),
            "unknown_rule_version"
        );
        let mut input = base_input();
        input.missing_pages = 2;
        assert_eq!(
            build_facts_envelope(&input).unwrap_err(),
            "coverage_inconsistent"
        );
        let mut input = base_input();
        input.cancelled = true;
        assert_eq!(
            build_facts_envelope(&input).unwrap_err(),
            "coverage_inconsistent"
        );
        let mut input = base_input();
        input.locators = vec![LocatorRef {
            rel_path: "a.csv".to_string(),
            start: 10,
            end: 4,
            key: None,
        }];
        assert_eq!(
            build_facts_envelope(&input).unwrap_err(),
            "invalid_locator_span"
        );
        let mut input = base_input();
        input.error_codes = vec!["failed at C:\\x.csv".to_string()];
        assert_eq!(
            build_facts_envelope(&input).unwrap_err(),
            "non_machine_error_code"
        );
    }

    #[test]
    fn missing_pages_and_partial_coverage_block_replay() {
        let input = FactsInput {
            covered_full: false,
            missing_pages: 3,
            ..base_input()
        };
        let env = build_facts_envelope(&input).unwrap();
        assert!(matches!(
            verify_facts_replay(
                &env,
                ReplayMode::WithSourcesAndRules,
                Some(LEFT),
                Some(RIGHT),
                Some(RULES)
            ),
            ReplayVerdict::CannotClaimFullRecomputation { reason } if reason == "missing_pages"
        ));
        let input = FactsInput {
            covered_full: false,
            ..base_input()
        };
        let env = build_facts_envelope(&input).unwrap();
        assert!(matches!(
            verify_facts_replay(&env, ReplayMode::SummaryOnly, None, None, None),
            ReplayVerdict::CannotClaimFullRecomputation { reason } if reason == "partial_coverage"
        ));
    }

    #[test]
    fn cancelled_and_unknown_version_block_replay() {
        // `build_facts_envelope` refuses these combinations, so the envelope
        // is assembled directly and re-digested to reach the verifier branch.
        let mut env = build_facts_envelope(&base_input()).unwrap();
        env.cancelled = true;
        env.output_digest = compute_output_digest(&env);
        assert!(matches!(
            verify_facts_replay(&env, ReplayMode::WithSourcesAndRules, Some(LEFT), Some(RIGHT), Some(RULES)),
            ReplayVerdict::CannotClaimFullRecomputation { reason } if reason == "cancelled_run"
        ));
        let mut env = build_facts_envelope(&base_input()).unwrap();
        env.known_rule_version = false;
        env.output_digest = compute_output_digest(&env);
        assert!(matches!(
            verify_facts_replay(&env, ReplayMode::SummaryOnly, None, None, None),
            ReplayVerdict::CannotClaimFullRecomputation { reason } if reason == "unknown_rule_version"
        ));
    }

    #[test]
    fn missing_sources_and_rules_downgrade_cleanly() {
        let env = build_facts_envelope(&base_input()).unwrap();
        assert!(matches!(
            verify_facts_replay(&env, ReplayMode::WithSources, None, Some(RIGHT), None),
            ReplayVerdict::SummaryValidOnly
        ));
        assert!(matches!(
            verify_facts_replay(
                &env,
                ReplayMode::WithSourcesAndRules,
                Some(LEFT),
                Some(RIGHT),
                None
            ),
            ReplayVerdict::SummaryValidOnly
        ));
        assert!(matches!(
            verify_facts_replay(&env, ReplayMode::SummaryOnly, None, None, None),
            ReplayVerdict::SummaryValidOnly
        ));
    }

    #[test]
    fn single_byte_source_tamper_is_detected() {
        let env = build_facts_envelope(&base_input()).unwrap();
        let mut left = LEFT.to_vec();
        left[6] = b'B'; // single-byte change inside the left source
        assert!(matches!(
            verify_facts_replay(&env, ReplayMode::WithSources, Some(&left), Some(RIGHT), None),
            ReplayVerdict::TamperDetected { field } if field == "left_revision"
        ));
        let mut right = RIGHT.to_vec();
        right[11] = b'G';
        assert!(matches!(
            verify_facts_replay(&env, ReplayMode::WithSources, Some(LEFT), Some(&right), None),
            ReplayVerdict::TamperDetected { field } if field == "right_revision"
        ));
    }

    #[test]
    fn rule_tamper_and_envelope_field_tamper_are_detected() {
        let env = build_facts_envelope(&base_input()).unwrap();
        assert!(matches!(
            verify_facts_replay(
                &env,
                ReplayMode::WithSourcesAndRules,
                Some(LEFT),
                Some(RIGHT),
                Some(b"rules v2")
            ),
            ReplayVerdict::TamperDetected { field } if field == "rule_digest"
        ));
        // Tampering a covered field invalidates the self-digest.
        let mut tampered = env.clone();
        tampered.locators[0].end += 1;
        assert!(matches!(
            verify_facts_replay(&tampered, ReplayMode::SummaryOnly, None, None, None),
            ReplayVerdict::TamperDetected { field } if field == "output_digest"
        ));
        let mut tampered = env.clone();
        tampered.missing_pages = 1;
        assert!(matches!(
            verify_facts_replay(&tampered, ReplayMode::SummaryOnly, None, None, None),
            ReplayVerdict::TamperDetected { field } if field == "output_digest"
        ));
    }

    #[test]
    fn absolute_path_locator_invelope_is_tamper() {
        let env = build_facts_envelope(&base_input()).unwrap();
        let mut tampered = env.clone();
        tampered.locators[0].rel_path = "C:\\Users\\alice\\x.csv".to_string();
        // Re-digest so only the disclosure check can catch it.
        tampered.output_digest = compute_output_digest(&tampered);
        assert!(matches!(
            verify_facts_replay(&tampered, ReplayMode::SummaryOnly, None, None, None),
            ReplayVerdict::TamperDetected { field } if field == "locators"
        ));
    }

    #[test]
    fn quoted_secrets_are_redacted_without_plaintext_or_stray_quotes() {
        let double = sanitize_diagnostic(r#"SECRET="sk_prod_9988" exported"#);
        assert!(double.was_redacted);
        assert_eq!(double.sanitized, "[REDACTED_SECRET] exported");
        assert!(!double.sanitized.contains("sk_prod_9988"));
        assert!(!double.sanitized.contains('"'));

        let single = sanitize_diagnostic("api_key='tok_live_123' done");
        assert!(single.was_redacted);
        assert_eq!(single.sanitized, "[REDACTED_SECRET] done");
        assert!(!single.sanitized.contains("tok_live_123"));
        assert!(!single.sanitized.contains('\''));

        // Through the envelope builder the same rule holds.
        let mut input = base_input();
        input.diagnostics = vec![
            r#"config SECRET="sk_prod_9988" loaded"#.to_string(),
            "config token='tok_live_123' loaded".to_string(),
        ];
        let env = build_facts_envelope(&input).unwrap();
        assert_eq!(
            env.relative_diagnostics[0],
            "config [REDACTED_SECRET] loaded"
        );
        assert_eq!(
            env.relative_diagnostics[1],
            "config [REDACTED_SECRET] loaded"
        );
    }

    #[test]
    fn quoted_json_secret_pairs_are_redacted_while_plain_fields_survive() {
        let json = r#"{"api_key": "sk_live_987", "password": "pw!@#", "token": "tok_456", "name": "alice"}"#;
        let sanitized = sanitize_diagnostic(json);
        assert!(sanitized.was_redacted);
        assert_eq!(
            sanitized.sanitized,
            r#"{[REDACTED_SECRET], [REDACTED_SECRET], [REDACTED_SECRET], "name": "alice"}"#
        );
        for secret in [
            "sk_live_987",
            "pw!@#",
            "tok_456",
            "api_key",
            "password",
            "token",
        ] {
            assert!(
                !sanitized.sanitized.contains(secret),
                "secret `{secret}` leaked: {}",
                sanitized.sanitized
            );
        }

        let single = sanitize_diagnostic(
            r#"{'client_secret': 'abc123', 'credential': 'def456', 'access_token': 'tok789', 'auth_key': 'key000', 'note': 'ok'}"#,
        );
        assert!(single.was_redacted);
        assert_eq!(
            single.sanitized,
            r#"{[REDACTED_SECRET], [REDACTED_SECRET], [REDACTED_SECRET], [REDACTED_SECRET], 'note': 'ok'}"#
        );
        for secret in ["abc123", "def456", "tok789", "key000"] {
            assert!(!single.sanitized.contains(secret));
        }

        // Quoted values containing commas are consumed whole; unquoted JSON
        // values stop before the closing comma or brace.
        let comma_value = sanitize_diagnostic(r#"{"token": "a,b", "ok": true}"#);
        assert_eq!(comma_value.sanitized, r#"{[REDACTED_SECRET], "ok": true}"#);
        let unquoted_value = sanitize_diagnostic(r#"{"token": abc123, "ok": true}"#);
        assert_eq!(
            unquoted_value.sanitized,
            r#"{[REDACTED_SECRET], "ok": true}"#
        );

        // Empty quoted values stay untouched.
        let empty = sanitize_diagnostic(r#"{"token": "", "ok": 1}"#);
        assert!(!empty.was_redacted);
        assert_eq!(empty.sanitized, r#"{"token": "", "ok": 1}"#);
    }

    #[test]
    fn redact_secrets_in_text_keeps_non_secret_cjk_and_paths() {
        let json = r#"{"password": "super_secret_val", "note": "中文内容"}"#;
        let redacted = redact_secrets_in_text(json);
        assert_eq!(redacted, r#"{[REDACTED_SECRET], "note": "中文内容"}"#);
        assert!(!redacted.contains("super_secret_val"));
        assert!(redacted.contains("中文内容"));

        let plain = "read /etc/passwd 并保留 中文内容";
        assert_eq!(redact_secrets_in_text(plain), plain);
    }

    #[test]
    fn sensitive_unix_system_paths_are_rejected_as_absolute_locators() {
        for path in [
            "/root/.ssh/id_rsa",
            "/etc/shadow",
            "/var/log/app.log",
            "/tmp/x",
        ] {
            let mut input = base_input();
            input.locators = vec![locator(path, None)];
            assert_eq!(
                build_facts_envelope(&input).unwrap_err(),
                "absolute_path_in_locator",
                "path `{path}` must be refused"
            );
        }
        // Relative forward-slash locators remain valid.
        let mut input = base_input();
        input.locators = vec![locator("src/main.rs", None)];
        assert!(build_facts_envelope(&input).is_ok());
        // Diagnostics also redact system roots.
        let sanitized = sanitize_diagnostic("failed reading /etc/passwd now");
        assert!(sanitized.was_redacted);
        assert_eq!(
            sanitized.sanitized,
            format!("failed reading {REDACTED_ABSOLUTE_PATH_CODE} now")
        );
        assert!(!sanitized.sanitized.contains("passwd"));
    }

    #[test]
    fn shifting_items_between_error_codes_and_diagnostics_changes_digest() {
        let mut code_first = base_input();
        code_first.error_codes = vec!["CODE_X".to_string()];
        code_first.diagnostics = Vec::new();
        let mut diag_first = base_input();
        diag_first.error_codes = Vec::new();
        diag_first.diagnostics = vec!["CODE_X".to_string()];
        let env_code = build_facts_envelope(&code_first).unwrap();
        let env_diag = build_facts_envelope(&diag_first).unwrap();
        assert_eq!(env_code.error_codes, vec!["CODE_X".to_string()]);
        assert_eq!(env_diag.relative_diagnostics, vec!["CODE_X".to_string()]);
        assert_ne!(env_code.output_digest, env_diag.output_digest);
        assert_ne!(
            compute_output_digest(&env_code),
            compute_output_digest(&env_diag)
        );
    }

    #[test]
    fn full_recomputation_succeeds_only_with_every_precondition() {
        let env = build_facts_envelope(&base_input()).unwrap();
        assert_eq!(
            verify_facts_replay(
                &env,
                ReplayMode::WithSourcesAndRules,
                Some(LEFT),
                Some(RIGHT),
                Some(RULES)
            ),
            ReplayVerdict::VerifiedFullRecomputation
        );
        assert_eq!(
            verify_facts_replay(&env, ReplayMode::WithSources, Some(LEFT), Some(RIGHT), None),
            ReplayVerdict::VerifiedFullRecomputation
        );
    }
}
