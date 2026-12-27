//! Read-only unified patch preview and partial-success analysis.
//!
//! This module wraps [`ca_diff::patch::parse_patch`] and
//! [`ca_diff::patch::apply_patch`] to produce a structured, serializable
//! preview of what a unified patch *would* do to an original document, without
//! ever touching the filesystem.
//!
//! [`preview_unified_patch`] parses a single-file unified patch and applies it
//! purely in memory, classifying every hunk as [`HunkStatus::AppliedExact`],
//! [`HunkStatus::Moved`] (matched at a shifted offset) or
//! [`HunkStatus::Rejected`] (context did not match). Patches declaring more
//! than one file fail closed with [`PatchPreviewError::MultiFileUnsupported`];
//! callers that hold originals for several files use
//! [`preview_unified_patch_files`], which applies each file patch to its own
//! original text. Per file the preview reports the exact 0-based original hunk
//! indices that moved or were rejected, a commit-readiness flag, and a
//! [`diff_core::ContentRevision`] digest of the resulting text.
//!
//! # Commit-readiness contract
//!
//! `can_commit` is `false` whenever any hunk was rejected, and is also `false`
//! when any hunk moved unless the caller explicitly confirmed moved hunks
//! through [`PatchPreviewPolicy::allow_moved_hunks`]. A rejected hunk can
//! therefore never be marked commit-ready while [`PatchPreviewPolicy::allow_partial_commit`]
//! is `false` (the default).
//!
//! # Read-only guarantee
//!
//! The module reads only the in-memory strings it is given. It performs no
//! filesystem access, no network access and writes nothing to disk.

use ca_diff::patch::{apply_patch, parse_patch, FilePatch, PatchError};
use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Outcome of applying a single unified-diff hunk to the original document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HunkStatus {
    /// The hunk matched the original context at its declared position and was
    /// applied unchanged.
    AppliedExact,
    /// The hunk's context matched, but only at a shifted offset from the
    /// declared position. The hunk was applied at the shifted location.
    Moved,
    /// The hunk's context did not match anywhere and the hunk was rejected.
    /// Its replacement text was not applied.
    Rejected,
}

/// Preview of a single hunk inside a file patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HunkPreview {
    /// Zero-based index of this hunk within its file patch, preserved exactly
    /// as the upstream applier reports it.
    pub hunk_index: usize,
    /// Declared starting line of the hunk's original (pre-image) side.
    pub old_start: usize,
    /// Number of original-side lines the hunk declares.
    pub old_count: usize,
    /// Declared starting line of the hunk's new (post-image) side.
    pub new_start: usize,
    /// Number of new-side lines the hunk declares.
    pub new_count: usize,
    /// How this hunk fared when the patch was applied in memory.
    pub status: HunkStatus,
    /// Optional human-readable explanation, e.g. why a hunk moved or was
    /// rejected. `None` for a cleanly applied hunk.
    pub reason: Option<String>,
}

/// Preview of one file patch inside a unified patch document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePatchPreview {
    /// Target path declared by the patch for this file.
    pub target_path: String,
    /// Total number of hunks declared by this file patch.
    pub total_hunks: usize,
    /// Number of hunks that applied cleanly at their declared positions
    /// ([`HunkStatus::AppliedExact`]).
    pub applied_count: usize,
    /// Zero-based indices of hunks that matched only at a shifted offset.
    pub moved_indices: Vec<usize>,
    /// Zero-based indices of hunks whose context did not match and were
    /// rejected.
    pub rejected_indices: Vec<usize>,
    /// `true` when every hunk applied cleanly at its declared position (no
    /// moved and no rejected hunk).
    pub all_hunks_clean: bool,
    /// `true` when the patch may be committed: no hunk was rejected and no
    /// hunk moved unless the caller confirmed moved hunks. A rejected hunk
    /// forces this to `false` unless partial commit is explicitly allowed.
    pub can_commit: bool,
    /// BLAKE3 content revision (via [`diff_core::ContentRevision::of_bytes`])
    /// of the resulting post-application text, formatted as `blake3:<hex>`.
    pub preview_digest: String,
    /// The full resulting text after applying the patch in memory.
    pub preview_text: String,
    /// Per-hunk preview entries, in original 0-based hunk order.
    pub hunks: Vec<HunkPreview>,
}

/// Caller-supplied policy controlling how a patch preview is graded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchPreviewPolicy {
    /// When `true`, hunks that matched only at a shifted offset are tolerated
    /// and do not block [`FilePatchPreview::can_commit`]. When `false` (the
    /// default), any moved hunk requires explicit confirmation and blocks the
    /// commit.
    pub allow_moved_hunks: bool,
    /// When `true`, a preview may be committed even if some hunks were
    /// rejected. When `false` (the default), any rejected hunk always forces
    /// [`FilePatchPreview::can_commit`] to `false`; any rejected hunk keeps a
    /// patch from being marked commit-ready under this default.
    pub allow_partial_commit: bool,
}

impl Default for PatchPreviewPolicy {
    /// Returns the conservative default: moved hunks are not tolerated and
    /// partial commits are not allowed, so any moved or rejected hunk blocks
    /// the commit until the caller explicitly confirms.
    fn default() -> Self {
        Self {
            allow_moved_hunks: false,
            allow_partial_commit: false,
        }
    }
}

/// Failure of [`preview_unified_patch`] or [`preview_unified_patch_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchPreviewError {
    /// The patch text could not be parsed as a unified diff.
    Parse {
        /// Zero-based line number the parser reports, when available.
        line: Option<usize>,
        /// Parser-provided diagnostic message.
        message: String,
    },
    /// The patch document parsed but contained no file patches and no hunks
    /// (or every file patch declared zero hunks).
    Empty,
    /// The patch declares more than one file patch, but
    /// [`preview_unified_patch`] only has one original document and refuses
    /// to apply later file patches onto the first file's text. Use
    /// [`preview_unified_patch_files`] to supply one original per file.
    MultiFileUnsupported {
        /// Number of file patches declared by the parsed patch document.
        file_count: usize,
    },
    /// No original text was found in the caller-supplied map for the given
    /// file patch path.
    MissingOriginal {
        /// Normalized path (with any standard `a/` or `b/` prefix stripped)
        /// for which no original text was supplied.
        path: String,
    },
}

impl fmt::Display for PatchPreviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatchPreviewError::Parse { line, message } => match line {
                Some(line) => write!(f, "patch parse error at line {line}: {message}"),
                None => write!(f, "patch parse error: {message}"),
            },
            PatchPreviewError::Empty => write!(f, "patch contains no hunks"),
            PatchPreviewError::MultiFileUnsupported { file_count } => write!(
                f,
                "patch contains {file_count} file patches; preview_unified_patch supports a single file (use preview_unified_patch_files for multi-file patches)"
            ),
            PatchPreviewError::MissingOriginal { path } => {
                write!(f, "no original text supplied for patch file '{path}'")
            }
        }
    }
}

impl std::error::Error for PatchPreviewError {}

/// Extract a displayable message from a [`PatchError`].
///
/// Prefers the error's `Display` output and falls back to its debug form so a
/// diagnostic is always available for [`PatchPreviewError::Parse`].
fn patch_error_message(error: &PatchError) -> String {
    let displayed = error.to_string();
    if displayed.trim().is_empty() {
        format!("{error:?}")
    } else {
        displayed
    }
}

/// Extract the declared target path of a file patch.
///
/// `ca_diff::patch::FilePatch` exposes the post-image path as `new_name`;
/// that is the path a commit would write to, so it is reported as the target.
/// Falls back to an empty string when the patch declares no path.
fn file_patch_path(patch: &FilePatch) -> String {
    patch.new_name.clone().unwrap_or_default()
}

/// Strip the standard unified-diff `a/` or `b/` prefix from a patch path.
fn strip_diff_prefix(path: &str) -> &str {
    path.strip_prefix("a/")
        .or_else(|| path.strip_prefix("b/"))
        .unwrap_or(path)
}

/// Find the original text for `file_patch` in `originals`.
///
/// The old and new declared paths are tried both exactly and with a standard
/// `a/` or `b/` prefix stripped, so callers may key the map by repository
/// relative paths while the patch headers carry `a/`/`b/` prefixes.
fn lookup_original<'a, S: AsRef<str>>(
    originals: &'a BTreeMap<String, S>,
    file_patch: &FilePatch,
) -> Option<&'a str> {
    let mut candidates: Vec<&str> = Vec::with_capacity(4);
    if let Some(old_name) = file_patch.old_name.as_deref() {
        candidates.push(old_name);
        let stripped = strip_diff_prefix(old_name);
        if stripped != old_name {
            candidates.push(stripped);
        }
    }
    if let Some(new_name) = file_patch.new_name.as_deref() {
        candidates.push(new_name);
        let stripped = strip_diff_prefix(new_name);
        if stripped != new_name {
            candidates.push(stripped);
        }
    }
    for candidate in candidates {
        if let Some(value) = originals.get(candidate) {
            return Some(value.as_ref());
        }
    }
    None
}

/// Build the canonical missing-original path for a file patch.
fn missing_original_path(file_patch: &FilePatch) -> String {
    let raw = file_patch
        .new_name
        .as_deref()
        .or(file_patch.old_name.as_deref())
        .unwrap_or("");
    strip_diff_prefix(raw).to_string()
}

/// Parse `patch_text` into its file patches, mapping parse failures onto
/// [`PatchPreviewError::Parse`] and rejecting empty or hunkless documents.
fn parse_non_empty_patch(patch_text: &str) -> Result<Vec<FilePatch>, PatchPreviewError> {
    if patch_text.trim().is_empty() {
        return Err(PatchPreviewError::Empty);
    }
    let mut patch = match parse_patch(patch_text) {
        Ok(patch) => patch,
        Err(error) => {
            return Err(PatchPreviewError::Parse {
                line: None,
                message: patch_error_message(&error),
            });
        }
    };
    let files = std::mem::take(&mut patch.files);
    if files.is_empty() || files.iter().all(|file| file.hunks.is_empty()) {
        return Err(PatchPreviewError::Empty);
    }
    Ok(files)
}

/// Build the reason text for a hunk classified as moved.
fn moved_reason(index: usize) -> String {
    format!("hunk {index} matched at a shifted offset; explicit confirmation required")
}

/// Build the reason text for a hunk classified as rejected.
fn rejected_reason(index: usize) -> String {
    format!("hunk {index} context did not match and was rejected")
}

/// Preview how `patch_text` would apply to `original_text` under `policy`.
///
/// The patch is parsed with [`parse_patch`] and applied entirely in memory with
/// [`apply_patch`]; no filesystem, network or other side effect occurs. For
/// each file patch the result records per-hunk [`HunkPreview`] entries, the
/// exact 0-based [`FilePatchPreview::moved_indices`] and
/// [`FilePatchPreview::rejected_indices`], a [`FilePatchPreview::preview_digest`]
/// of the resulting text, and the [`FilePatchPreview::can_commit`] flag.
///
/// This entry point accepts a single original document only. A patch
/// declaring more than one file patch fails closed with
/// [`PatchPreviewError::MultiFileUnsupported`] instead of applying later file
/// patches onto `original_text`; use [`preview_unified_patch_files`] to supply
/// one original per file.
///
/// # Errors
///
/// Returns [`PatchPreviewError::Parse`] when the patch text is not a valid
/// unified diff, [`PatchPreviewError::Empty`] when it parses but declares no
/// file patches or no hunks at all, and
/// [`PatchPreviewError::MultiFileUnsupported`] when it declares more than one
/// file patch.
pub fn preview_unified_patch(
    original_text: &str,
    patch_text: &str,
    policy: PatchPreviewPolicy,
) -> Result<Vec<FilePatchPreview>, PatchPreviewError> {
    let files = parse_non_empty_patch(patch_text)?;
    if files.len() > 1 {
        return Err(PatchPreviewError::MultiFileUnsupported {
            file_count: files.len(),
        });
    }

    let mut previews = Vec::with_capacity(files.len());
    for file_patch in &files {
        previews.push(preview_file_patch(original_text, file_patch, &policy));
    }
    Ok(previews)
}

/// Preview how a multi-file `patch_text` would apply when each file patch is
/// paired with its own original text.
///
/// Each file patch's declared old/new path is looked up in `originals`, first
/// exactly and then with a standard `a/` or `b/` prefix stripped. Every file
/// patch is applied purely in memory to the original text found for it; no
/// filesystem, network or other side effect occurs.
///
/// # Errors
///
/// Returns [`PatchPreviewError::Parse`] when the patch text is not a valid
/// unified diff, [`PatchPreviewError::Empty`] when it parses but declares no
/// file patches or no hunks at all, and
/// [`PatchPreviewError::MissingOriginal`] when any file patch has no matching
/// entry in `originals`.
pub fn preview_unified_patch_files<S: AsRef<str>>(
    originals: &BTreeMap<String, S>,
    patch_text: &str,
    policy: PatchPreviewPolicy,
) -> Result<Vec<FilePatchPreview>, PatchPreviewError> {
    let files = parse_non_empty_patch(patch_text)?;
    let mut previews = Vec::with_capacity(files.len());
    for file_patch in &files {
        let original_text = lookup_original(originals, file_patch).ok_or_else(|| {
            PatchPreviewError::MissingOriginal {
                path: missing_original_path(file_patch),
            }
        })?;
        previews.push(preview_file_patch(original_text, file_patch, &policy));
    }
    Ok(previews)
}

/// Build the preview for a single file patch.
fn preview_file_patch(
    original_text: &str,
    file_patch: &FilePatch,
    policy: &PatchPreviewPolicy,
) -> FilePatchPreview {
    let applied = apply_patch(original_text, file_patch);
    let total_hunks = file_patch.hunks.len();

    // `Applied::moved` and `Applied::rejected` carry the exact 0-based hunk
    // indices reported by the applier. Classify each hunk by consulting those
    // two index sets; any index in neither set applied cleanly. The sets are
    // collected first so the per-hunk pass only does membership tests.
    let moved_set: BTreeSet<usize> = applied.moved.iter().copied().collect();
    let rejected_set: BTreeSet<usize> = applied.rejected.iter().copied().collect();

    let mut hunks = Vec::with_capacity(total_hunks);
    let mut applied_count = 0usize;
    let mut moved_indices = Vec::new();
    let mut rejected_indices = Vec::new();

    for hunk in &file_patch.hunks {
        let index = hunks.len();
        let (status, reason) = if rejected_set.contains(&index) {
            rejected_indices.push(index);
            (HunkStatus::Rejected, Some(rejected_reason(index)))
        } else if moved_set.contains(&index) {
            moved_indices.push(index);
            (HunkStatus::Moved, Some(moved_reason(index)))
        } else {
            applied_count += 1;
            (HunkStatus::AppliedExact, None)
        };

        hunks.push(HunkPreview {
            hunk_index: index,
            old_start: hunk.old_start,
            old_count: hunk.old_count,
            new_start: hunk.new_start,
            new_count: hunk.new_count,
            status,
            reason,
        });
    }

    let all_hunks_clean = moved_indices.is_empty() && rejected_indices.is_empty();
    let can_commit = compute_can_commit(
        rejected_indices.is_empty(),
        moved_indices.is_empty(),
        policy,
    );

    FilePatchPreview {
        target_path: file_patch_path(file_patch),
        total_hunks,
        applied_count,
        moved_indices,
        rejected_indices,
        all_hunks_clean,
        can_commit,
        preview_digest: ContentRevision::of_bytes(applied.text.as_bytes()).to_string(),
        preview_text: applied.text,
        hunks,
    }
}

/// Decide commit readiness from hunk outcomes and the caller's policy.
///
/// A rejected hunk blocks the commit unless `allow_partial_commit` is set. A
/// moved hunk blocks the commit unless `allow_moved_hunks` is set.
fn compute_can_commit(no_rejected: bool, no_moved: bool, policy: &PatchPreviewPolicy) -> bool {
    if !no_rejected && !policy.allow_partial_commit {
        return false;
    }
    if !no_moved && !policy.allow_moved_hunks {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a unified patch that touches `a.txt` and `b.txt`.
    fn multi_file_patch() -> String {
        concat!(
            "--- a/a.txt\n",
            "+++ b/a.txt\n",
            "@@ -1,1 +1,1 @@\n",
            "-alpha\n",
            "+ALPHA\n",
            "--- a/b.txt\n",
            "+++ b/b.txt\n",
            "@@ -1,1 +1,1 @@\n",
            "-beta\n",
            "+BETA\n",
        )
        .to_string()
    }

    #[test]
    fn multi_file_patch_fails_closed_in_single_original_preview() {
        let patch = multi_file_patch();
        let result = preview_unified_patch("alpha\n", &patch, PatchPreviewPolicy::default());
        assert_eq!(
            result,
            Err(PatchPreviewError::MultiFileUnsupported { file_count: 2 })
        );
        let error = result.expect_err("multi-file patch must be rejected");
        assert!(
            !error.to_string().trim().is_empty(),
            "error display must carry a diagnostic"
        );
    }

    #[test]
    fn multi_file_preview_applies_each_patch_to_its_own_original() {
        let patch = multi_file_patch();
        let mut originals = BTreeMap::new();
        originals.insert("a.txt".to_string(), "alpha\n".to_string());
        originals.insert("b.txt".to_string(), "beta\n".to_string());

        let previews =
            preview_unified_patch_files(&originals, &patch, PatchPreviewPolicy::default())
                .expect("each file patch must apply to its own original");

        assert_eq!(previews.len(), 2);
        let a = previews
            .iter()
            .find(|preview| preview.target_path == "b/a.txt")
            .expect("preview for a.txt");
        assert_eq!(a.preview_text, "ALPHA\n");
        assert!(a.all_hunks_clean);
        assert!(a.can_commit);

        let b = previews
            .iter()
            .find(|preview| preview.target_path == "b/b.txt")
            .expect("preview for b.txt");
        assert_eq!(b.preview_text, "BETA\n");
        assert!(b.all_hunks_clean);
        assert!(b.can_commit);
    }

    #[test]
    fn multi_file_preview_reports_missing_original() {
        let patch = multi_file_patch();
        let mut originals = BTreeMap::new();
        originals.insert("a.txt".to_string(), "alpha\n".to_string());

        let result = preview_unified_patch_files(&originals, &patch, PatchPreviewPolicy::default());
        assert_eq!(
            result,
            Err(PatchPreviewError::MissingOriginal {
                path: "b.txt".to_string()
            })
        );
    }

    #[test]
    fn multi_file_preview_supports_exact_prefixed_keys() {
        let patch = multi_file_patch();
        let mut originals = BTreeMap::new();
        originals.insert("b/a.txt".to_string(), "alpha\n".to_string());
        originals.insert("a/b.txt".to_string(), "beta\n".to_string());

        let previews =
            preview_unified_patch_files(&originals, &patch, PatchPreviewPolicy::default())
                .expect("exact prefixed keys must resolve too");
        assert_eq!(previews.len(), 2);
        assert!(previews
            .iter()
            .any(|preview| preview.preview_text == "ALPHA\n"));
        assert!(previews
            .iter()
            .any(|preview| preview.preview_text == "BETA\n"));
    }
}
