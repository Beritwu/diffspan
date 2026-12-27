//! Local directory enumeration, strict path pairing and per-file scheduling.
//!
//! The module is available only with the `directory` feature. Enumeration and
//! tree alignment are implemented directly on `std::fs` (no external
//! filesystem crate): [`scan_local_tree`] walks one root read-only and
//! [`align_local_trees`] pairs the two scans into a deterministic aligned
//! tree. A small, deterministic local scheduler then reads each paired file
//! and calls [`diff_core::compare_pair`]. Compare All's own comparison
//! engines (`compare_quick`, `compare_contents_parallel`) are never invoked.
//!
//! # Security model (read-only, non-following)
//!
//! * Every classification uses the link-aware metadata of the enumeration
//!   entry itself (`DirEntry::file_type` plus `DirEntry::metadata`, which on
//!   Windows reuses the `FindNextFileW` attributes and on Unix is
//!   `fstatat(dirfd, AT_SYMLINK_NOFOLLOW)`); a second `symlink_metadata`
//!   syscall per entry is only paid for link entries. `std::fs::metadata`
//!   (following) is never called during classification, so a symlink's
//!   target metadata is never observed.
//! * A symlink **root** is refused: the scan fails instead of traversing
//!   outside the boundary (AUD-011).
//! * FIFOs, Unix sockets, character/block devices and other special file
//!   types are recorded as special entries (`is_special`,
//!   `content_hash_skipped = true`) and are reported `Unreadable` without
//!   ever calling `File::open` on them (AUD-002).
//! * Regular files are opened with `O_NONBLOCK | O_NOFOLLOW` on Linux and
//!   `FILE_FLAG_OPEN_REPARSE_POINT` on Windows so opening can never block on
//!   a FIFO or silently follow a reparse point; the open handle's own
//!   metadata is re-verified as a regular file before any byte is read.
//! * Directory symlinks and junctions are never descended: they stay
//!   incomplete subtrees, and paired symlink/incomplete directories are
//!   reported explicitly instead of silently disappearing (AUD-008/009).
//!
//! # Per-file request derivation
//!
//! Every paired file is compared through a request derived deterministically
//! from [`DirectoryOptions::template`] so that a standalone single-file run can
//! reproduce the same [`CompareResult`] byte for byte. The formula, also
//! implemented by [`file_request`], is:
//!
//! * `schema_version`, `mode`, `profile`, `options`, `limits` and
//!   `fallbacks` are copied from the template. `rules` is copied as-is for
//!   `.csv`/`.tsv` paths; for any other extension a derived request with
//!   `rules.csv = None` is used so mixed directories fall back cleanly to
//!   `rules.text` / byte comparison instead of failing with `InvalidRule`
//!   (AUD-010).
//! * `scope = rel_slash` (forward-slash relative path).
//! * `request_id = format!("{}:{}", template.request_id, rel_slash)`.
//! * `left.locator = format!("left/{}", rel_slash)` and
//!   `right.locator = format!("right/{}", rel_slash)`.
//! * `size_bytes` is the scanned entry size and `modified_unix_seconds` is the
//!   scanned modification time truncated to whole Unix seconds (`None` when
//!   the scanner reported no modification time).
//! * `expected_revision = Some(ContentRevision::of_bytes(bytes))` where
//!   `bytes` are the file bytes read when the before snapshot was taken.
//!
//! A quick proof request is a copy of that request with `mode = Quick` and the
//! same declared metadata. A threshold-skip byte conclusion is produced with a
//! copy whose `mode = Exact` and then patched into the requested semantic
//! shape (see below).
//!
//! # Semantic threshold
//!
//! The semantic adapter is skipped before it is called when
//! `semantic_threshold_bytes == 0` or when either side's actual byte length is
//! greater than or equal to `semantic_threshold_bytes`. With the default
//! threshold of 4,194,304 bytes (4 MiB):
//!
//! * a 4,194,303-byte input executes the semantic adapter;
//! * 4,194,304-byte and 4,194,305-byte inputs skip the semantic adapter;
//! * a threshold of `0` skips the semantic adapter for every input, including
//!   empty files.
//!
//! A skipped semantic layer still reports the byte conclusion via an `Exact`
//! comparison with the same request fields, then patches the result into the
//! requested semantic shape: `semantic = unknown/none/none`,
//! `coverage.semantic = none`, `coverage.state = partial`,
//! `coverage.reason = Some(SemanticThresholdExceeded)`, `adapter_version = None`
//! and a `LimitExceeded` error explaining the skip. The result is never
//! equivalent or same at the semantic layer. The threshold is irrelevant for
//! `Exact` and `Quick` templates because they request no semantic adapter.
//!
//! # Quick metadata proof and quick skip
//!
//! For every paired file under a `Semantic` or `Exact` template a real
//! [`diff_core::compare_pair`] `Quick` call is recorded in
//! [`PairOutcome::Compared::quick`]. Metadata matching never proves content
//! equality. With `quick_skip_on_metadata_match == false` (the default) the
//! full comparison always runs, so equal-length, equal-mtime files with
//! different bytes are detected by the real adapter. With
//! `quick_skip_on_metadata_match == true` and a `MetadataMatch` quick verdict,
//! the full comparison is skipped and the quick result (metadata basis,
//! unknown bytes/semantic, `QuickMetadataOnly`) is reported with
//! [`SemanticSkip::QuickMetadataMatch`]; adapter call counts stay unchanged
//! and the pair is never equivalent or same. When metadata differs the full
//! comparison still runs because semantic rules are independent of metadata.
//!
//! # Request validation
//!
//! The template request is structurally validated before anything is scanned
//! or compared. A failed validation returns a `Failed` report with
//! `results_valid = false`, no entries and the validation errors in
//! [`DirectoryReport::request_errors`], so an invalid template can never look
//! like an empty complete comparison.
//!
//! # Read-only behavior, snapshots, resource preflight and drift
//!
//! Nothing in this module writes, renames, deletes or creates files inside the
//! input roots. File links are never followed: their target bytes are not
//! read, they are reported [`PairOutcome::Unreadable`] (never a false `Stale`
//! or a comparison against link metadata), and their snapshot row records
//! `content_hash_skipped = true` plus the lossy `read_link` target in
//! `link_target`. Directory links stay incomplete subtrees.
//! Before comparing, every scanned entry is snapshotted (relative path, kind,
//! link flag, link target, listing completeness, size, modification time
//! seconds and nanoseconds, BLAKE3 content revision of regular files, and
//! error text; snapshot read failures are also surfaced as scan issues). File
//! hashing streams through a bounded buffer instead of loading whole files,
//! and every chunk read is sliced to the remaining `limits.read_bytes`
//! budget before it is charged (AUD-025/026). For Exact/Semantic requests a
//! file whose scanned size exceeds `limits.read_bytes` is not opened or
//! hashed (`content_hash_skipped = true`); the pair request declares that
//! size so `compare_pair` fails with `LimitExceeded(ReadBytes)` without the
//! directory layer loading the file. `time_ms == 0` similarly skips snapshot
//! content hashing, and in `Quick` mode snapshot content hashing is skipped
//! entirely because quick mode never reads content (AUD-026). Snapshot
//! revisions are passed as `expected_revision` drift guards in every per-file
//! request. After all pairs are processed both roots are rescanned and
//! compared against the before snapshots. Any file difference (path
//! added/removed/renamed, kind, size, mtime seconds or nanoseconds, content
//! digest, link target, or error text) or enumerability change marks the
//! report `Stale`, sets `results_valid = false` and `read_only = false`,
//! records a [`DriftReport`], and replaces every non-stale entry outcome with
//! [`PairOutcome::Stale`] so no earlier verdict or presence claim remains
//! valid. The same full invalidation happens when a per-file drift guard
//! reports `StaleRevision` even if the snapshots match. Directory rows ignore
//! size and mtime in the comparison because NTFS updates directory
//! timestamps lazily; child changes are still caught through the path list
//! and file digests. The NTFS directory timestamp exemption never applies to
//! symlink rows: their link flag, link target and error text are compared
//! like file rows (AUD-008/009).
//!
//! `read_only` is `true` exactly when the comparison completed its before/after
//! snapshot proof with matching snapshots, no drift and no skipped content
//! digest (including `Partial` reports such as incomplete subtrees or
//! unreadable locked files, where every readable content digest was still
//! checked). Reports with `content_hash_skipped` rows cannot claim the full
//! content-digest proof and set `read_only = false`.
//!
//! # Adapter dispatch accounting and observer events
//!
//! Semantic adapter calls and [`AdapterKind`] come from the engine's
//! `semantic_adapter_invoked` flag, set when `compare_pair` enters the
//! semantic adapter. Adapter failures, decode errors, cancellation and timeout
//! inside the adapter therefore still count as invocations and name the
//! adapter that was entered; requests rejected before the adapter (pre-cancel,
//! zero time budget, read budget, stale revision) do not. Every paired-file
//! outcome emits [`DirectoryEvent::AfterPairCompared`]; `BeforePairRead` is
//! emitted only when the scheduler is about to process a pair that is not
//! already globally cancelled. Report keys use native path components joined
//! with `/`; collisions after normalization fail the report instead of
//! merging distinct entries.
//!
//! # Incomplete subtrees and orphans
//!
//! Files that exist on only one side of a complete, issue-free scan are
//! reported as [`PairOutcome::LeftOnly`] or [`PairOutcome::RightOnly`]. These
//! are presence differences on complete scans, **not** deletion claims. If the
//! containing subtree was not enumerated completely (for example an
//! unfollowed directory link or an unreadable directory), or a scan error
//! covers the path, the file is reported as [`PairOutcome::Unknown`] with
//! [`UnknownReason::IncompleteSubtree`] or [`UnknownReason::ScanError`] and is
//! never reported as an orphan or deletion. An incomplete directory with no
//! error text gets its own [`ScanIssue`] so a `Partial` report always explains
//! the gap. Files whose scanned entry is `refused` or carries an error, or
//! whose content cannot be read while snapshotting, are reported as
//! unreadable/unknown (even in quick or quick-skip mode) and are never
//! compared as bytes or reported as present-only deletions/orphans.
//!
//! # Cancellation
//!
//! Cancellation is cooperative: [`DirectoryCancel`] is a pure-Rust
//! `Arc<AtomicBool>` flag (no watcher thread, no external crate). Scanning
//! polls it and the [`DirectoryControl`] deadline at every directory entry,
//! pair read chunk and snapshot chunk.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::{
    compare_pair, Basis, CompareError, CompareInputs, CompareMode, CompareRequest, CompareResult,
    ContentRevision, CoverageState, ErrorCode, GapReason, LayerResult, LimitKind, Limits,
    QuickVerdict, RevisionReadError, RunState, SemanticVerdict, Side, SourceInput,
};
use serde::{Deserialize, Serialize};

/// Cooperative cancellation flag for directory comparisons.
///
/// A pure-Rust replacement for the former `ca-fs` cancel flag: an
/// `Arc<AtomicBool>` that the caller can flip from any thread while the
/// scanner and scheduler poll it cooperatively. Cloning shares the same
/// flag, exactly like the previous implementation.
#[derive(Clone, Debug, Default)]
pub struct DirectoryCancel {
    cancelled: Arc<AtomicBool>,
}

impl DirectoryCancel {
    /// Create a fresh, uncancelled flag.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation. Idempotent and safe from any thread.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Whether cancellation was requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// The kind of one scanned path entry, classified strictly from
/// `symlink_metadata` so a symlink's target is never observed (AUD-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// Regular file.
    File,
    /// Real directory (never descended when it is also a link).
    Directory,
    /// Symlink to a directory; never descended, incomplete subtree.
    DirectoryLink,
    /// Symlink to a regular file; never followed.
    FileLink,
    /// Symlink to anything else (or dangling); never followed.
    Link,
    /// FIFO, Unix socket, character/block device, or any other special file
    /// type. Never opened (AUD-002).
    Special,
}

impl EntryKind {
    /// Whether this kind is a directory (including directory links).
    #[must_use]
    pub fn is_dir(self) -> bool {
        matches!(self, Self::Directory | Self::DirectoryLink)
    }

    /// Whether this kind is any kind of link.
    #[must_use]
    pub fn is_link(self) -> bool {
        matches!(self, Self::DirectoryLink | Self::FileLink | Self::Link)
    }

    /// Whether this kind is a regular file that may be opened for reading.
    #[must_use]
    pub fn is_regular_file(self) -> bool {
        self == Self::File
    }

    /// Whether this kind is a special non-regular, non-directory, non-link
    /// entry (FIFO, socket, device). Such entries are never opened.
    #[must_use]
    pub fn is_special(self) -> bool {
        self == Self::Special
    }
}

/// One scanned path entry (relative to the scan root, recursive form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Slash-normalized relative path; empty for the synthetic root row.
    pub rel: String,
    /// Native relative path under the scan root.
    pub path: PathBuf,
    /// Strictly classified entry kind.
    pub kind: EntryKind,
    /// Scanned size in bytes (0 for directories and links).
    pub size: u64,
    /// Scanned modification time, when the platform reported one. Directory
    /// rows leave this `None`: `snapshot_entry_matches` ignores `modified`
    /// for non-link directories, so enumeration never pays an extra stat
    /// syscall for them.
    pub modified: Option<SystemTime>,
    /// Lossy `read_link` target for link entries; `None` otherwise.
    pub link_target: Option<String>,
    /// Whether a directory listing is incomplete (links, errors, cancellation).
    pub listing_incomplete: bool,
    /// Error text recorded for this entry.
    pub error: Option<String>,
    /// Whether the source refused the entry.
    pub refused: bool,
    /// Whether this is a special (non-openable) entry (AUD-002).
    pub is_special: bool,
}

impl Entry {
    /// Convenience predicate mirroring the former scanner API.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.kind.is_dir()
    }

    /// Convenience predicate mirroring the former scanner API.
    #[must_use]
    pub fn is_link(&self) -> bool {
        self.kind.is_link()
    }
}

/// Result of scanning one root read-only.
#[derive(Debug, Clone, Default)]
pub struct ScanResult {
    /// Every scanned entry (including the synthetic root row with empty
    /// `rel`) keyed by native relative path.
    pub entries: BTreeMap<PathBuf, Entry>,
    /// Errors that cover a path prefix (root or subtree).
    pub errors: Vec<ScanError>,
    /// Whether the root directory itself could not be listed completely.
    pub root_incomplete: bool,
    /// Whether scanning stopped early because of cancellation.
    pub cancelled: bool,
}

/// One scan error keyed by the relative path whose subtree failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanError {
    /// Native relative path; empty for root-level failures.
    pub rel: PathBuf,
    /// Error text.
    pub message: String,
}

/// Scan a local directory tree read-only and deterministically.
///
/// The walk classifies every entry from the link-aware metadata of the
/// enumeration entry itself (never following `std::fs::metadata`), records
/// special file types without opening them, and polls `cancel` and `control`
/// cooperatively at every entry — no worker threads are spawned.
///
/// # Errors
///
/// Returns `Err(detail)` when the root cannot be read, when the root itself
/// is a symlink (AUD-011: symlink roots are refused), or when the root is not
/// a directory.
pub fn scan_local_tree(
    root: &Path,
    cancel: &DirectoryCancel,
    control: &dyn DirectoryControl,
) -> Result<ScanResult, String> {
    scan_local_tree_with_options(root, cancel, control, &BTreeSet::new(), false)
}

/// Scan a local directory tree read-only and deterministically while
/// honouring `.gitignore` rules found inside `root`.
///
/// This is an opt-in variant of [`scan_local_tree`] driven by
/// `ignore::WalkBuilder` with `.git_ignore(true)` and `.require_git(false)`,
/// so `.gitignore` files inside `root` filter matching files and subtrees even
/// when `root` is not a git repository. Only rules inside `root` are
/// consulted (`parents(false)`, `git_global(false)`, `git_exclude(false)`,
/// `ignore(false)`) and hidden dotfiles remain visible (`hidden(false)`).
/// Symlinks and junctions are never followed (`follow_links(false)`), symlink
/// roots are refused, and all other classification, cancellation,
/// incomplete-listing and error semantics match [`scan_local_tree`].
///
/// # Errors
///
/// Returns `Err(detail)` when the root cannot be read, when the root itself
/// is a symlink (AUD-011: symlink roots are refused), or when the root is not
/// a directory.
pub fn scan_local_tree_with_gitignore(
    root: &Path,
    cancel: &DirectoryCancel,
    control: &dyn DirectoryControl,
) -> Result<ScanResult, String> {
    scan_local_tree_with_options(root, cancel, control, &BTreeSet::new(), true)
}

/// Entries and issues discovered inside the `'static` `filter_entry` closure
/// of `ignore::WalkBuilder`, merged into the final [`ScanResult`] after the
/// walk finishes.
#[derive(Default)]
struct WalkFilterState {
    entries: Vec<Entry>,
    errors: Vec<ScanError>,
}

/// Shared implementation for [`scan_local_tree`] and
/// [`scan_local_tree_with_gitignore`].
///
/// `excluded` holds slash-normalized relative prefixes skipped together with
/// their subtrees (via [`rel_covered_by_prefixes`]). `git_ignore` controls
/// whether `.gitignore` rules inside the root are honoured.
fn scan_local_tree_with_options(
    root: &Path,
    cancel: &DirectoryCancel,
    control: &dyn DirectoryControl,
    excluded: &BTreeSet<String>,
    git_ignore: bool,
) -> Result<ScanResult, String> {
    // AUD-011: reject a symlink (or Windows reparse directory) root before a
    // walk is built. `ignore`/`walkdir` would otherwise follow a symlink root
    // at depth 0.
    let root_meta = std::fs::symlink_metadata(root)
        .map_err(|error| format!("cannot read root {}: {error}", root.display()))?;
    if root_meta.file_type().is_symlink() || win_is_reparse_dir(&root_meta) {
        return Err(format!(
            "refusing to traverse symlink root {}: symlink roots are not followed",
            root.display()
        ));
    }
    if !root_meta.is_dir() {
        return Err(format!("root {} is not a directory", root.display()));
    }

    let mut result = ScanResult::default();
    let root_entry = Entry {
        rel: String::new(),
        path: PathBuf::new(),
        kind: EntryKind::Directory,
        size: 0,
        modified: root_meta.modified().ok(),
        link_target: None,
        listing_incomplete: false,
        error: None,
        refused: false,
        is_special: false,
    };
    result.entries.insert(PathBuf::new(), root_entry);

    if is_stopped(cancel, control) {
        result.cancelled = true;
        result.root_incomplete = true;
        return Ok(result);
    }

    let filter_state: Arc<Mutex<WalkFilterState>> =
        Arc::new(Mutex::new(WalkFilterState::default()));

    // `standard_filters(false)` disables `ignore`'s default hidden/gitignore
    // filtering so directory comparison still sees dotfiles and
    // `.gitignore`-listed files. Every filter is then pinned explicitly.
    let mut builder = ignore::WalkBuilder::new(root);
    builder
        .follow_links(false)
        .standard_filters(false)
        .hidden(false)
        .parents(false)
        .ignore(false)
        .git_ignore(git_ignore)
        .git_global(false)
        .git_exclude(false)
        .require_git(false)
        .threads(1)
        .sort_by_file_name(|a, b| a.cmp(b));
    builder.filter_entry({
        let filter_root = root.to_path_buf();
        let filter_excluded = excluded.clone();
        let filter_cancel = cancel.clone();
        let filter_state = Arc::clone(&filter_state);
        move |entry: &ignore::DirEntry| -> bool {
            if entry.depth() == 0 {
                return true;
            }
            if filter_cancel.is_cancelled() {
                return false;
            }
            let rel = match entry.path().strip_prefix(&filter_root) {
                Ok(rel) if !rel.as_os_str().is_empty() => rel.to_path_buf(),
                _ => return false,
            };
            // AUD-013: isolate non-UTF-8 names instead of crashing the
            // subtree; returning `false` also prevents descending into a
            // non-UTF-8 directory.
            if let Some(issue) = non_utf8_issue(&rel) {
                if let Ok(mut state) = filter_state.lock() {
                    state.errors.push(issue);
                }
                return false;
            }
            if !filter_excluded.is_empty()
                && rel_covered_by_prefixes(&slash_rel(&rel), &filter_excluded)
            {
                return false;
            }
            let file_type = entry.file_type();
            let symlink = entry.path_is_symlink()
                || file_type.is_some_and(|file_type| file_type.is_symlink());
            if !symlink && !cfg!(windows) {
                // Only Windows reparse directories need a metadata check for
                // non-symlink entries; regular POSIX entries are classified by
                // the main loop with no extra syscall here.
                return true;
            }
            // `DirEntry::metadata` is link-aware (no-follow): on Windows it
            // reads the cached `FindNextFileW` attributes and on Unix it is
            // `fstatat(AT_SYMLINK_NOFOLLOW)`. `std::fs::metadata` is never
            // called here.
            let metadata = if symlink {
                std::fs::symlink_metadata(entry.path())
                    .ok()
                    .or_else(|| entry.metadata().ok())
            } else {
                entry
                    .metadata()
                    .ok()
                    .or_else(|| std::fs::symlink_metadata(entry.path()).ok())
            };
            if metadata.as_ref().is_some_and(crate::is_cloud_placeholder) {
                // Dehydrated cloud-placeholder stubs are pruned without ever
                // opening or reading them, avoiding network hydration.
                return false;
            }
            let reparse_dir = metadata.as_ref().is_some_and(win_is_reparse_dir);
            if !symlink && !reparse_dir {
                return true;
            }
            let Some(file_type) =
                file_type.or_else(|| metadata.as_ref().map(|meta| meta.file_type()))
            else {
                // Let the main loop record the metadata error for this entry.
                return true;
            };
            let (kind, link_target) = classify(file_type, metadata.as_ref(), entry.path());
            if kind != EntryKind::DirectoryLink {
                // File links and generic links are recorded by the main loop.
                return true;
            }
            // Directory symlinks and Windows junctions/reparse directories
            // are recorded here and pruned: returning `false` makes `ignore`
            // skip the entry and never descend into the link target.
            let modified = metadata.and_then(|meta| meta.modified().ok());
            let link_entry = Entry {
                rel: slash_rel(&rel),
                path: rel,
                kind,
                size: 0,
                modified,
                link_target,
                listing_incomplete: true,
                error: None,
                refused: false,
                is_special: false,
            };
            if let Ok(mut state) = filter_state.lock() {
                state.entries.push(link_entry);
            }
            false
        }
    });

    let walk = builder.build();
    for item in walk {
        if is_stopped(cancel, control) {
            result.cancelled = true;
            result.root_incomplete = true;
            break;
        }
        let item = match item {
            Ok(entry) => entry,
            Err(error) => {
                let failed_path = ignore_error_path(&error);
                let rel = failed_path
                    .and_then(|path| path.strip_prefix(root).ok())
                    .map(Path::to_path_buf)
                    .unwrap_or_default();
                let detail = error.to_string();
                result.root_incomplete |= rel.as_os_str().is_empty();
                result.errors.push(ScanError {
                    rel: rel.clone(),
                    message: format!("cannot list directory: {detail}"),
                });
                let mut entry = match result.entries.get(&rel) {
                    Some(existing) => existing.clone(),
                    None => synthetic_error_entry(&rel, &detail),
                };
                entry.listing_incomplete = true;
                entry.error = Some(detail);
                result.entries.insert(rel, entry);
                continue;
            }
        };
        if item.depth() == 0 {
            // The synthetic root row was inserted above.
            continue;
        }
        let rel = match item.path().strip_prefix(root) {
            Ok(rel) if !rel.as_os_str().is_empty() => rel.to_path_buf(),
            _ => continue,
        };
        if let Some(issue) = non_utf8_issue(&rel) {
            result.errors.push(issue);
            continue;
        }
        let file_type = item.file_type();
        let symlink =
            item.path_is_symlink() || file_type.is_some_and(|file_type| file_type.is_symlink());
        let metadata = if symlink {
            std::fs::symlink_metadata(item.path())
                .ok()
                .or_else(|| item.metadata().ok())
        } else {
            item.metadata()
                .ok()
                .or_else(|| std::fs::symlink_metadata(item.path()).ok())
        };
        if metadata.as_ref().is_some_and(crate::is_cloud_placeholder) {
            // Never classify or expose a dehydrated cloud-placeholder stub as
            // readable content; skipping it here avoids any later hydration.
            continue;
        }
        let Some(file_type) = file_type.or_else(|| metadata.as_ref().map(|meta| meta.file_type()))
        else {
            let message = match item.metadata() {
                Err(error) => error.to_string(),
                Ok(_) => "cannot determine entry file type".to_owned(),
            };
            result.entries.insert(
                rel.clone(),
                Entry {
                    rel: slash_rel(&rel),
                    path: rel,
                    kind: EntryKind::Special,
                    size: 0,
                    modified: None,
                    link_target: None,
                    listing_incomplete: false,
                    error: Some(message),
                    refused: false,
                    is_special: true,
                },
            );
            continue;
        };
        let (kind, link_target) = classify(file_type, metadata.as_ref(), item.path());
        let size = if kind.is_regular_file() {
            metadata.as_ref().map_or(0, |meta| meta.len())
        } else {
            0
        };
        let modified = metadata.and_then(|meta| meta.modified().ok());
        let entry = Entry {
            rel: slash_rel(&rel),
            path: rel.clone(),
            kind,
            size,
            modified,
            link_target,
            listing_incomplete: kind.is_link() && kind.is_dir(),
            error: None,
            refused: false,
            is_special: kind.is_special(),
        };
        result.entries.insert(rel, entry);
    }

    if let Ok(mut state) = filter_state.lock() {
        for entry in state.entries.drain(..) {
            result.entries.entry(entry.path.clone()).or_insert(entry);
        }
        result.errors.append(&mut state.errors);
    }

    if result.cancelled
        || cancel.is_cancelled()
        || control.is_cancelled()
        || control.deadline_passed()
    {
        result.cancelled = true;
        result.root_incomplete = true;
    }
    Ok(result)
}

/// Build the AUD-013 issue for a non-UTF-8 entry name, attributed to the
/// parent relative path so the rest of the subtree keeps scanning.
fn non_utf8_issue(rel: &Path) -> Option<ScanError> {
    let name = rel.file_name()?;
    if name.to_str().is_some() {
        return None;
    }
    let escaped = escape_os_str(name);
    Some(ScanError {
        rel: rel.parent().map(Path::to_path_buf).unwrap_or_default(),
        message: format!(
            "non-UTF-8 directory entry name {escaped} recorded as an issue; remaining entries continue"
        ),
    })
}

/// Extract the path associated with an `ignore::Error`, when one is recorded.
fn ignore_error_path(error: &ignore::Error) -> Option<&Path> {
    match error {
        ignore::Error::WithPath { path, .. } => Some(path.as_path()),
        ignore::Error::Loop { child, .. } => Some(child.as_path()),
        ignore::Error::WithDepth { err, .. } => ignore_error_path(err),
        ignore::Error::Partial(errors) => errors.iter().find_map(ignore_error_path),
        _ => None,
    }
}

/// Build a minimal entry for a directory that could not be listed.
fn synthetic_error_entry(prefix: &Path, message: &str) -> Entry {
    Entry {
        rel: slash_rel(prefix),
        path: prefix.to_path_buf(),
        kind: EntryKind::Directory,
        size: 0,
        modified: None,
        link_target: None,
        listing_incomplete: true,
        error: Some(message.to_owned()),
        refused: false,
        is_special: false,
    }
}

/// Classify an entry strictly from link-aware metadata (AUD-002/011).
///
/// `metadata` is the entry's own no-follow metadata: on the fast path it is
/// the enumeration entry's cached `DirEntry::metadata` (Windows `FIND_DATA`
/// attributes / Unix `fstatat(AT_SYMLINK_NOFOLLOW)`), or `None` for plain
/// directory rows whose timestamps are ignored by `snapshot_entry_matches`;
/// link entries always carry a real `symlink_metadata` result. Link targets
/// are never opened or walked: on Windows directory junctions and
/// reparse directories are identified directly from file attributes, while on
/// POSIX a symlink target's type is inspected via `stat` (`metadata`) only to
/// distinguish [`EntryKind::DirectoryLink`], [`EntryKind::FileLink`] and
/// dangling/special [`EntryKind::Link`]. Target content bytes are never read
/// and directory links are never descended.
fn classify(
    file_type: std::fs::FileType,
    metadata: Option<&std::fs::Metadata>,
    path: &Path,
) -> (EntryKind, Option<String>) {
    let reparse_dir = metadata.is_some_and(win_is_reparse_dir);

    if file_type.is_symlink() || reparse_dir {
        let target = std::fs::read_link(path)
            .map(|target| target.to_string_lossy().into_owned())
            .unwrap_or_else(|error| format!("<unreadable link target: {error}>"));
        let ends_with_separator = target.ends_with('/') || target.ends_with('\\');
        let kind = if reparse_dir || ends_with_separator {
            EntryKind::DirectoryLink
        } else {
            match std::fs::metadata(path).ok().map(|meta| meta.file_type()) {
                Some(target_type) if target_type.is_dir() => EntryKind::DirectoryLink,
                Some(target_type) if target_type.is_file() => EntryKind::FileLink,
                _ => EntryKind::Link,
            }
        };
        return (kind, Some(target));
    }
    if file_type.is_dir() {
        return (EntryKind::Directory, None);
    }
    if file_type.is_file() {
        return (EntryKind::File, None);
    }
    (EntryKind::Special, None)
}

/// Whether Windows metadata describes a directory reparse point (junction or
/// directory symlink), identified directly from file attributes. Always
/// `false` on non-Windows platforms.
#[cfg(windows)]
fn win_is_reparse_dir(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let attrs = metadata.file_attributes();
    (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
}

/// Whether Windows metadata describes a directory reparse point; always
/// `false` on non-Windows platforms.
#[cfg(not(windows))]
fn win_is_reparse_dir(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// Deterministic escaped representation of a non-UTF-8 OS string (AUD-013).
///
/// On Unix the raw bytes are escaped as `\xHH`; on Windows (where `OsStr`
/// holds UTF-16) each UTF-16 code unit is escaped the same way. The output is
/// deterministic and collision-free for distinct inputs.
fn escape_os_str(name: &std::ffi::OsStr) -> String {
    let units: Vec<u32> = {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            name.encode_wide().map(u32::from).collect()
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::ffi::OsStrExt;
            name.as_bytes()
                .iter()
                .map(|byte| u32::from(*byte))
                .collect()
        }
    };
    let mut out = String::from("\"");
    for unit in units {
        match unit {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from_u32(unit).expect("ASCII printable")),
            other => out.push_str(&format!("\\x{other:04x}")),
        }
    }
    out.push('"');
    out
}

/// One node of an aligned pair tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Native relative path under the roots.
    pub rel: PathBuf,
    /// Left-side entry when present.
    pub left: Option<Entry>,
    /// Right-side entry when present.
    pub right: Option<Entry>,
    /// Child nodes sorted by relative path.
    pub children: Vec<Node>,
    /// Whether any descendant path is unproven (incomplete listing, scan
    /// error, or cancellation).
    pub incomplete: bool,
    /// Node status derived from the two sides.
    pub status: NodeStatus,
}

/// Alignment status of one paired node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeStatus {
    /// Both sides present with the same kind.
    Paired,
    /// Both sides present but the kinds differ (file vs directory).
    KindMismatch,
    /// Present on the left only.
    LeftOnly,
    /// Present on the right only.
    RightOnly,
}

/// Options for [`align_local_trees`].
#[derive(Debug, Clone, Default)]
pub struct AlignmentOptions {
    /// Whether to align top-level orphans (always true for the scheduler).
    pub scan_top_level_orphans: bool,
}

/// Align two scans into a deterministic pair tree.
///
/// Alignment is purely structural: nodes are keyed by native relative path
/// (case-sensitive, no unicode normalization, no extension alignment), and
/// every node records whether its subtree is incomplete.
#[must_use]
pub fn align_local_trees(
    left: &ScanResult,
    right: &ScanResult,
    _options: &AlignmentOptions,
) -> Node {
    let mut root = Node {
        rel: PathBuf::new(),
        left: left.entries.get(&PathBuf::new()).cloned(),
        right: right.entries.get(&PathBuf::new()).cloned(),
        children: Vec::new(),
        incomplete: left.root_incomplete
            || right.root_incomplete
            || left.cancelled
            || right.cancelled,
        status: NodeStatus::Paired,
    };
    let mut by_parent: BTreeMap<PathBuf, Vec<&PathBuf>> = BTreeMap::new();
    let unique_keys: BTreeSet<&PathBuf> = left.entries.keys().chain(right.entries.keys()).collect();
    for key in unique_keys {
        if key.as_os_str().is_empty() {
            continue;
        }
        let parent = key
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_default();
        by_parent.entry(parent).or_default().push(key);
    }
    build_children(&mut root, PathBuf::new(), left, right, &by_parent);
    root
}

#[allow(clippy::too_many_arguments)]
fn build_children(
    node: &mut Node,
    prefix: PathBuf,
    left: &ScanResult,
    right: &ScanResult,
    by_parent: &BTreeMap<PathBuf, Vec<&PathBuf>>,
) {
    let children = match by_parent.get(&prefix) {
        Some(children) => children,
        None => return,
    };
    for key in children {
        let left_entry = left.entries.get(*key);
        let right_entry = right.entries.get(*key);
        let status = match (left_entry, right_entry) {
            (Some(l), Some(r)) => {
                if l.is_dir() == r.is_dir() {
                    NodeStatus::Paired
                } else {
                    NodeStatus::KindMismatch
                }
            }
            (Some(_), None) => NodeStatus::LeftOnly,
            (None, Some(_)) => NodeStatus::RightOnly,
            (None, None) => continue,
        };
        let self_incomplete = left_entry
            .is_some_and(|e| e.listing_incomplete || e.error.is_some() || e.refused)
            || right_entry.is_some_and(|e| e.listing_incomplete || e.error.is_some() || e.refused);
        let mut child = Node {
            rel: (*key).clone(),
            left: left_entry.cloned(),
            right: right_entry.cloned(),
            children: Vec::new(),
            incomplete: node.incomplete || self_incomplete,
            status,
        };
        build_children(&mut child, (*key).clone(), left, right, by_parent);
        // A node is incomplete when it or any descendant is.
        child.incomplete |= child.children.iter().any(|child| child.incomplete);
        node.children.push(child);
    }
}

/// Cooperative cancellation, deadline and read-metering control for a
/// controlled directory comparison.
///
/// Only [`DirectoryControl::is_cancelled`] is required; every other method has
/// a no-op default. [`compare_directories_controlled`] treats cancellation or
/// a passed deadline as stopped at every cancellation checkpoint, reports
/// snapshot and pair-read chunks through the `on_*_chunk` hooks, and charges
/// those reads through the `charge_*` methods. A rejected charge aborts the
/// comparison with a read-budget failure.
pub trait DirectoryControl: Send + Sync {
    /// Whether cancellation was requested for this comparison.
    fn is_cancelled(&self) -> bool;

    /// Whether the caller's deadline has passed.
    fn deadline_passed(&self) -> bool {
        false
    }

    /// Charge `bytes` bytes read while snapshot-hashing files.
    ///
    /// Returning `Err(())` aborts the comparison with a snapshot read budget
    /// failure (`LimitExceeded` / `ReadBytes`).
    #[allow(clippy::result_unit_err)]
    fn charge_snapshot_read(&self, bytes: u64) -> Result<(), ()> {
        let _ = bytes;
        Ok(())
    }

    /// Charge `bytes` bytes read while loading a paired file for comparison.
    ///
    /// Returning `Err(())` aborts the comparison with a pair read budget
    /// failure (`LimitExceeded` / `ReadBytes`).
    #[allow(clippy::result_unit_err)]
    fn charge_pair_read(&self, bytes: u64) -> Result<(), ()> {
        let _ = bytes;
        Ok(())
    }

    /// Called for each non-empty 64 KiB chunk read while snapshot-hashing
    /// `rel` on `side`. `chunk_index` is zero-based.
    fn on_snapshot_chunk(&self, side: Side, rel: &str, chunk_index: u64, bytes: u64) {
        let _ = (side, rel, chunk_index, bytes);
    }

    /// Called for each non-empty 64 KiB chunk read while loading paired file
    /// `rel` on `side`. `chunk_index` is zero-based.
    fn on_pair_read_chunk(&self, side: Side, rel: &str, chunk_index: u64, bytes: u64) {
        let _ = (side, rel, chunk_index, bytes);
    }
}

/// Legacy adapter preserving the original `compare_directories` behavior:
/// cancellation comes only from the [`DirectoryCancel`] flag and metering is a
/// no-op.
struct LegacyControl<'a>(&'a DirectoryCancel);

impl DirectoryControl for LegacyControl<'_> {
    fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }
}

fn is_stopped(cancel: &DirectoryCancel, control: &dyn DirectoryControl) -> bool {
    cancel.is_cancelled() || control.is_cancelled() || control.deadline_passed()
}

/// `diff-core` cancellation view combining the [`DirectoryCancel`] flag with a
/// [`DirectoryControl`]'s cancellation and deadline state.
struct ControlCancel<'a> {
    cancel: &'a DirectoryCancel,
    control: &'a dyn DirectoryControl,
}

impl ControlCancel<'_> {
    fn is_stopped(&self) -> bool {
        is_stopped(self.cancel, self.control)
    }
}

impl diff_core::Cancel for ControlCancel<'_> {
    fn is_cancelled(&self) -> bool {
        self.is_stopped()
    }
}

/// Value written into [`DirectoryReport::adapter_version`].
pub const ADAPTER_VERSION: &str = "dir-local/1";

/// Default semantic size threshold: 4 MiB (4,194,304 bytes).
pub const DEFAULT_SEMANTIC_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;

/// Options controlling a directory comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryOptions {
    /// Template request copied for every paired file (see [`file_request`]).
    pub template: CompareRequest,
    /// Semantic adapter size threshold in bytes. The semantic layer is skipped
    /// when this is `0` or when either side's actual byte length is greater
    /// than or equal to this value. Defaults to
    /// [`DEFAULT_SEMANTIC_THRESHOLD_BYTES`] (4,194,304).
    pub semantic_threshold_bytes: u64,
    /// When `true`, a quick metadata match skips the full comparison and the
    /// pair reports the quick metadata-only result with
    /// [`SemanticSkip::QuickMetadataMatch`]. Defaults to `false`, which always
    /// runs the full comparison.
    pub quick_skip_on_metadata_match: bool,
}

impl DirectoryOptions {
    /// Create options around `template` with the default 4 MiB semantic
    /// threshold and `quick_skip_on_metadata_match = false`.
    #[must_use]
    pub fn new(template: CompareRequest) -> Self {
        Self {
            template,
            semantic_threshold_bytes: DEFAULT_SEMANTIC_THRESHOLD_BYTES,
            quick_skip_on_metadata_match: false,
        }
    }
}

/// Deterministic facts used to derive one side of a per-file request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFacts {
    /// Scanned entry size in bytes.
    pub size_bytes: u64,
    /// Scanned modification time in whole Unix seconds, when reported.
    pub modified_unix_seconds: Option<i64>,
    /// Content revision of the bytes read for the before snapshot.
    pub content_revision: Option<ContentRevision>,
}

impl FileFacts {
    /// Build facts from metadata plus the bytes read for the before snapshot.
    #[must_use]
    pub fn from_bytes(size_bytes: u64, modified_unix_seconds: Option<i64>, bytes: &[u8]) -> Self {
        Self {
            size_bytes,
            modified_unix_seconds,
            content_revision: Some(ContentRevision::of_bytes(bytes)),
        }
    }
}

/// Inspect contained path identities under `root` using the read-only
/// identity resolver.
///
/// # Errors
///
/// Propagates any I/O error raised while canonicalizing or enumerating `root`.
pub fn inspect_scan_identities(
    root: &Path,
    case_policy: crate::identity::CasePolicy,
    unicode_policy: crate::identity::UnicodePolicy,
) -> std::io::Result<crate::identity::IdentityScanReport> {
    crate::identity::resolve_contained_identities(root, case_policy, unicode_policy)
}

/// Normalize a relative path to forward-slash form for reports and evidence.
///
/// Components are joined with `/` using native path semantics, so a backslash
/// remains an ordinary filename character on platforms where it is not a
/// separator.
#[must_use]
pub fn slash_rel(rel: &Path) -> String {
    let raw = rel
        .iter()
        .map(|part| part.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    crate::identity::compare_key_for(&raw, crate::identity::CasePolicy::Sensitive)
}

/// Report relative-path normalization collisions across both scans. Distinct
/// entries whose report key would be identical cannot be addressed safely in
/// snapshots, requests or the report, so the directory comparison fails
/// rather than silently merging them. A left/right pair is legitimate only
/// when both sides share the exact same relative path; two different source
/// paths that normalize to the same key are a collision.
fn normalized_rel_collisions(left: &ScanResult, right: &ScanResult) -> Vec<ScanIssue> {
    let mut left_by_rel: BTreeMap<String, Vec<&Path>> = BTreeMap::new();
    for entry in left.entries.values() {
        if entry.rel.is_empty() {
            continue;
        }
        left_by_rel
            .entry(crate::identity::compare_key_for(
                &entry.rel,
                crate::identity::CasePolicy::Sensitive,
            ))
            .or_default()
            .push(entry.path.as_path());
    }
    let mut right_by_rel: BTreeMap<String, Vec<&Path>> = BTreeMap::new();
    for entry in right.entries.values() {
        if entry.rel.is_empty() {
            continue;
        }
        right_by_rel
            .entry(crate::identity::compare_key_for(
                &entry.rel,
                crate::identity::CasePolicy::Sensitive,
            ))
            .or_default()
            .push(entry.path.as_path());
    }
    let mut keys: Vec<&str> = left_by_rel
        .keys()
        .chain(right_by_rel.keys())
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys.dedup();
    let mut issues = Vec::new();
    for key in keys {
        let left_paths = left_by_rel.get(key).map(Vec::as_slice).unwrap_or(&[]);
        let right_paths = right_by_rel.get(key).map(Vec::as_slice).unwrap_or(&[]);
        if left_paths.len() > 1 {
            issues.push(ScanIssue {
                side: Side::Left,
                rel: key.to_owned(),
                message: format!(
                    "{} distinct entries normalize to the same report path; refusing to merge them",
                    left_paths.len()
                ),
            });
        }
        if right_paths.len() > 1 {
            issues.push(ScanIssue {
                side: Side::Right,
                rel: key.to_owned(),
                message: format!(
                    "{} distinct entries normalize to the same report path; refusing to merge them",
                    right_paths.len()
                ),
            });
        }
        if let (1, 1, Some(left_path), Some(right_path)) = (
            left_paths.len(),
            right_paths.len(),
            left_paths.first(),
            right_paths.first(),
        ) {
            if left_path != right_path {
                issues.push(ScanIssue {
                    side: Side::Left,
                    rel: key.to_owned(),
                    message: "left and right source paths differ but normalize to the same report path; refusing to pair them"
                        .to_owned(),
                });
            }
        }
    }
    issues
}

/// Whether a relative path has a CSV/TSV extension (ASCII case-insensitive).
///
/// Used by AUD-010 rule routing: only `.csv` and `.tsv` paths keep the
/// template's `rules.csv`; every other extension falls back to `rules.text`.
#[must_use]
pub fn has_csv_extension(rel_slash: &str) -> bool {
    let extension = match rel_slash.rsplit_once('.') {
        Some((_, extension)) => extension,
        None => return false,
    };
    let lowered = extension.to_ascii_lowercase();
    lowered == "csv" || lowered == "tsv"
}

/// Derive the deterministic per-file request from a directory template.
///
/// Copies `mode`, `profile`, `rules`, `options`, `limits`, `fallbacks` (and
/// `schema_version`) from `template`, then sets:
///
/// * `scope = rel_slash`
/// * `request_id = format!("{}:{}", template.request_id, rel_slash)`
/// * `left.locator = format!("left/{}", rel_slash)`
/// * `right.locator = format!("right/{}", rel_slash)`
/// * `left`/`right` `size_bytes`, `modified_unix_seconds` and
///   `expected_revision` from the supplied [`FileFacts`].
///
/// A standalone single-file comparison using this request and the same bytes
/// produces the same [`CompareResult`] as the directory scheduler.
#[must_use]
pub fn file_request(
    template: &CompareRequest,
    rel_slash: &str,
    left: &FileFacts,
    right: &FileFacts,
) -> CompareRequest {
    let mut request = template.clone();
    request.scope = rel_slash.to_owned();
    request.request_id = format!("{}:{}", template.request_id, rel_slash);
    request.left = SourceInput {
        locator: format!("left/{rel_slash}"),
        expected_revision: left.content_revision.clone(),
        size_bytes: Some(left.size_bytes),
        modified_unix_seconds: left.modified_unix_seconds,
    };
    request.right = SourceInput {
        locator: format!("right/{rel_slash}"),
        expected_revision: right.content_revision.clone(),
        size_bytes: Some(right.size_bytes),
        modified_unix_seconds: right.modified_unix_seconds,
    };
    request
}

/// Overall state of a directory comparison report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryState {
    /// Both scans were complete and issue-free, every paired file completed
    /// its requested layers without a semantic skip, and before/after
    /// snapshots matched.
    Complete,
    /// The run produced valid partial results with a gap: an unreadable or
    /// unknown entry, incomplete subtree, type conflict, quick skip or
    /// semantic threshold skip, or a failed semantic layer. Clean
    /// `LeftOnly`/`RightOnly` presence differences on complete scans are not
    /// gaps (AUD-031).
    Partial,
    /// A root scan failed, a report-path normalization collision was detected,
    /// or the template request was structurally invalid.
    Failed,
    /// The caller cancelled before or during the comparison.
    Cancelled,
    /// Inputs changed during the run (snapshot drift or a stale-revision
    /// comparison result); earlier verdicts are invalidated.
    Stale,
}

/// Counts of semantic adapter invocations actually performed by
/// [`diff_core::compare_pair`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AdapterCalls {
    /// Calls that dispatched to the CSV adapter (`rules.csv` present).
    pub csv: u64,
    /// Calls that dispatched to the text adapter (`rules.csv` absent).
    pub text: u64,
    /// Total semantic adapter calls (`csv + text`).
    pub total: u64,
}

/// Why the semantic layer was skipped for a pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticSkip {
    /// Metadata matched and `quick_skip_on_metadata_match` was enabled.
    QuickMetadataMatch,
    /// The configured semantic size threshold was reached or disabled.
    ThresholdExceeded {
        /// Configured threshold in bytes (may be `0`).
        threshold_bytes: u64,
        /// Actual left input length in bytes.
        left_size: u64,
        /// Actual right input length in bytes.
        right_size: u64,
    },
}

/// Which semantic adapter was dispatched (if any).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    /// The CSV adapter (`Basis::CsvCells`) ran.
    Csv,
    /// The text adapter (`Basis::TextRules`) ran.
    Text,
    /// No semantic adapter ran for this pair.
    None,
}

/// Reason an outcome is unknown rather than a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    /// The subtree was not enumerated completely, so absence proves nothing.
    IncompleteSubtree,
    /// A scan error covers the path.
    ScanError,
    /// The file changed from its declared revision/size (stale).
    StaleRevision,
    /// The comparison was cancelled.
    Cancelled,
}

/// Outcome for one reported path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum PairOutcome {
    /// Paired files were compared (or quick-skipped/threshold-skipped).
    Compared {
        /// The comparison result in the requested shape.
        result: CompareResult,
        /// Which semantic adapter was actually dispatched for this pair.
        adapter: AdapterKind,
        /// Real `compare_pair` quick result for this pair when the template
        /// mode is not `Quick` (metadata proof).
        quick: Option<CompareResult>,
        /// Set when the semantic layer was deliberately skipped.
        semantic_skip: Option<SemanticSkip>,
    },
    /// One side is a file and the other is a directory. Children of the
    /// directory are not reported as orphans or deletions.
    TypeConflict {
        /// Whether the left entry is a directory.
        left_is_dir: bool,
        /// Whether the right entry is a directory.
        right_is_dir: bool,
        /// Human-readable kinds.
        detail: String,
    },
    /// Present only on the left of a complete scan. This is NOT a deletion
    /// claim, only a presence difference on complete scans.
    LeftOnly {
        /// Whether the entry is a directory.
        is_dir: bool,
    },
    /// Present only on the right of a complete scan. This is NOT a deletion
    /// claim, only a presence difference on complete scans.
    RightOnly {
        /// Whether the entry is a directory.
        is_dir: bool,
    },
    /// A file could not be read (or the source refused the entry, or the
    /// entry is a special file type that must never be opened).
    Unreadable {
        /// Side that could not be read.
        side: Side,
        /// Error text.
        reason: String,
    },
    /// No claim can be made for this path.
    Unknown {
        /// Why the path is unknown.
        reason: UnknownReason,
        /// Detail text.
        detail: String,
    },
    /// The pair's earlier verdict was invalidated because inputs changed.
    Stale {
        /// Why the result is stale.
        reason: String,
    },
}

/// One report entry keyed by forward-slash relative path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairReport {
    /// Slash-normalized relative path.
    pub rel: String,
    /// Outcome for this path.
    pub outcome: PairOutcome,
}

/// A scan issue propagated from one side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanIssue {
    /// Side the issue belongs to.
    pub side: Side,
    /// Slash-normalized relative path; empty for root-level failures.
    pub rel: String,
    /// Error text.
    pub message: String,
}

/// Snapshot row for one scanned entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    /// Slash-normalized relative path.
    pub rel: String,
    /// Directory flag (including directory links).
    pub is_dir: bool,
    /// Link flag (symlink, junction or other reparse point).
    pub is_link: bool,
    /// Whether the entry is a special file type (FIFO, socket, device) that
    /// was never opened (AUD-002).
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_special: bool,
    /// Whether the scanner could enumerate this directory completely.
    pub listing_incomplete: bool,
    /// Scanned size in bytes.
    pub size: u64,
    /// Modification time in whole Unix seconds (floored for pre-epoch times).
    pub mtime_unix_seconds: Option<i64>,
    /// Sub-second part of the modification time in nanoseconds.
    pub mtime_nanos: Option<u32>,
    /// BLAKE3 content revision (`blake3:<hex>`) for readable files.
    pub content_revision: Option<String>,
    /// Lossy `read_link` target for link entries (AUD-008/009); `None` for
    /// non-link entries. Never the target's metadata or content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    /// True when content hashing was deliberately skipped: file links are not
    /// followed, special file types are never opened, `time_ms == 0`, Quick
    /// mode never reads content (AUD-026), or an Exact/Semantic input exceeds
    /// `limits.read_bytes` (the file is not loaded).
    #[serde(default, skip_serializing_if = "is_false")]
    pub content_hash_skipped: bool,
    /// Error text recorded for the entry or its snapshot read.
    pub error: Option<String>,
}

/// Before or after read-only snapshot of one side.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DirectorySnapshot {
    /// Entries sorted by slash-normalized relative path byte order.
    pub entries: Vec<SnapshotEntry>,
    /// Scan issues observed for this snapshot.
    pub scan_issues: Vec<ScanIssue>,
}

/// Drift observed between the before and after snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftReport {
    /// Left paths whose snapshot row changed (sorted).
    pub left_changed: Vec<String>,
    /// Right paths whose snapshot row changed (sorted).
    pub right_changed: Vec<String>,
    /// Human-readable summary.
    pub detail: String,
}

/// Complete read-only directory comparison report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryReport {
    /// Adapter version string, always [`ADAPTER_VERSION`].
    pub adapter_version: String,
    /// Overall state.
    pub state: DirectoryState,
    /// Whether reported outcomes are valid results (true for Complete and
    /// Partial, false for Failed, Cancelled and Stale).
    pub results_valid: bool,
    /// Left root path as given.
    pub left_root: String,
    /// Right root path as given.
    pub right_root: String,
    /// Template compare mode.
    pub mode: CompareMode,
    /// Template profile id.
    pub profile_id: String,
    /// Template rule revision.
    pub rule_revision: String,
    /// File, conflict, orphan and unknown entries sorted by normalized `rel`
    /// byte order.
    pub entries: Vec<PairReport>,
    /// Scan issues from both sides (deduplicated, sorted).
    pub scan_issues: Vec<ScanIssue>,
    /// Counts of semantic adapter invocations actually performed.
    pub adapter_calls: AdapterCalls,
    /// Snapshot of the left root before comparison.
    pub left_before: DirectorySnapshot,
    /// Snapshot of the left root after comparison.
    pub left_after: DirectorySnapshot,
    /// Snapshot of the right root before comparison.
    pub right_before: DirectorySnapshot,
    /// Snapshot of the right root after comparison.
    pub right_after: DirectorySnapshot,
    /// True only when the before/after snapshots matched, no drift, stale
    /// revision, cancellation or failure occurred, and no snapshot row has
    /// `content_hash_skipped = true` (content hashing skipped because the entry
    /// is a file link, a special file type, `time_ms == 0`, Quick mode, or an
    /// Exact/Semantic input exceeds `limits.read_bytes`). A `false` value
    /// therefore does not by itself prove that a write occurred.
    pub read_only: bool,
    /// Present when snapshot drift was detected.
    pub drift: Option<DriftReport>,
    /// Structural validation errors of the template request; non-empty only
    /// for a `Failed` report.
    pub request_errors: Vec<CompareError>,
    /// Deterministic move, rename, and copy-ambiguity analysis derived from the
    /// left and right before-snapshots via [`diff_core::manifest_delta::analyze_moves`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_analysis: Option<diff_core::manifest_delta::MoveAnalysisReport>,
}

/// Deterministic observer event emitted around reading/comparing paired files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryEvent {
    /// Emitted immediately before the scheduler reads a paired file.
    BeforePairRead {
        /// Slash-normalized relative path of the paired file.
        rel: String,
    },
    /// Emitted after the outcome for a paired file was computed and before the
    /// after snapshots are taken.
    AfterPairCompared {
        /// Slash-normalized relative path of the paired file.
        rel: String,
    },
}

/// Compare two directory trees read-only with the local scanner and per-file
/// [`diff_core::compare_pair`] scheduling.
#[must_use]
pub fn compare_directories(
    left_root: &Path,
    right_root: &Path,
    options: &DirectoryOptions,
    cancel: &DirectoryCancel,
) -> DirectoryReport {
    compare_directories_observed(left_root, right_root, options, cancel, &|_| {})
}

/// Compare two directory trees read-only, notifying `observer` before reading
/// each paired file and after each paired file's outcome is computed.
#[must_use]
pub fn compare_directories_observed(
    left_root: &Path,
    right_root: &Path,
    options: &DirectoryOptions,
    cancel: &DirectoryCancel,
    observer: &dyn Fn(DirectoryEvent),
) -> DirectoryReport {
    compare_directories_observed_with_pair_fn(
        left_root,
        right_root,
        options,
        cancel,
        observer,
        &compare_pair,
    )
}

/// Type alias for a custom paired-file comparator callback used during directory walks.
pub type PairCompareFn<'a> =
    &'a dyn Fn(&CompareRequest, CompareInputs<'_>, &dyn diff_core::Cancel) -> CompareResult;

/// Compare two directory trees read-only using a custom pair comparison callback
/// and event observer.
#[must_use]
pub fn compare_directories_observed_with_pair_fn(
    left_root: &Path,
    right_root: &Path,
    options: &DirectoryOptions,
    cancel: &DirectoryCancel,
    observer: &dyn Fn(DirectoryEvent),
    pair_fn: PairCompareFn<'_>,
) -> DirectoryReport {
    let legacy = LegacyControl(cancel);
    compare_directories_controlled_with_pair_fn(
        left_root, right_root, options, cancel, &legacy, observer, pair_fn,
    )
}

/// Compare two directory trees read-only under an explicit
/// [`DirectoryControl`].
///
/// Cancellation, deadline, chunk notification and read-budget charging are
/// routed through `control` in addition to the [`DirectoryCancel`] flag. With
/// a no-op control this produces exactly the same report as
/// [`compare_directories_observed`].
#[must_use]
pub fn compare_directories_controlled(
    left_root: &Path,
    right_root: &Path,
    options: &DirectoryOptions,
    cancel: &DirectoryCancel,
    control: &dyn DirectoryControl,
    observer: &dyn Fn(DirectoryEvent),
) -> DirectoryReport {
    compare_directories_controlled_with_pair_fn(
        left_root,
        right_root,
        options,
        cancel,
        control,
        observer,
        &compare_pair,
    )
}

/// Compare two directory trees read-only under an explicit [`DirectoryControl`]
/// and custom paired-file comparison callback.
#[must_use]
pub fn compare_directories_controlled_with_pair_fn(
    left_root: &Path,
    right_root: &Path,
    options: &DirectoryOptions,
    cancel: &DirectoryCancel,
    control: &dyn DirectoryControl,
    observer: &dyn Fn(DirectoryEvent),
    pair_fn: PairCompareFn<'_>,
) -> DirectoryReport {
    let template = &options.template;
    let base = ReportBase {
        left_root: left_root.to_string_lossy().into_owned(),
        right_root: right_root.to_string_lossy().into_owned(),
        mode: template.mode,
        profile_id: template.profile.id.clone(),
        rule_revision: template.profile.rule_revision.clone(),
    };
    let bridge = ControlCancel { cancel, control };

    if let Err(detail) = template.validate() {
        let error = CompareError::new(
            ErrorCode::InvalidRequest,
            format!("directory template request is invalid: {detail}"),
        );
        return base.finish(
            DirectoryState::Failed,
            false,
            Vec::new(),
            Vec::new(),
            AdapterCalls::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            false,
            None,
            vec![error],
        );
    }

    if is_stopped(cancel, control) {
        return base.finish(
            DirectoryState::Cancelled,
            false,
            Vec::new(),
            Vec::new(),
            AdapterCalls::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            false,
            None,
            Vec::new(),
        );
    }

    let left_result = scan_local_tree(left_root, cancel, control);
    let right_result = scan_local_tree(right_root, cancel, control);
    let left_cancelled = left_result.as_ref().ok().is_some_and(|scan| scan.cancelled);
    let right_cancelled = right_result
        .as_ref()
        .ok()
        .is_some_and(|scan| scan.cancelled);
    if is_stopped(cancel, control) || left_cancelled || right_cancelled {
        let mut issues = Vec::new();
        if let Ok(scan) = &left_result {
            issues.extend(collect_scan_issues(Side::Left, scan));
        }
        if let Ok(scan) = &right_result {
            issues.extend(collect_scan_issues(Side::Right, scan));
        }
        if let Err(message) = &left_result {
            issues.push(ScanIssue {
                side: Side::Left,
                rel: String::new(),
                message: message.clone(),
            });
        }
        if let Err(message) = &right_result {
            issues.push(ScanIssue {
                side: Side::Right,
                rel: String::new(),
                message: message.clone(),
            });
        }
        sort_issues(&mut issues);
        return base.finish(
            DirectoryState::Cancelled,
            false,
            Vec::new(),
            issues,
            AdapterCalls::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            false,
            None,
            Vec::new(),
        );
    }

    if left_result.is_err() || right_result.is_err() {
        let mut issues = Vec::new();
        match left_result {
            Ok(scan) => issues.extend(collect_scan_issues(Side::Left, &scan)),
            Err(message) => issues.push(ScanIssue {
                side: Side::Left,
                rel: String::new(),
                message,
            }),
        }
        match right_result {
            Ok(scan) => issues.extend(collect_scan_issues(Side::Right, &scan)),
            Err(message) => issues.push(ScanIssue {
                side: Side::Right,
                rel: String::new(),
                message,
            }),
        }
        sort_issues(&mut issues);
        return base.finish(
            DirectoryState::Failed,
            false,
            Vec::new(),
            issues,
            AdapterCalls::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            false,
            None,
            Vec::new(),
        );
    }

    let left_scan = left_result.unwrap_or_default();
    let right_scan = right_result.unwrap_or_default();

    let mut scan_issues = collect_scan_issues(Side::Left, &left_scan);
    scan_issues.extend(collect_scan_issues(Side::Right, &right_scan));
    let collisions = normalized_rel_collisions(&left_scan, &right_scan);
    if !collisions.is_empty() {
        scan_issues.extend(collisions);
        sort_issues(&mut scan_issues);
        return base.finish(
            DirectoryState::Failed,
            false,
            Vec::new(),
            scan_issues,
            AdapterCalls::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            false,
            None,
            Vec::new(),
        );
    }
    sort_issues(&mut scan_issues);

    let limits = &template.limits;
    let left_before = match build_snapshot(
        left_root,
        &left_scan,
        Side::Left,
        limits,
        template.mode,
        cancel,
        control,
    ) {
        Ok(snapshot) => snapshot,
        Err(abort) => return finish_before_snapshot_abort(&base, abort, scan_issues),
    };
    let right_before = match build_snapshot(
        right_root,
        &right_scan,
        Side::Right,
        limits,
        template.mode,
        cancel,
        control,
    ) {
        Ok(snapshot) => snapshot,
        Err(abort) => return finish_before_snapshot_abort(&base, abort, scan_issues),
    };
    let left_before_map: BTreeMap<&str, &SnapshotEntry> = left_before
        .entries
        .iter()
        .map(|entry| (entry.rel.as_str(), entry))
        .collect();
    let right_before_map: BTreeMap<&str, &SnapshotEntry> = right_before
        .entries
        .iter()
        .map(|entry| (entry.rel.as_str(), entry))
        .collect();
    scan_issues.extend(left_before.scan_issues.iter().cloned());
    scan_issues.extend(right_before.scan_issues.iter().cloned());
    sort_issues(&mut scan_issues);

    let alignment = AlignmentOptions {
        scan_top_level_orphans: true,
    };
    let tree = align_local_trees(&left_scan, &right_scan, &alignment);
    if is_stopped(cancel, control) {
        return base.finish(
            DirectoryState::Cancelled,
            false,
            Vec::new(),
            scan_issues,
            AdapterCalls::default(),
            left_before,
            DirectorySnapshot::default(),
            right_before,
            DirectorySnapshot::default(),
            false,
            None,
            Vec::new(),
        );
    }

    // AUD-006: pre-collect every scan-error path prefix once so the pairing
    // loop answers coverage questions in O(depth * log E) instead of
    // rescanning all N entries per path.
    let left_error_prefixes = error_prefixes(&left_scan);
    let right_error_prefixes = error_prefixes(&right_scan);

    let mut work = collect_work(
        &tree,
        &left_scan,
        &right_scan,
        &left_error_prefixes,
        &right_error_prefixes,
    );
    work.sort_by(|a, b| a.rel().as_bytes().cmp(b.rel().as_bytes()));

    let mut entries: Vec<PairReport> = Vec::with_capacity(work.len());
    let mut adapter_calls = AdapterCalls::default();
    let mut cancelled_global = false;
    let mut budget_aborted = false;
    let mut stale_result_seen = false;

    for item in work {
        match item {
            WorkItem::Ready(mut report) => {
                if cancelled_global {
                    entries.push(PairReport {
                        rel: report.rel,
                        outcome: PairOutcome::Unknown {
                            reason: UnknownReason::Cancelled,
                            detail: "comparison cancelled before this path was reported".to_owned(),
                        },
                    });
                } else if budget_aborted {
                    entries.push(PairReport {
                        rel: report.rel,
                        outcome: budget_invalidated_outcome(),
                    });
                } else {
                    match report.outcome {
                        PairOutcome::LeftOnly { is_dir: false } => {
                            if let Some(error) = left_before_map
                                .get(report.rel.as_str())
                                .and_then(|entry| entry.error.as_ref())
                            {
                                report.outcome = PairOutcome::Unreadable {
                                    side: Side::Left,
                                    reason: format!(
                                        "cannot read `{}` on left: {error}",
                                        report.rel
                                    ),
                                };
                            }
                        }
                        PairOutcome::RightOnly { is_dir: false } => {
                            if let Some(error) = right_before_map
                                .get(report.rel.as_str())
                                .and_then(|entry| entry.error.as_ref())
                            {
                                report.outcome = PairOutcome::Unreadable {
                                    side: Side::Right,
                                    reason: format!(
                                        "cannot read `{}` on right: {error}",
                                        report.rel
                                    ),
                                };
                            }
                        }
                        _ => {}
                    }
                    entries.push(report);
                }
            }
            WorkItem::PairFile { rel, left, right } => {
                if cancelled_global {
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome: PairOutcome::Unknown {
                            reason: UnknownReason::Cancelled,
                            detail: "comparison cancelled before this pair was read".to_owned(),
                        },
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    continue;
                }
                if budget_aborted {
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome: budget_invalidated_outcome(),
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    continue;
                }

                if let Some(issue) =
                    entry_issue(Side::Left, &left).or_else(|| entry_issue(Side::Right, &right))
                {
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome: issue,
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    if is_stopped(cancel, control) {
                        cancelled_global = true;
                    }
                    continue;
                }
                if rel_covered_by_prefixes(&rel, &left_error_prefixes)
                    || rel_covered_by_prefixes(&rel, &right_error_prefixes)
                {
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome: PairOutcome::Unknown {
                            reason: UnknownReason::ScanError,
                            detail: format!("scan error covers `{rel}`; no claim is made"),
                        },
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    if is_stopped(cancel, control) {
                        cancelled_global = true;
                    }
                    continue;
                }
                let snapshot_issue = left_before_map
                    .get(rel.as_str())
                    .and_then(|entry| {
                        entry.error.as_ref().map(|error| PairOutcome::Unreadable {
                            side: Side::Left,
                            reason: format!("cannot read `{rel}` on left: {error}"),
                        })
                    })
                    .or_else(|| {
                        right_before_map.get(rel.as_str()).and_then(|entry| {
                            entry.error.as_ref().map(|error| PairOutcome::Unreadable {
                                side: Side::Right,
                                reason: format!("cannot read `{rel}` on right: {error}"),
                            })
                        })
                    });
                if let Some(outcome) = snapshot_issue {
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome,
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    if is_stopped(cancel, control) {
                        cancelled_global = true;
                    }
                    continue;
                }

                let request = build_request(
                    template,
                    &rel,
                    &left,
                    &right,
                    &left_before_map,
                    &right_before_map,
                );
                if is_stopped(cancel, control) {
                    cancelled_global = true;
                    let cancelled = compare_pair(
                        &request,
                        CompareInputs {
                            left: &[],
                            right: &[],
                        },
                        &bridge,
                    );
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome: PairOutcome::Compared {
                            result: cancelled,
                            adapter: AdapterKind::None,
                            quick: None,
                            semantic_skip: None,
                        },
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    continue;
                }

                observer(DirectoryEvent::BeforePairRead { rel: rel.clone() });
                if is_stopped(cancel, control) {
                    cancelled_global = true;
                    let cancelled = compare_pair(
                        &request,
                        CompareInputs {
                            left: &[],
                            right: &[],
                        },
                        &bridge,
                    );
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome: PairOutcome::Compared {
                            result: cancelled,
                            adapter: AdapterKind::None,
                            quick: None,
                            semantic_skip: None,
                        },
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    continue;
                }

                let mut quick_request = request.clone();
                quick_request.mode = CompareMode::Quick;
                let quick_result = compare_pair(
                    &quick_request,
                    CompareInputs {
                        left: &[],
                        right: &[],
                    },
                    &bridge,
                );
                if quick_result.state == RunState::Cancelled || is_stopped(cancel, control) {
                    cancelled_global = true;
                    let cancelled = compare_pair(
                        &request,
                        CompareInputs {
                            left: &[],
                            right: &[],
                        },
                        &bridge,
                    );
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome: PairOutcome::Compared {
                            result: cancelled,
                            adapter: AdapterKind::None,
                            quick: None,
                            semantic_skip: None,
                        },
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    continue;
                }

                if template.mode == CompareMode::Quick {
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome: PairOutcome::Compared {
                            result: quick_result,
                            adapter: AdapterKind::None,
                            quick: None,
                            semantic_skip: None,
                        },
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    if is_stopped(cancel, control) {
                        cancelled_global = true;
                    }
                    continue;
                }

                let quick_metadata_match = quick_result
                    .metadata
                    .as_ref()
                    .is_some_and(|meta| meta.verdict == QuickVerdict::MetadataMatch);
                if options.quick_skip_on_metadata_match && quick_metadata_match {
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome: PairOutcome::Compared {
                            result: quick_result.clone(),
                            adapter: AdapterKind::None,
                            quick: Some(quick_result),
                            semantic_skip: Some(SemanticSkip::QuickMetadataMatch),
                        },
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    if is_stopped(cancel, control) {
                        cancelled_global = true;
                    }
                    continue;
                }

                let skip_content = left_before_map
                    .get(rel.as_str())
                    .is_some_and(|entry| entry.content_hash_skipped)
                    || right_before_map
                        .get(rel.as_str())
                        .is_some_and(|entry| entry.content_hash_skipped);
                let left_read = if skip_content {
                    PairReadOutcome::Bytes(Vec::new())
                } else {
                    read_pair_file(
                        &left_root.join(&left.path),
                        Side::Left,
                        &rel,
                        template.limits.read_bytes,
                        cancel,
                        control,
                    )
                };
                let left_bytes = match left_read {
                    PairReadOutcome::Bytes(bytes) => bytes,
                    PairReadOutcome::Io(error) => {
                        entries.push(PairReport {
                            rel: rel.clone(),
                            outcome: PairOutcome::Unreadable {
                                side: Side::Left,
                                reason: format!("cannot read `{rel}` on left: {error}"),
                            },
                        });
                        observer(DirectoryEvent::AfterPairCompared { rel });
                        if is_stopped(cancel, control) {
                            cancelled_global = true;
                        }
                        continue;
                    }
                    PairReadOutcome::Cancelled => {
                        cancelled_global = true;
                        let cancelled = compare_pair(
                            &request,
                            CompareInputs {
                                left: &[],
                                right: &[],
                            },
                            &bridge,
                        );
                        entries.push(PairReport {
                            rel: rel.clone(),
                            outcome: PairOutcome::Compared {
                                result: cancelled,
                                adapter: AdapterKind::None,
                                quick: None,
                                semantic_skip: None,
                            },
                        });
                        observer(DirectoryEvent::AfterPairCompared { rel });
                        continue;
                    }
                    PairReadOutcome::BudgetExceeded => {
                        budget_aborted = true;
                        entries.push(PairReport {
                            rel: rel.clone(),
                            outcome: budget_invalidated_outcome(),
                        });
                        observer(DirectoryEvent::AfterPairCompared { rel });
                        continue;
                    }
                };
                let right_read = if skip_content {
                    PairReadOutcome::Bytes(Vec::new())
                } else {
                    read_pair_file(
                        &right_root.join(&right.path),
                        Side::Right,
                        &rel,
                        template.limits.read_bytes,
                        cancel,
                        control,
                    )
                };
                let right_bytes = match right_read {
                    PairReadOutcome::Bytes(bytes) => bytes,
                    PairReadOutcome::Io(error) => {
                        entries.push(PairReport {
                            rel: rel.clone(),
                            outcome: PairOutcome::Unreadable {
                                side: Side::Right,
                                reason: format!("cannot read `{rel}` on right: {error}"),
                            },
                        });
                        observer(DirectoryEvent::AfterPairCompared { rel });
                        if is_stopped(cancel, control) {
                            cancelled_global = true;
                        }
                        continue;
                    }
                    PairReadOutcome::Cancelled => {
                        cancelled_global = true;
                        let cancelled = compare_pair(
                            &request,
                            CompareInputs {
                                left: &[],
                                right: &[],
                            },
                            &bridge,
                        );
                        entries.push(PairReport {
                            rel: rel.clone(),
                            outcome: PairOutcome::Compared {
                                result: cancelled,
                                adapter: AdapterKind::None,
                                quick: None,
                                semantic_skip: None,
                            },
                        });
                        observer(DirectoryEvent::AfterPairCompared { rel });
                        continue;
                    }
                    PairReadOutcome::BudgetExceeded => {
                        budget_aborted = true;
                        entries.push(PairReport {
                            rel: rel.clone(),
                            outcome: budget_invalidated_outcome(),
                        });
                        observer(DirectoryEvent::AfterPairCompared { rel });
                        continue;
                    }
                };
                if is_stopped(cancel, control) {
                    cancelled_global = true;
                    let cancelled = compare_pair(
                        &request,
                        CompareInputs {
                            left: &[],
                            right: &[],
                        },
                        &bridge,
                    );
                    entries.push(PairReport {
                        rel: rel.clone(),
                        outcome: PairOutcome::Compared {
                            result: cancelled,
                            adapter: AdapterKind::None,
                            quick: None,
                            semantic_skip: None,
                        },
                    });
                    observer(DirectoryEvent::AfterPairCompared { rel });
                    continue;
                }

                let left_len = left_bytes.len() as u64;
                let right_len = right_bytes.len() as u64;
                let outcome = if template.mode == CompareMode::Semantic
                    && semantic_threshold_skips(
                        options.semantic_threshold_bytes,
                        left_len,
                        right_len,
                    ) {
                    let mut exact_request = request.clone();
                    exact_request.mode = CompareMode::Exact;
                    let exact_result = compare_pair(
                        &exact_request,
                        CompareInputs {
                            left: &left_bytes,
                            right: &right_bytes,
                        },
                        &bridge,
                    );
                    match exact_result.state {
                        RunState::Cancelled => {
                            cancelled_global = true;
                            let cancelled = compare_pair(
                                &request,
                                CompareInputs {
                                    left: &[],
                                    right: &[],
                                },
                                &bridge,
                            );
                            PairOutcome::Compared {
                                result: cancelled,
                                adapter: AdapterKind::None,
                                quick: None,
                                semantic_skip: None,
                            }
                        }
                        RunState::Stale => {
                            stale_result_seen = true;
                            PairOutcome::Stale {
                                reason: stale_reason(&exact_result),
                            }
                        }
                        _ => {
                            if exact_result.bytes.basis == Basis::Bytewise
                                && exact_result.bytes.coverage == CoverageState::Complete
                            {
                                let threshold = options.semantic_threshold_bytes;
                                let result = patch_threshold_skip(
                                    exact_result,
                                    template.mode,
                                    threshold,
                                    left_len,
                                    right_len,
                                );
                                PairOutcome::Compared {
                                    result,
                                    adapter: AdapterKind::None,
                                    quick: Some(quick_result),
                                    semantic_skip: Some(SemanticSkip::ThresholdExceeded {
                                        threshold_bytes: threshold,
                                        left_size: left_len,
                                        right_size: right_len,
                                    }),
                                }
                            } else {
                                let mut result = exact_result;
                                result.mode = template.mode;
                                PairOutcome::Compared {
                                    result,
                                    adapter: AdapterKind::None,
                                    quick: Some(quick_result),
                                    semantic_skip: None,
                                }
                            }
                        }
                    }
                } else {
                    let result = pair_fn(
                        &request,
                        CompareInputs {
                            left: &left_bytes,
                            right: &right_bytes,
                        },
                        &bridge,
                    );
                    match result.state {
                        RunState::Stale => {
                            stale_result_seen = true;
                            PairOutcome::Stale {
                                reason: stale_reason(&result),
                            }
                        }
                        RunState::Cancelled => {
                            cancelled_global = true;
                            let adapter = record_adapter(&mut adapter_calls, &request, &result);
                            PairOutcome::Compared {
                                result,
                                adapter,
                                quick: Some(quick_result),
                                semantic_skip: None,
                            }
                        }
                        _ => {
                            let adapter = record_adapter(&mut adapter_calls, &request, &result);
                            PairOutcome::Compared {
                                result,
                                adapter,
                                quick: Some(quick_result),
                                semantic_skip: None,
                            }
                        }
                    }
                };
                entries.push(PairReport {
                    rel: rel.clone(),
                    outcome,
                });
                observer(DirectoryEvent::AfterPairCompared { rel });
                if is_stopped(cancel, control) {
                    cancelled_global = true;
                }
            }
        }
    }

    if budget_aborted {
        for entry in &mut entries {
            entry.outcome = budget_invalidated_outcome();
        }
        return base.finish(
            DirectoryState::Failed,
            false,
            entries,
            scan_issues,
            adapter_calls,
            left_before,
            DirectorySnapshot::default(),
            right_before,
            DirectorySnapshot::default(),
            false,
            None,
            vec![pair_budget_error()],
        );
    }

    if cancelled_global {
        for entry in &mut entries {
            let keep_cancelled = matches!(
                &entry.outcome,
                PairOutcome::Compared { result, .. } if result.state == RunState::Cancelled
            );
            if !keep_cancelled {
                entry.outcome = PairOutcome::Unknown {
                    reason: UnknownReason::Cancelled,
                    detail: "comparison cancelled; prior verdict invalidated".to_owned(),
                };
            }
        }
        return base.finish(
            DirectoryState::Cancelled,
            false,
            entries,
            scan_issues,
            adapter_calls,
            left_before,
            DirectorySnapshot::default(),
            right_before,
            DirectorySnapshot::default(),
            false,
            None,
            Vec::new(),
        );
    }

    let left_after_scan = scan_local_tree(left_root, cancel, control);
    let right_after_scan = scan_local_tree(right_root, cancel, control);
    if is_stopped(cancel, control)
        || left_after_scan
            .as_ref()
            .ok()
            .is_some_and(|scan| scan.cancelled)
        || right_after_scan
            .as_ref()
            .ok()
            .is_some_and(|scan| scan.cancelled)
    {
        for entry in &mut entries {
            entry.outcome = PairOutcome::Unknown {
                reason: UnknownReason::Cancelled,
                detail: "comparison cancelled during after-snapshot; prior verdict invalidated"
                    .to_owned(),
            };
        }
        return base.finish(
            DirectoryState::Cancelled,
            false,
            entries,
            scan_issues,
            adapter_calls,
            left_before,
            DirectorySnapshot::default(),
            right_before,
            DirectorySnapshot::default(),
            false,
            None,
            Vec::new(),
        );
    }

    let mut after_gaps = false;
    let left_after = match left_after_scan {
        Ok(scan) => {
            after_gaps |= scan_has_gaps(&scan);
            match build_snapshot(
                left_root,
                &scan,
                Side::Left,
                limits,
                template.mode,
                cancel,
                control,
            ) {
                Ok(snapshot) => snapshot,
                Err(abort) => {
                    return finish_after_snapshot_abort(
                        &base,
                        abort,
                        entries,
                        scan_issues,
                        adapter_calls,
                        left_before,
                        right_before,
                    );
                }
            }
        }
        Err(message) => {
            after_gaps = true;
            let issue = ScanIssue {
                side: Side::Left,
                rel: String::new(),
                message,
            };
            scan_issues.push(issue.clone());
            DirectorySnapshot {
                entries: Vec::new(),
                scan_issues: vec![issue],
            }
        }
    };
    let right_after = match right_after_scan {
        Ok(scan) => {
            after_gaps |= scan_has_gaps(&scan);
            match build_snapshot(
                right_root,
                &scan,
                Side::Right,
                limits,
                template.mode,
                cancel,
                control,
            ) {
                Ok(snapshot) => snapshot,
                Err(abort) => {
                    return finish_after_snapshot_abort(
                        &base,
                        abort,
                        entries,
                        scan_issues,
                        adapter_calls,
                        left_before,
                        right_before,
                    );
                }
            }
        }
        Err(message) => {
            after_gaps = true;
            let issue = ScanIssue {
                side: Side::Right,
                rel: String::new(),
                message,
            };
            scan_issues.push(issue.clone());
            DirectorySnapshot {
                entries: Vec::new(),
                scan_issues: vec![issue],
            }
        }
    };
    scan_issues.extend(left_after.scan_issues.iter().cloned());
    scan_issues.extend(right_after.scan_issues.iter().cloned());
    sort_issues(&mut scan_issues);

    if is_stopped(cancel, control) {
        for entry in &mut entries {
            entry.outcome = PairOutcome::Unknown {
                reason: UnknownReason::Cancelled,
                detail: "comparison cancelled after snapshot hashing; prior verdict invalidated"
                    .to_owned(),
            };
        }
        return base.finish(
            DirectoryState::Cancelled,
            false,
            entries,
            scan_issues,
            adapter_calls,
            left_before,
            DirectorySnapshot::default(),
            right_before,
            DirectorySnapshot::default(),
            false,
            None,
            Vec::new(),
        );
    }

    let left_changed = diff_snapshot_entries(&left_before, &left_after);
    let right_changed = diff_snapshot_entries(&right_before, &right_after);
    let left_issues_changed = left_before.scan_issues != left_after.scan_issues;
    let right_issues_changed = right_before.scan_issues != right_after.scan_issues;
    let drift_detected = !left_changed.is_empty()
        || !right_changed.is_empty()
        || left_issues_changed
        || right_issues_changed;

    let drift = if drift_detected {
        Some(DriftReport {
            left_changed: left_changed.clone(),
            right_changed: right_changed.clone(),
            detail: drift_detail(
                &left_changed,
                &right_changed,
                left_issues_changed,
                right_issues_changed,
            ),
        })
    } else {
        None
    };

    let snapshots_equal =
        snapshots_match(&left_before, &left_after) && snapshots_match(&right_before, &right_after);
    let content_proof_skipped = snapshot_has_skipped_content(&left_before)
        || snapshot_has_skipped_content(&right_before)
        || snapshot_has_skipped_content(&left_after)
        || snapshot_has_skipped_content(&right_after);
    let initial_gaps = scan_has_gaps(&left_scan) || scan_has_gaps(&right_scan);
    let outcome_gaps = entries
        .iter()
        .any(|entry| outcome_is_gap(&entry.outcome, template.mode));
    let has_gap = initial_gaps || after_gaps || outcome_gaps;

    let state;
    let results_valid;
    let read_only;
    if drift_detected || stale_result_seen {
        let reason = if let Some(report) = &drift {
            report.detail.clone()
        } else {
            let stale_reasons: Vec<String> = entries
                .iter()
                .filter_map(|entry| match &entry.outcome {
                    PairOutcome::Stale { reason } => Some(reason.clone()),
                    _ => None,
                })
                .collect();
            if stale_reasons.is_empty() {
                "stale content revision detected".to_owned()
            } else {
                stale_reasons.join("; ")
            }
        };
        for entry in &mut entries {
            if !matches!(entry.outcome, PairOutcome::Stale { .. }) {
                entry.outcome = PairOutcome::Stale {
                    reason: format!("input drift invalidated report: {reason}"),
                };
            }
        }
        state = DirectoryState::Stale;
        results_valid = false;
        read_only = false;
    } else {
        state = if has_gap {
            DirectoryState::Partial
        } else {
            DirectoryState::Complete
        };
        results_valid = matches!(state, DirectoryState::Complete | DirectoryState::Partial);
        read_only = snapshots_equal && !content_proof_skipped;
    }

    base.finish(
        state,
        results_valid,
        entries,
        scan_issues,
        adapter_calls,
        left_before,
        left_after,
        right_before,
        right_after,
        read_only,
        drift,
        Vec::new(),
    )
}

#[derive(Debug)]
enum SnapshotAbort {
    Cancelled,
    BudgetExceeded,
}

enum PairReadOutcome {
    Bytes(Vec<u8>),
    Io(std::io::Error),
    Cancelled,
    BudgetExceeded,
}

fn snapshot_budget_error() -> CompareError {
    CompareError {
        code: ErrorCode::LimitExceeded,
        message: "directory snapshot read budget exceeded".to_owned(),
        side: None,
        span: None,
        limit: Some(LimitKind::ReadBytes),
    }
}

fn pair_budget_error() -> CompareError {
    CompareError {
        code: ErrorCode::LimitExceeded,
        message: "directory pair read budget exceeded".to_owned(),
        side: None,
        span: None,
        limit: Some(LimitKind::ReadBytes),
    }
}

fn budget_invalidated_outcome() -> PairOutcome {
    PairOutcome::Unknown {
        reason: UnknownReason::ScanError,
        detail: "comparison aborted by directory read budget; prior verdict invalidated".to_owned(),
    }
}

fn finish_before_snapshot_abort(
    base: &ReportBase,
    abort: SnapshotAbort,
    scan_issues: Vec<ScanIssue>,
) -> DirectoryReport {
    match abort {
        SnapshotAbort::Cancelled => base.finish(
            DirectoryState::Cancelled,
            false,
            Vec::new(),
            scan_issues,
            AdapterCalls::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            false,
            None,
            Vec::new(),
        ),
        SnapshotAbort::BudgetExceeded => base.finish(
            DirectoryState::Failed,
            false,
            Vec::new(),
            scan_issues,
            AdapterCalls::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            DirectorySnapshot::default(),
            false,
            None,
            vec![snapshot_budget_error()],
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_after_snapshot_abort(
    base: &ReportBase,
    abort: SnapshotAbort,
    mut entries: Vec<PairReport>,
    scan_issues: Vec<ScanIssue>,
    adapter_calls: AdapterCalls,
    left_before: DirectorySnapshot,
    right_before: DirectorySnapshot,
) -> DirectoryReport {
    match abort {
        SnapshotAbort::Cancelled => {
            for entry in &mut entries {
                entry.outcome = PairOutcome::Unknown {
                    reason: UnknownReason::Cancelled,
                    detail: "comparison cancelled during after-snapshot; prior verdict invalidated"
                        .to_owned(),
                };
            }
            base.finish(
                DirectoryState::Cancelled,
                false,
                entries,
                scan_issues,
                adapter_calls,
                left_before,
                DirectorySnapshot::default(),
                right_before,
                DirectorySnapshot::default(),
                false,
                None,
                Vec::new(),
            )
        }
        SnapshotAbort::BudgetExceeded => {
            for entry in &mut entries {
                entry.outcome = budget_invalidated_outcome();
            }
            base.finish(
                DirectoryState::Failed,
                false,
                entries,
                scan_issues,
                adapter_calls,
                left_before,
                DirectorySnapshot::default(),
                right_before,
                DirectorySnapshot::default(),
                false,
                None,
                vec![snapshot_budget_error()],
            )
        }
    }
}

fn snapshot_to_manifest(
    label: &str,
    side: Side,
    snapshot: &DirectorySnapshot,
    scan_issues: &[ScanIssue],
) -> diff_core::manifest_delta::ManifestSnapshot {
    use diff_core::manifest_delta::{
        DeltaEntry, DeltaEntryKind, ManifestSnapshot,
    };

    let entries = snapshot
        .entries
        .iter()
        .filter(|entry| !entry.rel.is_empty())
        .map(|entry| {
            let kind = if entry.error.is_some()
                || entry.is_special
                || (entry.is_link && !entry.is_dir)
            {
                DeltaEntryKind::Unreadable
            } else if entry.is_dir {
                DeltaEntryKind::Directory
            } else {
                DeltaEntryKind::File
            };
            DeltaEntry {
                path: entry.rel.clone(),
                kind,
                size_bytes: (!entry.is_dir).then_some(entry.size),
                revision: entry
                    .content_revision
                    .as_ref()
                    .map(|rev| ContentRevision(rev.clone())),
                conflict_key: entry.rel.clone(),
                reason: entry.error.clone(),
            }
        })
        .collect();

    let incomplete_prefixes: Vec<String> = snapshot
        .entries
        .iter()
        .filter(|entry| !entry.rel.is_empty() && entry.listing_incomplete)
        .map(|entry| entry.rel.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let unreadable_prefixes: Vec<String> = scan_issues
        .iter()
        .chain(snapshot.scan_issues.iter())
        .filter(|issue| issue.side == side && !issue.rel.is_empty())
        .map(|issue| issue.rel.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    ManifestSnapshot {
        revision_label: label.to_owned(),
        entries,
        excluded_prefixes: Vec::new(),
        unreadable_prefixes,
        incomplete_prefixes,
    }
}

fn compute_directory_move_analysis(
    left_before: &DirectorySnapshot,
    right_before: &DirectorySnapshot,
    scan_issues: &[ScanIssue],
) -> diff_core::manifest_delta::MoveAnalysisReport {
    use diff_core::manifest_delta::{analyze_moves, compute_set_delta, CollectionMode};

    let left_manifest = snapshot_to_manifest("left_before", Side::Left, left_before, scan_issues);
    let right_manifest =
        snapshot_to_manifest("right_before", Side::Right, right_before, scan_issues);
    let delta = compute_set_delta(&left_manifest, &right_manifest, CollectionMode::UniqueKey);
    analyze_moves(&delta, &left_manifest, &right_manifest)
}

struct ReportBase {
    left_root: String,
    right_root: String,
    mode: CompareMode,
    profile_id: String,
    rule_revision: String,
}

impl ReportBase {
    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        state: DirectoryState,
        results_valid: bool,
        entries: Vec<PairReport>,
        scan_issues: Vec<ScanIssue>,
        adapter_calls: AdapterCalls,
        left_before: DirectorySnapshot,
        left_after: DirectorySnapshot,
        right_before: DirectorySnapshot,
        right_after: DirectorySnapshot,
        read_only: bool,
        drift: Option<DriftReport>,
        request_errors: Vec<CompareError>,
    ) -> DirectoryReport {
        let move_analysis = if results_valid {
            Some(compute_directory_move_analysis(
                &left_before,
                &right_before,
                &scan_issues,
            ))
        } else {
            None
        };
        DirectoryReport {
            adapter_version: ADAPTER_VERSION.to_owned(),
            state,
            results_valid,
            left_root: self.left_root.clone(),
            right_root: self.right_root.clone(),
            mode: self.mode,
            profile_id: self.profile_id.clone(),
            rule_revision: self.rule_revision.clone(),
            entries,
            scan_issues,
            adapter_calls,
            left_before,
            left_after,
            right_before,
            right_after,
            read_only,
            drift,
            request_errors,
            move_analysis,
        }
    }
}

fn collect_scan_issues(side: Side, scan: &ScanResult) -> Vec<ScanIssue> {
    let mut issues: Vec<ScanIssue> = scan
        .errors
        .iter()
        .map(|error| ScanIssue {
            side,
            rel: slash_rel(&error.rel),
            message: error.message.clone(),
        })
        .collect();
    for entry in scan.entries.values() {
        if entry.rel.is_empty() {
            continue;
        }
        if let Some(message) = &entry.error {
            let rel = entry.rel.clone();
            if !issues
                .iter()
                .any(|issue| issue.rel == rel && issue.message == *message)
            {
                issues.push(ScanIssue {
                    side,
                    rel,
                    message: message.clone(),
                });
            }
        }
        if entry.refused {
            let rel = entry.rel.clone();
            let message = entry
                .error
                .clone()
                .unwrap_or_else(|| "entry refused by source".to_owned());
            if !issues
                .iter()
                .any(|issue| issue.rel == rel && issue.message == message)
            {
                issues.push(ScanIssue { side, rel, message });
            }
        }
        if entry.listing_incomplete {
            let rel = entry.rel.clone();
            let already_described = issues.iter().any(|issue| issue.rel == rel);
            if !already_described && entry.error.is_none() && !entry.refused {
                issues.push(ScanIssue {
                    side,
                    rel,
                    message: "directory listing is incomplete; absent entries are unproven"
                        .to_owned(),
                });
            }
        }
    }
    sort_issues(&mut issues);
    issues
}

fn sort_issues(issues: &mut Vec<ScanIssue>) {
    fn rank(side: Side) -> u8 {
        match side {
            Side::Left => 0,
            Side::Right => 1,
        }
    }
    issues.sort_by(|a, b| {
        rank(a.side)
            .cmp(&rank(b.side))
            .then_with(|| a.rel.as_bytes().cmp(b.rel.as_bytes()))
            .then_with(|| a.message.as_bytes().cmp(b.message.as_bytes()))
    });
    issues.dedup();
}

/// Convert a system time to floored Unix seconds and sub-second nanoseconds.
/// Times before the epoch keep their sub-second part instead of truncating
/// toward zero.
fn system_time_parts(instant: SystemTime) -> (i64, u32) {
    match instant.duration_since(UNIX_EPOCH) {
        Ok(delta) => (
            i64::try_from(delta.as_secs()).unwrap_or(i64::MAX),
            delta.subsec_nanos(),
        ),
        Err(error) => {
            let duration = error.duration();
            let seconds = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
            let nanos = duration.subsec_nanos();
            if nanos == 0 {
                (seconds.saturating_neg(), 0)
            } else {
                (
                    seconds.saturating_neg().saturating_sub(1),
                    1_000_000_000 - nanos,
                )
            }
        }
    }
}

fn unix_seconds(time: Option<SystemTime>) -> Option<i64> {
    time.map(|instant| system_time_parts(instant).0)
}

fn unix_time_parts(time: Option<SystemTime>) -> (Option<i64>, Option<u32>) {
    time.map_or((None, None), |instant| {
        let (seconds, nanos) = system_time_parts(instant);
        (Some(seconds), Some(nanos))
    })
}

/// Open a regular file for reading with anti-FIFO / anti-reparse-point
/// protection (AUD-002).
///
/// On Linux the open carries `O_NONBLOCK | O_NOFOLLOW` so a race that turned
/// the path into a FIFO cannot block and a symlink cannot be followed. On
/// Windows the open carries `FILE_FLAG_OPEN_REPARSE_POINT` so a symlink or
/// reparse point is never silently resolved to its external target. The open
/// handle's own metadata is then re-verified as a regular file before any
/// byte is read.
fn open_regular_file_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK and O_NOFOLLOW values depend on Linux architecture (passed
        // as `i32` to `OpenOptionsExt::custom_flags` on Unix). Note that on
        // arm/aarch64 `O_NOFOLLOW` is 0x8000 (`0100000` octal), whereas on x86_64
        // and riscv64 it is 0x20000 (`0400000` octal).
        #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
        const O_NONBLOCK: i32 = 0x80;
        #[cfg(target_arch = "sparc64")]
        const O_NONBLOCK: i32 = 0x4000;
        #[cfg(not(any(target_arch = "mips", target_arch = "mips64", target_arch = "sparc64")))]
        const O_NONBLOCK: i32 = 0x800;

        #[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
        const O_NOFOLLOW: i32 = 0x8000;
        #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
        const O_NOFOLLOW: i32 = 0x4000;
        #[cfg(target_arch = "sparc64")]
        const O_NOFOLLOW: i32 = 0x10000;
        #[cfg(not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "sparc64"
        )))]
        const O_NOFOLLOW: i32 = 0x20000;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK | O_NOFOLLOW)
            .open(path)?;
        verify_open_handle_is_regular_file(&file)?;
        Ok(file)
    }
    #[cfg(not(target_os = "linux"))]
    {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?;
            verify_open_handle_is_regular_file(&file)?;
            Ok(file)
        }
        #[cfg(not(windows))]
        {
            // Other Unix platforms: verify through symlink_metadata before
            // opening; the open itself follows no special file because the
            // scanner already refused non-regular kinds.
            let meta = std::fs::symlink_metadata(path)?;
            let file_type = meta.file_type();
            if !file_type.is_file() || file_type.is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to open a non-regular or symlink path for reading",
                ));
            }
            let file = std::fs::File::open(path)?;
            verify_open_handle_is_regular_file(&file)?;
            Ok(file)
        }
    }
}

/// Verify the open handle itself reports a regular file (AUD-002).
fn verify_open_handle_is_regular_file(file: &std::fs::File) -> std::io::Result<()> {
    let meta = file.metadata()?;
    let file_type = meta.file_type();
    if !file_type.is_file() || file_type.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened handle is not a regular file; refusing to read",
        ));
    }
    Ok(())
}

fn build_snapshot(
    root: &Path,
    scan: &ScanResult,
    side: Side,
    limits: &Limits,
    mode: CompareMode,
    cancel: &DirectoryCancel,
    control: &dyn DirectoryControl,
) -> Result<DirectorySnapshot, SnapshotAbort> {
    let mut entries = Vec::with_capacity(scan.entries.len());
    let bridge = ControlCancel { cancel, control };
    for entry in scan.entries.values() {
        if entry.rel.is_empty() {
            continue;
        }
        if bridge.is_stopped() {
            return Err(SnapshotAbort::Cancelled);
        }
        let rel = entry.rel.clone();
        let is_dir = entry.kind.is_dir();
        let is_link = entry.kind.is_link();
        let (mtime_unix_seconds, mtime_nanos) = unix_time_parts(entry.modified);
        let mut content_revision = None;
        let mut content_hash_skipped = false;
        let mut error = entry.error.clone();
        if entry.refused {
            if error.is_none() {
                error = Some("entry refused by source".to_owned());
            }
        } else if entry.kind.is_special() {
            // AUD-002: special file types are recorded but never opened.
            content_hash_skipped = true;
            if error.is_none() {
                error =
                    Some("special file type (FIFO, socket or device) is never opened".to_owned());
            }
        } else if !is_dir && !is_link {
            // AUD-025/026: Quick mode never reads content, so its snapshot
            // hashes nothing; a zero time budget or an over-budget Exact /
            // Semantic input also skips hashing rather than loading the file.
            let skip_content = limits.time_ms == 0
                || (mode == CompareMode::Quick && limits.read_bytes == 0)
                || (mode != CompareMode::Quick && entry.size > limits.read_bytes);
            if skip_content {
                content_hash_skipped = true;
            } else {
                let mut read_error: Option<std::io::Error> = None;
                // AUD-002: re-verify with symlink_metadata, then open with
                // non-blocking / no-follow flags and verify the handle.
                match std::fs::symlink_metadata(root.join(&entry.path)) {
                    Ok(meta) => {
                        let file_type = meta.file_type();
                        if !file_type.is_file() || file_type.is_symlink() {
                            read_error = Some(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "entry is not a regular file at snapshot time",
                            ));
                        }
                    }
                    Err(error) => read_error = Some(error),
                }
                if read_error.is_none() {
                    match open_regular_file_no_follow(&root.join(&entry.path)) {
                        Ok(reader) => {
                            match ContentRevision::of_reader_controlled(
                                reader,
                                &bridge,
                                |chunk_index, bytes| {
                                    control.on_snapshot_chunk(side, &rel, chunk_index, bytes);
                                },
                                |bytes| control.charge_snapshot_read(bytes),
                            ) {
                                Ok(revision) => {
                                    if bridge.is_stopped() {
                                        return Err(SnapshotAbort::Cancelled);
                                    }
                                    content_revision = Some(revision.0);
                                }
                                Err(RevisionReadError::Io(error)) => read_error = Some(error),
                                Err(RevisionReadError::Cancelled) => {
                                    return Err(SnapshotAbort::Cancelled);
                                }
                                Err(RevisionReadError::BudgetExceeded) => {
                                    return Err(SnapshotAbort::BudgetExceeded);
                                }
                            }
                        }
                        Err(error) => read_error = Some(error),
                    }
                }
                if let Some(read_error) = read_error {
                    let message = match error.take() {
                        Some(existing) => format!("{existing}; {read_error}"),
                        None => read_error.to_string(),
                    };
                    error = Some(message);
                }
            }
        } else if is_link {
            // Links are never followed; the lossy target is recorded instead.
            content_hash_skipped = true;
        }
        entries.push(SnapshotEntry {
            rel,
            is_dir,
            is_link,
            is_special: entry.kind.is_special(),
            listing_incomplete: entry.listing_incomplete,
            size: entry.size,
            mtime_unix_seconds,
            mtime_nanos,
            content_revision,
            link_target: entry.link_target.clone(),
            content_hash_skipped,
            error,
        });
    }
    entries.sort_by(|a, b| a.rel.as_bytes().cmp(b.rel.as_bytes()));
    let mut scan_issues = collect_scan_issues(side, scan);
    // Surface snapshot content-read failures as issues so the report explains
    // why a file has no content revision. Collapse the common case where the
    // scan itself already reported the same message.
    for entry in &entries {
        if let Some(message) = &entry.error {
            let duplicated = scan_issues
                .iter()
                .any(|issue| issue.rel == entry.rel && issue.message == *message);
            if !duplicated {
                scan_issues.push(ScanIssue {
                    side,
                    rel: entry.rel.clone(),
                    message: message.clone(),
                });
            }
        }
    }
    sort_issues(&mut scan_issues);
    Ok(DirectorySnapshot {
        entries,
        scan_issues,
    })
}

/// Read one paired file in bounded chunks, reporting chunks and charging
/// bytes through `control` and honouring cancellation/deadline before the
/// read and after every chunk.
///
/// AUD-025/026: every read is sliced to `remaining.min(64 KiB)` so the
/// per-file `read_bytes` budget is charged before the bytes are read, and a
/// zero remaining budget stops the loop instead of reading one more chunk.
fn read_pair_file(
    path: &Path,
    side: Side,
    rel: &str,
    cap: u64,
    cancel: &DirectoryCancel,
    control: &dyn DirectoryControl,
) -> PairReadOutcome {
    if is_stopped(cancel, control) {
        return PairReadOutcome::Cancelled;
    }
    // AUD-002: verify with symlink_metadata (never fs::metadata) and open
    // with non-blocking / no-follow protection.
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            let file_type = meta.file_type();
            if !file_type.is_file() || file_type.is_symlink() {
                return PairReadOutcome::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to read a non-regular or symlink path",
                ));
            }
            if meta.len() > cap {
                return PairReadOutcome::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "file grew to {} bytes, exceeding the per-file read_bytes budget {cap}",
                        meta.len()
                    ),
                ));
            }
        }
        Err(error) => return PairReadOutcome::Io(error),
    }
    let mut reader = match open_regular_file_no_follow(path) {
        Ok(reader) => reader,
        Err(error) => return PairReadOutcome::Io(error),
    };
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut chunk_index: u64 = 0;
    loop {
        if is_stopped(cancel, control) {
            return PairReadOutcome::Cancelled;
        }
        let remaining = cap.saturating_sub(bytes.len() as u64);
        if remaining == 0 {
            // AUD-026: zero budget left; stop before reading another byte.
            break;
        }
        let slice_len = usize::try_from(remaining.min(65536)).unwrap_or(65536);
        let read = match reader.read(&mut buffer[..slice_len]) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return PairReadOutcome::Io(error),
        };
        if read == 0 {
            break;
        }
        let chunk_bytes = read as u64;
        control.on_pair_read_chunk(side, rel, chunk_index, chunk_bytes);
        if is_stopped(cancel, control) {
            return PairReadOutcome::Cancelled;
        }
        if control.charge_pair_read(chunk_bytes).is_err() {
            return PairReadOutcome::BudgetExceeded;
        }
        if bytes.len() as u64 + chunk_bytes > cap {
            return PairReadOutcome::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("file grew beyond the per-file read_bytes budget {cap} while reading"),
            ));
        }
        bytes.extend_from_slice(&buffer[..read]);
        chunk_index += 1;
    }
    PairReadOutcome::Bytes(bytes)
}

fn scan_has_gaps(scan: &ScanResult) -> bool {
    !scan.errors.is_empty()
        || scan.root_incomplete
        || scan.cancelled
        || scan
            .entries
            .values()
            .any(|entry| entry.listing_incomplete || entry.error.is_some() || entry.refused)
}

#[allow(clippy::large_enum_variant)]
enum WorkItem {
    Ready(PairReport),
    PairFile {
        rel: String,
        left: Entry,
        right: Entry,
    },
}

impl WorkItem {
    fn rel(&self) -> &str {
        match self {
            Self::Ready(report) => &report.rel,
            Self::PairFile { rel, .. } => rel,
        }
    }
}

fn collect_work(
    tree: &Node,
    left_scan: &ScanResult,
    right_scan: &ScanResult,
    left_error_prefixes: &BTreeSet<String>,
    right_error_prefixes: &BTreeSet<String>,
) -> Vec<WorkItem> {
    let mut work = Vec::new();
    let mut stack: Vec<&Node> = tree.children.iter().rev().collect();
    while let Some(node) = stack.pop() {
        if node.rel.as_os_str().is_empty() {
            continue;
        }
        let rel = slash_rel(&node.rel);
        let left = node.left.as_ref();
        let right = node.right.as_ref();

        if node.status == NodeStatus::KindMismatch {
            let left_is_dir = left.is_some_and(|entry| entry.is_dir());
            let right_is_dir = right.is_some_and(|entry| entry.is_dir());
            work.push(WorkItem::Ready(PairReport {
                rel: rel.clone(),
                outcome: PairOutcome::TypeConflict {
                    left_is_dir,
                    right_is_dir,
                    detail: format!(
                        "type conflict: left is {}, right is {}",
                        kind_word(left),
                        kind_word(right)
                    ),
                },
            }));
            continue;
        }

        match (left, right) {
            (Some(l), Some(r)) if !l.is_dir() && !r.is_dir() => {
                work.push(WorkItem::PairFile {
                    rel,
                    left: l.clone(),
                    right: r.clone(),
                });
                continue;
            }
            (Some(l), Some(r)) if l.is_dir() && r.is_dir() => {
                // AUD-008/009: a paired directory is only silently omitted
                // when both sides are real, complete directories. A symlink
                // or an incomplete listing on either side gets an explicit
                // report so paired symlinks pointing at different targets
                // never disappear without a trace.
                let clean =
                    !l.is_link() && !r.is_link() && !l.listing_incomplete && !r.listing_incomplete;
                let both_links = l.is_link() && r.is_link();
                if clean || (!both_links && !node.children.is_empty()) {
                    // Normal paired directory: omitted from `entries`,
                    // children are visited below.
                } else {
                    work.push(WorkItem::Ready(PairReport {
                        rel: rel.clone(),
                        outcome: PairOutcome::Unknown {
                            reason: UnknownReason::IncompleteSubtree,
                            detail: format!(
                                "paired directory `{rel}` involves a link or an incomplete listing; children are reported per path"
                            ),
                        },
                    }));
                }
            }
            (Some(l), None) => {
                work.push(WorkItem::Ready(PairReport {
                    rel: rel.clone(),
                    outcome: orphan_outcome(
                        Side::Left,
                        &rel,
                        node.incomplete,
                        l,
                        left_scan,
                        right_scan,
                        left_error_prefixes,
                        right_error_prefixes,
                    ),
                }));
            }
            (None, Some(r)) => {
                work.push(WorkItem::Ready(PairReport {
                    rel: rel.clone(),
                    outcome: orphan_outcome(
                        Side::Right,
                        &rel,
                        node.incomplete,
                        r,
                        left_scan,
                        right_scan,
                        left_error_prefixes,
                        right_error_prefixes,
                    ),
                }));
            }
            (Some(l), Some(r)) => {
                work.push(WorkItem::Ready(PairReport {
                    rel: rel.clone(),
                    outcome: PairOutcome::TypeConflict {
                        left_is_dir: l.is_dir(),
                        right_is_dir: r.is_dir(),
                        detail: format!(
                            "type conflict: left is {}, right is {}",
                            kind_word(left),
                            kind_word(right)
                        ),
                    },
                }));
                continue;
            }
            (None, None) => continue,
        }

        for child in node.children.iter().rev() {
            stack.push(child);
        }
    }
    work
}

fn kind_word(entry: Option<&Entry>) -> &'static str {
    match entry {
        Some(entry) if entry.is_dir() => "directory",
        Some(_) => "file",
        None => "absent",
    }
}

fn entry_issue(side: Side, entry: &Entry) -> Option<PairOutcome> {
    if entry.refused {
        return Some(PairOutcome::Unreadable {
            side,
            reason: entry
                .error
                .clone()
                .unwrap_or_else(|| "entry refused by source".to_owned()),
        });
    }
    if let Some(message) = &entry.error {
        return Some(PairOutcome::Unknown {
            reason: UnknownReason::ScanError,
            detail: format!("{} entry scan error: {message}", side.as_str()),
        });
    }
    if entry.kind.is_special() {
        // AUD-002: special file types are never opened and never compared.
        return Some(PairOutcome::Unreadable {
            side,
            reason: "special file type (FIFO, socket or device) is not readable in read-only mode"
                .to_owned(),
        });
    }
    if matches!(entry.kind, EntryKind::FileLink | EntryKind::Link) {
        return Some(PairOutcome::Unreadable {
            side,
            reason: "file link is not followed in read-only mode".to_owned(),
        });
    }
    None
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// AUD-006: collect every path prefix whose subtree is covered by a scan
/// error or an incomplete/erroring entry, once per scan.
fn error_prefixes(scan: &ScanResult) -> BTreeSet<String> {
    let mut prefixes = BTreeSet::new();
    for error in &scan.errors {
        prefixes.insert(slash_rel(&error.rel));
    }
    for entry in scan.entries.values() {
        if entry.error.is_some() || entry.refused {
            prefixes.insert(entry.rel.clone());
        }
    }
    prefixes
}

/// AUD-006: O(depth * log E) coverage check against pre-collected prefixes.
#[must_use]
pub fn rel_covered_by_prefixes(rel_slash: &str, prefixes: &BTreeSet<String>) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    if prefixes.contains("") {
        // The empty prefix covers everything (root-level failure).
        return true;
    }
    let mut candidate = rel_slash.to_owned();
    loop {
        if prefixes.contains(candidate.as_str()) {
            return true;
        }
        match candidate.rfind('/') {
            Some(index) => candidate.truncate(index),
            None => return false,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn orphan_outcome(
    side: Side,
    rel_slash: &str,
    node_incomplete: bool,
    entry: &Entry,
    left_scan: &ScanResult,
    right_scan: &ScanResult,
    left_error_prefixes: &BTreeSet<String>,
    right_error_prefixes: &BTreeSet<String>,
) -> PairOutcome {
    if let Some(issue) = entry_issue(side, entry) {
        return issue;
    }
    if rel_covered_by_prefixes(rel_slash, left_error_prefixes)
        || rel_covered_by_prefixes(rel_slash, right_error_prefixes)
    {
        return PairOutcome::Unknown {
            reason: UnknownReason::ScanError,
            detail: format!("scan error covers `{rel_slash}`; presence difference is unproven"),
        };
    }
    let incomplete = node_incomplete
        || left_scan.root_incomplete
        || right_scan.root_incomplete
        || left_scan.cancelled
        || right_scan.cancelled;
    if incomplete {
        return PairOutcome::Unknown {
            reason: UnknownReason::IncompleteSubtree,
            detail: format!(
                "subtree for `{rel_slash}` was not completely enumerated; presence difference is not a deletion or orphan claim"
            ),
        };
    }
    if entry.is_dir() {
        match side {
            Side::Left => PairOutcome::LeftOnly { is_dir: true },
            Side::Right => PairOutcome::RightOnly { is_dir: true },
        }
    } else {
        match side {
            Side::Left => PairOutcome::LeftOnly { is_dir: false },
            Side::Right => PairOutcome::RightOnly { is_dir: false },
        }
    }
}

fn record_adapter(
    calls: &mut AdapterCalls,
    template: &CompareRequest,
    result: &CompareResult,
) -> AdapterKind {
    if !result.semantic_adapter_invoked {
        return AdapterKind::None;
    }
    let adapter = if template.rules.csv.is_some() {
        calls.csv += 1;
        AdapterKind::Csv
    } else {
        calls.text += 1;
        AdapterKind::Text
    };
    calls.total += 1;
    adapter
}

fn build_request(
    template: &CompareRequest,
    rel: &str,
    left: &Entry,
    right: &Entry,
    left_snapshot: &BTreeMap<&str, &SnapshotEntry>,
    right_snapshot: &BTreeMap<&str, &SnapshotEntry>,
) -> CompareRequest {
    let left_facts = FileFacts {
        size_bytes: left.size,
        modified_unix_seconds: unix_seconds(left.modified),
        content_revision: snapshot_revision(left_snapshot, rel),
    };
    let right_facts = FileFacts {
        size_bytes: right.size,
        modified_unix_seconds: unix_seconds(right.modified),
        content_revision: snapshot_revision(right_snapshot, rel),
    };
    let mut request = file_request(template, rel, &left_facts, &right_facts);
    // AUD-010: in a mixed directory only `.csv`/`.tsv` paths keep the CSV
    // rules; every other extension falls back to `rules.text` / byte
    // comparison instead of failing with InvalidRule.
    if template.rules.csv.is_some() && !has_csv_extension(rel) {
        request.rules.csv = None;
    }
    request
}

fn snapshot_revision(
    snapshot: &BTreeMap<&str, &SnapshotEntry>,
    rel: &str,
) -> Option<ContentRevision> {
    snapshot
        .get(rel)
        .and_then(|entry| entry.content_revision.clone())
        .map(ContentRevision)
}

fn semantic_threshold_skips(threshold: u64, left_len: u64, right_len: u64) -> bool {
    threshold == 0 || left_len >= threshold || right_len >= threshold
}

fn patch_threshold_skip(
    mut result: CompareResult,
    requested_mode: CompareMode,
    threshold: u64,
    left_len: u64,
    right_len: u64,
) -> CompareResult {
    result.mode = requested_mode;
    result.semantic = LayerResult {
        verdict: SemanticVerdict::Unknown,
        basis: Basis::None,
        coverage: CoverageState::None,
    };
    result.coverage.semantic = CoverageState::None;
    result.coverage.state = CoverageState::Partial;
    result.coverage.reason = Some(GapReason::SemanticThresholdExceeded);
    result.adapter_version = None;
    let (side, size) = if threshold == 0 || left_len >= threshold {
        (Side::Left, left_len)
    } else {
        (Side::Right, right_len)
    };
    let message = if threshold == 0 {
        format!(
            "semantic adapter skipped: input size {size} >= threshold 0 (zero threshold disables semantic comparison)"
        )
    } else {
        format!("semantic adapter skipped: input size {size} >= threshold {threshold}")
    };
    result.errors.push(CompareError {
        code: ErrorCode::LimitExceeded,
        message,
        side: Some(side),
        span: None,
        limit: None,
    });
    result
}

fn stale_reason(result: &CompareResult) -> String {
    let messages: Vec<String> = result
        .errors
        .iter()
        .map(|error| error.message.clone())
        .collect();
    if messages.is_empty() {
        "input changed between snapshot and comparison (stale revision)".to_owned()
    } else {
        messages.join("; ")
    }
}

fn outcome_is_gap(outcome: &PairOutcome, mode: CompareMode) -> bool {
    match outcome {
        PairOutcome::Compared {
            result,
            semantic_skip,
            ..
        } => {
            if semantic_skip.is_some() {
                return true;
            }
            if result.state != RunState::Completed {
                return true;
            }
            match mode {
                CompareMode::Quick => false,
                CompareMode::Exact | CompareMode::Semantic => {
                    result.coverage.state != CoverageState::Complete
                }
            }
        }
        // AUD-031: clean LeftOnly/RightOnly presence differences on complete
        // scans are not coverage gaps; Unreadable/Unknown/TypeConflict/Stale
        // remain gaps.
        PairOutcome::TypeConflict { .. }
        | PairOutcome::Unreadable { .. }
        | PairOutcome::Unknown { .. }
        | PairOutcome::Stale { .. } => true,
        PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. } => false,
    }
}

/// Whether two snapshot rows describe the same observed entry.
///
/// File rows must match completely (size, mtime with nanoseconds, content
/// revision, link target and error). Directory rows ignore size and
/// modification time because Windows NTFS updates directory timestamps lazily
/// and a timestamp flush alone is not a content change; child additions,
/// removals and content changes are still caught by the path list and file
/// digests. The NTFS exemption never applies to symlink rows: their link
/// flag, link target and error text are compared like file rows (AUD-008/009).
/// Enumeration completeness is compared for every row.
fn snapshot_entry_matches(left: &SnapshotEntry, right: &SnapshotEntry) -> bool {
    if left.link_target != right.link_target {
        return false;
    }
    if (left.is_dir && !left.is_link) || (right.is_dir && !right.is_link) {
        left.rel == right.rel
            && left.is_dir == right.is_dir
            && left.is_link == right.is_link
            && left.is_special == right.is_special
            && left.listing_incomplete == right.listing_incomplete
            && left.error == right.error
    } else {
        left == right
    }
}

fn snapshot_has_skipped_content(snapshot: &DirectorySnapshot) -> bool {
    snapshot
        .entries
        .iter()
        .any(|entry| entry.content_hash_skipped && !entry.is_dir)
}

fn snapshots_match(before: &DirectorySnapshot, after: &DirectorySnapshot) -> bool {
    before.scan_issues == after.scan_issues
        && before.entries.len() == after.entries.len()
        && before
            .entries
            .iter()
            .zip(after.entries.iter())
            .all(|(left, right)| snapshot_entry_matches(left, right))
}

fn diff_snapshot_entries(before: &DirectorySnapshot, after: &DirectorySnapshot) -> Vec<String> {
    let before_map: BTreeMap<&str, &SnapshotEntry> = before
        .entries
        .iter()
        .map(|entry| (entry.rel.as_str(), entry))
        .collect();
    let after_map: BTreeMap<&str, &SnapshotEntry> = after
        .entries
        .iter()
        .map(|entry| (entry.rel.as_str(), entry))
        .collect();
    let mut keys: Vec<&str> = before_map.keys().chain(after_map.keys()).copied().collect();
    keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    keys.dedup();
    keys.into_iter()
        .filter(|key| match (before_map.get(key), after_map.get(key)) {
            (Some(left), Some(right)) => !snapshot_entry_matches(left, right),
            _ => true,
        })
        .map(str::to_owned)
        .collect()
}

fn drift_detail(
    left_changed: &[String],
    right_changed: &[String],
    left_issues_changed: bool,
    right_issues_changed: bool,
) -> String {
    let describe = |name: &str, changed: &[String], issues_changed: bool| {
        if !changed.is_empty() {
            format!("{name}: changed [{}]", changed.join(", "))
        } else if issues_changed {
            format!("{name}: scan issues changed")
        } else {
            format!("{name}: unchanged")
        }
    };
    format!(
        "inputs changed during comparison; {}; {}",
        describe("left", left_changed, left_issues_changed),
        describe("right", right_changed, right_issues_changed)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use diff_core::{Cancel, TextRules};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn synthetic_entry(rel: impl AsRef<Path>, kind: EntryKind) -> Entry {
        let rel = rel.as_ref();
        Entry {
            rel: slash_rel(rel),
            path: rel.to_owned(),
            kind,
            size: 0,
            modified: None,
            link_target: None,
            listing_incomplete: kind == EntryKind::DirectoryLink,
            error: None,
            refused: false,
            is_special: kind.is_special(),
        }
    }

    #[test]
    fn file_links_are_not_followed_and_are_reported_unreadable() {
        let file_link = synthetic_entry("link.csv", EntryKind::FileLink);
        match entry_issue(Side::Left, &file_link) {
            Some(PairOutcome::Unreadable { side, reason }) => {
                assert_eq!(side, Side::Left);
                assert!(reason.contains("file link"), "{reason}");
            }
            other => panic!("expected Unreadable for a file link, got {other:?}"),
        }

        let generic_link = synthetic_entry("dangling.csv", EntryKind::Link);
        match entry_issue(Side::Left, &generic_link) {
            Some(PairOutcome::Unreadable { side, reason }) => {
                assert_eq!(side, Side::Left);
                assert!(reason.contains("file link"), "{reason}");
            }
            other => panic!("expected Unreadable for a generic link, got {other:?}"),
        }

        // Directory links are handled by the incomplete-subtree path, not as
        // unreadable file content.
        let dir_link = synthetic_entry("linkdir", EntryKind::DirectoryLink);
        assert!(entry_issue(Side::Left, &dir_link).is_none());

        // Special file types are never opened and report Unreadable.
        let special = synthetic_entry("pipe", EntryKind::Special);
        match entry_issue(Side::Right, &special) {
            Some(PairOutcome::Unreadable { side, reason }) => {
                assert_eq!(side, Side::Right);
                assert!(reason.contains("special file type"), "{reason}");
            }
            other => panic!("expected Unreadable for a special file, got {other:?}"),
        }
    }

    #[test]
    fn directory_cancel_flag_is_shared_and_cooperative() {
        let cancel = DirectoryCancel::new();
        assert!(!cancel.is_cancelled());
        let clone = cancel.clone();
        clone.cancel();
        assert!(cancel.is_cancelled());
        assert!(clone.is_cancelled());
        let fresh = DirectoryCancel::default();
        assert!(!fresh.is_cancelled());
    }

    #[test]
    fn slash_rel_uses_native_path_components() {
        assert_eq!(slash_rel(Path::new("dir/child.csv")), "dir/child.csv");
        #[cfg(windows)]
        assert_eq!(slash_rel(Path::new("dir\\child.csv")), "dir/child.csv");
        #[cfg(unix)]
        assert_eq!(slash_rel(Path::new("a\\b")), "a\\b");
    }

    #[test]
    fn csv_extension_routing_is_ascii_case_insensitive() {
        assert!(has_csv_extension("a.csv"));
        assert!(has_csv_extension("a.CSV"));
        assert!(has_csv_extension("dir/sub.TsV"));
        assert!(has_csv_extension("data.tsv"));
        assert!(!has_csv_extension("notes.txt"));
        assert!(!has_csv_extension("README.md"));
        assert!(!has_csv_extension("blob.bin"));
        assert!(!has_csv_extension("noext"));
        assert!(!has_csv_extension("dot.csv.txt"));
    }

    #[test]
    fn error_prefix_coverage_is_ancestor_walk() {
        let mut prefixes = BTreeSet::new();
        prefixes.insert("sub".to_owned());
        prefixes.insert("sub/deep".to_owned());
        assert!(rel_covered_by_prefixes("sub/deep/x.csv", &prefixes));
        assert!(rel_covered_by_prefixes("sub", &prefixes));
        assert!(!rel_covered_by_prefixes("other/x.csv", &prefixes));
        assert!(!rel_covered_by_prefixes("sub2/x.csv", &prefixes));
        let empty: BTreeSet<String> = BTreeSet::new();
        assert!(!rel_covered_by_prefixes("anything", &empty));
        let mut root_prefix = BTreeSet::new();
        root_prefix.insert(String::new());
        assert!(rel_covered_by_prefixes("any/where", &root_prefix));
    }

    #[cfg(unix)]
    #[test]
    fn lossy_relative_path_collisions_are_reported() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mut entries = BTreeMap::new();
        for bytes in [b"a\xff".to_vec(), b"a\xfe".to_vec()] {
            let rel = PathBuf::from(OsString::from_vec(bytes));
            let mut entry = synthetic_entry(&rel, EntryKind::File);
            entry.rel = slash_rel(&rel);
            entry.path = rel.clone();
            entries.insert(rel, entry);
        }
        let scan = ScanResult {
            entries,
            ..ScanResult::default()
        };
        let empty = ScanResult::default();
        let collisions = normalized_rel_collisions(&scan, &empty);
        assert_eq!(collisions.len(), 1, "{collisions:?}");
        assert_eq!(collisions[0].rel, "a\u{fffd}");
        assert_eq!(collisions[0].side, Side::Left);
        assert!(collisions[0].message.contains("distinct entries"));
    }

    #[cfg(unix)]
    #[test]
    fn cross_side_lossy_relative_path_collisions_are_reported() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mut left_entries = BTreeMap::new();
        let mut right_entries = BTreeMap::new();
        for (entries, bytes) in [
            (&mut left_entries, b"a\xff".to_vec()),
            (&mut right_entries, b"a\xfe".to_vec()),
        ] {
            let rel = PathBuf::from(OsString::from_vec(bytes));
            let mut entry = synthetic_entry(&rel, EntryKind::File);
            entry.rel = slash_rel(&rel);
            entry.path = rel.clone();
            entries.insert(rel, entry);
        }
        let left = ScanResult {
            entries: left_entries,
            ..ScanResult::default()
        };
        let right = ScanResult {
            entries: right_entries,
            ..ScanResult::default()
        };
        // The same raw path on both sides is a valid pair, even if its display is lossy.
        assert!(normalized_rel_collisions(&left, &left).is_empty());
        let collisions = normalized_rel_collisions(&left, &right);
        assert_eq!(collisions.len(), 1, "{collisions:?}");
        assert_eq!(collisions[0].rel, "a\u{fffd}");
        assert!(collisions[0]
            .message
            .contains("left and right source paths"));
    }

    #[test]
    fn record_adapter_counts_cancelled_adapter_dispatch() {
        struct SleepOnFourthPoll(AtomicUsize);
        impl Cancel for SleepOnFourthPoll {
            fn is_cancelled(&self) -> bool {
                let call = self.0.fetch_add(1, Ordering::Relaxed) + 1;
                if call == 4 {
                    std::thread::sleep(Duration::from_millis(20));
                }
                call >= 4
            }
        }

        let limits = Limits {
            time_ms: 5,
            ..Limits::default()
        };
        let request = CompareRequest::new(
            "scan-unit",
            "scope.txt",
            CompareMode::Semantic,
            SourceInput::new("left/scope.txt"),
            SourceInput::new("right/scope.txt"),
        )
        .with_text_rules(TextRules::default())
        .with_limits(limits);
        let cancel = SleepOnFourthPoll(AtomicUsize::new(0));
        let result = compare_pair(
            &request,
            CompareInputs {
                left: b"alpha\nbeta\n",
                right: b"alpha\ngamma\n",
            },
            &cancel,
        );
        assert_eq!(result.state, RunState::Cancelled);
        assert!(result.semantic_adapter_invoked);

        let mut calls = AdapterCalls::default();
        let adapter = record_adapter(&mut calls, &request, &result);
        assert_eq!(adapter, AdapterKind::Text);
        assert_eq!(
            calls,
            AdapterCalls {
                csv: 0,
                text: 1,
                total: 1
            }
        );

        // A result rejected before the adapter is not counted.
        let mut early = result.clone();
        early.semantic_adapter_invoked = false;
        let adapter = record_adapter(&mut calls, &request, &early);
        assert_eq!(adapter, AdapterKind::None);
        assert_eq!(calls.total, 1);
    }

    #[test]
    fn quick_snapshot_hashing_is_skipped_in_quick_mode() {
        // AUD-026: Quick mode never reads content, so its snapshot rows must
        // record content_hash_skipped instead of hashing every file twice.
        let root = std::env::temp_dir().join(format!(
            "diff-local-quick-skip-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"hello").unwrap();
        let cancel = DirectoryCancel::new();
        let scan = scan_local_tree(&root, &cancel, &NoopControl).unwrap();
        let quick_limits = Limits {
            read_bytes: 0,
            ..Limits::default()
        };
        let quick = build_snapshot(
            &root,
            &scan,
            Side::Left,
            &quick_limits,
            CompareMode::Quick,
            &cancel,
            &NoopControl,
        )
        .unwrap();
        let exact_limits = Limits::default();
        let exact = build_snapshot(
            &root,
            &scan,
            Side::Left,
            &exact_limits,
            CompareMode::Exact,
            &cancel,
            &NoopControl,
        )
        .unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        let quick_row = quick
            .entries
            .iter()
            .find(|entry| entry.rel == "a.txt")
            .unwrap();
        let exact_row = exact
            .entries
            .iter()
            .find(|entry| entry.rel == "a.txt")
            .unwrap();
        assert!(quick_row.content_hash_skipped);
        assert!(quick_row.content_revision.is_none());
        assert!(!exact_row.content_hash_skipped);
        assert!(exact_row
            .content_revision
            .as_deref()
            .is_some_and(|revision| revision.starts_with("blake3:")));
    }

    struct NoopControl;
    impl DirectoryControl for NoopControl {
        fn is_cancelled(&self) -> bool {
            false
        }
    }

    #[test]
    fn scan_local_tree_refuses_symlink_root() {
        #[cfg(unix)]
        {
            let root = std::env::temp_dir().join(format!(
                "diff-local-symlink-root-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            let real = root.join("real");
            std::fs::create_dir_all(&real).unwrap();
            let link = root.join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let cancel = DirectoryCancel::new();
            let error = scan_local_tree(&link, &cancel, &NoopControl).unwrap_err();
            assert!(error.contains("symlink root"), "{error}");
            std::fs::remove_dir_all(&root).unwrap();
        }
    }

    /// Fast-path directory metadata must not change observed semantics:
    /// directories stay `EntryKind::Directory` with `size = 0` and
    /// `modified = None` (ignored by `snapshot_entry_matches` for non-link
    /// directories), files keep their exact size and modification time, and
    /// symlinks keep full link metadata without ever being followed
    /// (AUD-002/008/011).
    #[test]
    fn scan_fast_path_preserves_entry_kinds_and_symlink_safety() {
        let root = std::env::temp_dir().join(format!(
            "diff-local-scan-fastpath-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("subdir")).unwrap();
        std::fs::write(root.join("a.txt"), b"hello").unwrap();
        let cancel = DirectoryCancel::new();
        let scan = scan_local_tree(&root, &cancel, &NoopControl).unwrap();

        let dir = scan.entries.get(Path::new("subdir")).unwrap();
        assert_eq!(dir.kind, EntryKind::Directory);
        assert_eq!(dir.size, 0);
        assert!(dir.modified.is_some());
        assert!(!dir.listing_incomplete);
        assert!(dir.error.is_none());

        let file = scan.entries.get(Path::new("a.txt")).unwrap();
        assert_eq!(file.kind, EntryKind::File);
        assert_eq!(file.size, 5);
        let file_meta = std::fs::symlink_metadata(root.join("a.txt")).unwrap();
        assert_eq!(file.modified, file_meta.modified().ok());

        #[cfg(unix)]
        {
            let target = root.join("missing-target");
            std::os::unix::fs::symlink(&target, root.join("link.txt")).unwrap();
            std::os::unix::fs::symlink(root.join("subdir"), root.join("linkdir")).unwrap();
            let rescan = scan_local_tree(&root, &cancel, &NoopControl).unwrap();

            // File link: kind, target and real mtime are preserved without
            // following; size stays 0 for links.
            let link = rescan.entries.get(Path::new("link.txt")).unwrap();
            assert!(link.kind.is_link());
            assert!(!link.kind.is_dir());
            assert_eq!(link.size, 0);
            assert_eq!(
                link.link_target.as_deref(),
                Some(target.to_string_lossy().as_ref())
            );
            assert!(link.modified.is_some());
            assert!(!link.listing_incomplete);
            assert!(link.error.is_none());

            // Directory link: classified as DirectoryLink and never
            // descended, so the dangling target is never scanned.
            let dir_link = rescan.entries.get(Path::new("linkdir")).unwrap();
            assert_eq!(dir_link.kind, EntryKind::DirectoryLink);
            assert_eq!(
                dir_link.link_target.as_deref(),
                Some(root.join("subdir").to_string_lossy().as_ref())
            );
            assert!(dir_link.listing_incomplete);
            assert!(!rescan
                .entries
                .contains_key(Path::new("linkdir/missing-target")));
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn inspect_scan_identities_delegates_to_identity_resolver() {
        let root = std::env::temp_dir().join(format!(
            "diff-local-scan-identities-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/Alpha.txt"), b"alpha").unwrap();

        let report = inspect_scan_identities(
            &root,
            crate::identity::CasePolicy::PreserveInsensitiveKey,
            crate::identity::UnicodePolicy::ExactCodepoints,
        )
        .expect("inspect identities");
        let entry = report
            .entries
            .iter()
            .find(|item| item.raw_rel == "sub/Alpha.txt")
            .expect("sub/Alpha.txt present");
        assert_eq!(entry.compare_key, "sub/alpha.txt");
        assert_eq!(entry.status, crate::identity::IdentityStatus::Resolved);
        assert_eq!(entry.target_bytes_read, 0);

        std::fs::remove_dir_all(&root).unwrap();
    }

    fn unique_scan_temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "diff-local-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ))
    }

    /// `scan_local_tree` is backed by `ignore::WalkBuilder` with
    /// `standard_filters(false)`: hidden dotfiles (`.env`, `.gitignore`) and
    /// files matched by `.gitignore` must still be enumerated so directory
    /// comparison keeps full parity.
    #[test]
    fn ignore_walk_scan_keeps_hidden_and_gitignored_files() {
        let root = unique_scan_temp_dir("ignore-hidden");
        std::fs::create_dir_all(root.join("ignored_dir")).unwrap();
        std::fs::write(root.join(".env"), b"SECRET=1").unwrap();
        std::fs::write(root.join(".gitignore"), b"ignored.log\nignored_dir/\n").unwrap();
        std::fs::write(root.join("ignored.log"), b"ignored").unwrap();
        std::fs::write(root.join("ignored_dir/secret.txt"), b"secret").unwrap();
        std::fs::write(root.join("kept.txt"), b"kept").unwrap();

        let cancel = DirectoryCancel::new();
        let scan = scan_local_tree(&root, &cancel, &NoopControl).unwrap();
        std::fs::remove_dir_all(&root).unwrap();

        assert!(scan.errors.is_empty(), "{:?}", scan.errors);
        for rel in [
            ".env",
            ".gitignore",
            "ignored.log",
            "ignored_dir",
            "ignored_dir/secret.txt",
            "kept.txt",
        ] {
            assert!(
                scan.entries.contains_key(Path::new(rel)),
                "scan_local_tree must not skip hidden or .gitignore-listed entry {rel}"
            );
        }
        assert_eq!(
            scan.entries.get(Path::new(".env")).map(|entry| entry.kind),
            Some(EntryKind::File)
        );
        assert_eq!(
            scan.entries
                .get(Path::new("ignored.log"))
                .map(|entry| entry.kind),
            Some(EntryKind::File)
        );
        assert_eq!(
            scan.entries
                .get(Path::new("ignored_dir"))
                .map(|entry| entry.kind),
            Some(EntryKind::Directory)
        );
    }

    /// The opt-in gitignore helper filters `.gitignore`-matched files and
    /// directories through `ignore::WalkBuilder::git_ignore(true)` while
    /// still refusing to follow directory symlinks.
    #[test]
    fn scan_local_tree_with_gitignore_filters_ignored_files_without_following_links() {
        let root = unique_scan_temp_dir("ignore-gitignore");
        std::fs::create_dir_all(root.join("ignored_dir")).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        std::fs::write(root.join(".env"), b"SECRET=1").unwrap();
        std::fs::write(root.join(".gitignore"), b"ignored.log\nignored_dir/\n").unwrap();
        std::fs::write(root.join("kept.txt"), b"kept").unwrap();
        std::fs::write(root.join("ignored.log"), b"ignored").unwrap();
        std::fs::write(root.join("ignored_dir/secret.txt"), b"secret").unwrap();
        std::fs::write(root.join("outside/ext.csv"), b"ext").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("outside"), root.join("linkdir")).unwrap();

        let cancel = DirectoryCancel::new();
        let scan = scan_local_tree_with_gitignore(&root, &cancel, &NoopControl).unwrap();

        assert!(scan.errors.is_empty(), "{:?}", scan.errors);
        assert!(scan.entries.contains_key(Path::new(".gitignore")));
        assert!(scan.entries.contains_key(Path::new(".env")));
        assert!(scan.entries.contains_key(Path::new("kept.txt")));
        assert!(!scan.entries.contains_key(Path::new("ignored.log")));
        assert!(!scan.entries.contains_key(Path::new("ignored_dir")));
        assert!(!scan
            .entries
            .contains_key(Path::new("ignored_dir/secret.txt")));
        #[cfg(unix)]
        {
            let link = scan
                .entries
                .get(Path::new("linkdir"))
                .expect("directory symlink recorded");
            assert_eq!(link.kind, EntryKind::DirectoryLink);
            assert!(link.listing_incomplete);
            assert!(!scan.entries.contains_key(Path::new("linkdir/ext.csv")));
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A pre-cancelled scan returns only the synthetic root row and reports
    /// cancelled/incomplete state.
    #[test]
    fn scan_local_tree_honors_pre_cancellation() {
        let root = unique_scan_temp_dir("ignore-cancel");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/a.txt"), b"a").unwrap();

        let cancel = DirectoryCancel::new();
        cancel.cancel();
        let scan = scan_local_tree(&root, &cancel, &NoopControl).unwrap();
        std::fs::remove_dir_all(&root).unwrap();

        assert!(scan.cancelled);
        assert!(scan.root_incomplete);
        assert!(scan.entries.contains_key(&PathBuf::new()));
        assert_eq!(scan.entries.len(), 1);
        assert!(!scan.entries.contains_key(Path::new("sub/a.txt")));
    }

    /// A control that reports cancellation mid-walk stops iteration before
    /// the next entry is classified.
    #[test]
    fn scan_local_tree_stops_mid_walk_when_control_cancels() {
        struct CancelOnThirdPoll(AtomicUsize);
        impl DirectoryControl for CancelOnThirdPoll {
            fn is_cancelled(&self) -> bool {
                // Poll 1: pre-walk guard. Poll 2: root row. Poll 3: first
                // real child, which must stop the walk immediately.
                self.0.fetch_add(1, Ordering::SeqCst) + 1 >= 3
            }
        }

        let root = unique_scan_temp_dir("ignore-control-cancel");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/a.txt"), b"a").unwrap();
        std::fs::write(root.join("top.txt"), b"top").unwrap();

        let cancel = DirectoryCancel::new();
        let control = CancelOnThirdPoll(AtomicUsize::new(0));
        let scan = scan_local_tree(&root, &cancel, &control).unwrap();
        std::fs::remove_dir_all(&root).unwrap();

        assert!(scan.cancelled);
        assert!(scan.root_incomplete);
        assert!(scan.entries.contains_key(&PathBuf::new()));
        assert_eq!(scan.entries.len(), 1);
    }

    /// Excluded prefixes prune the entry and its subtree cleanly without
    /// recording an error or an incomplete listing.
    #[test]
    fn scan_local_tree_skips_excluded_prefixes_without_errors() {
        let root = unique_scan_temp_dir("ignore-excluded");
        std::fs::create_dir_all(root.join("skip/deep")).unwrap();
        std::fs::write(root.join("skip/deep/a.txt"), b"a").unwrap();
        std::fs::write(root.join("keep.txt"), b"keep").unwrap();

        let mut excluded = BTreeSet::new();
        excluded.insert("skip".to_owned());
        let cancel = DirectoryCancel::new();
        let scan =
            scan_local_tree_with_options(&root, &cancel, &NoopControl, &excluded, false).unwrap();
        std::fs::remove_dir_all(&root).unwrap();

        assert!(scan.errors.is_empty(), "{:?}", scan.errors);
        assert!(!scan.root_incomplete);
        assert!(scan.entries.contains_key(Path::new("keep.txt")));
        assert!(!scan.entries.contains_key(Path::new("skip")));
        assert!(!scan.entries.contains_key(Path::new("skip/deep")));
        assert!(!scan.entries.contains_key(Path::new("skip/deep/a.txt")));
    }

    /// An unreadable directory is recorded as an incomplete entry with its
    /// error text and a `ScanError`, while sibling entries still scan.
    #[cfg(unix)]
    #[test]
    fn scan_local_tree_records_unreadable_directory_error() {
        use std::os::unix::fs::PermissionsExt;

        let root = unique_scan_temp_dir("ignore-unreadable-dir");
        let locked = root.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("secret.txt"), b"secret").unwrap();
        std::fs::write(root.join("open.txt"), b"open").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let cancel = DirectoryCancel::new();
        let scan = scan_local_tree(&root, &cancel, &NoopControl).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(&root).unwrap();

        assert!(!scan.cancelled);
        assert!(!scan.root_incomplete);
        assert!(
            scan.errors.iter().any(|error| {
                error.rel.as_path() == Path::new("locked")
                    && error.message.contains("cannot list directory")
            }),
            "{:?}",
            scan.errors
        );
        let entry = scan
            .entries
            .get(Path::new("locked"))
            .expect("locked directory entry recorded");
        assert_eq!(entry.kind, EntryKind::Directory);
        assert!(entry.listing_incomplete);
        assert!(entry.error.is_some());
        assert!(scan.entries.contains_key(Path::new("open.txt")));
        assert!(!scan.entries.contains_key(Path::new("locked/secret.txt")));
    }

    #[test]
    fn directory_report_detects_unique_move_and_rename() {
        let base = unique_scan_temp_dir("move-unique");
        let left = base.join("left");
        let right = base.join("right");
        std::fs::create_dir_all(left.join("old")).unwrap();
        std::fs::create_dir_all(right.join("new")).unwrap();
        std::fs::write(left.join("old/a.txt"), b"same unique content").unwrap();
        std::fs::write(right.join("new/b.txt"), b"same unique content").unwrap();

        let options = DirectoryOptions::new(CompareRequest::new(
            "move-test",
            "root",
            CompareMode::Exact,
            SourceInput::new("left"),
            SourceInput::new("right"),
        ));
        let report = compare_directories(&left, &right, &options, &DirectoryCancel::new());
        std::fs::remove_dir_all(&base).unwrap();

        assert!(report.results_valid);
        let analysis = report.move_analysis.expect("move analysis present");
        assert!(
            analysis.candidates.is_empty(),
            "{:?}",
            analysis.candidates
        );
        assert_eq!(analysis.deterministic_moves.len(), 1);
        let moved = &analysis.deterministic_moves[0];
        assert_eq!(
            moved.status,
            diff_core::manifest_delta::MoveStatus::UniqueMove
        );
        assert_eq!(moved.left_path, "old/a.txt");
        assert_eq!(moved.right_path, "new/b.txt");
    }

    #[test]
    fn directory_report_detects_copy_with_retained_source() {
        let base = unique_scan_temp_dir("move-copy-retained");
        let left = base.join("left");
        let right = base.join("right");
        std::fs::create_dir_all(&left).unwrap();
        std::fs::create_dir_all(&right).unwrap();
        let bytes = b"copy with retained source";
        std::fs::write(left.join("a.txt"), bytes).unwrap();
        std::fs::write(left.join("old.txt"), bytes).unwrap();
        std::fs::write(right.join("a.txt"), bytes).unwrap();
        std::fs::write(right.join("copy.txt"), bytes).unwrap();

        let options = DirectoryOptions::new(CompareRequest::new(
            "move-test",
            "root",
            CompareMode::Exact,
            SourceInput::new("left"),
            SourceInput::new("right"),
        ));
        let report = compare_directories(&left, &right, &options, &DirectoryCancel::new());
        std::fs::remove_dir_all(&base).unwrap();

        assert!(report.results_valid);
        let analysis = report.move_analysis.expect("move analysis present");
        assert!(
            analysis.deterministic_moves.is_empty(),
            "{:?}",
            analysis.deterministic_moves
        );
        let candidate = analysis
            .candidates
            .iter()
            .find(|candidate| {
                candidate.left_path == "old.txt" && candidate.right_path == "copy.txt"
            })
            .expect("copy candidate");
        assert_eq!(
            candidate.status,
            diff_core::manifest_delta::MoveStatus::CopyWithRetainedSource
        );
    }

    #[test]
    fn directory_report_detects_ambiguous_multi_content_moves() {
        let base = unique_scan_temp_dir("move-ambiguous");
        let left = base.join("left");
        let right = base.join("right");
        std::fs::create_dir_all(&left).unwrap();
        std::fs::create_dir_all(&right).unwrap();
        let bytes = b"ambiguous move content";
        std::fs::write(left.join("dup1.txt"), bytes).unwrap();
        std::fs::write(left.join("dup2.txt"), bytes).unwrap();
        std::fs::write(right.join("new1.txt"), bytes).unwrap();
        std::fs::write(right.join("new2.txt"), bytes).unwrap();

        let options = DirectoryOptions::new(CompareRequest::new(
            "move-test",
            "root",
            CompareMode::Exact,
            SourceInput::new("left"),
            SourceInput::new("right"),
        ));
        let report = compare_directories(&left, &right, &options, &DirectoryCancel::new());
        std::fs::remove_dir_all(&base).unwrap();

        assert!(report.results_valid);
        let analysis = report.move_analysis.expect("move analysis present");
        assert!(
            analysis.deterministic_moves.is_empty(),
            "{:?}",
            analysis.deterministic_moves
        );
        assert!(!analysis.candidates.is_empty());
        for candidate in &analysis.candidates {
            assert_eq!(
                candidate.status,
                diff_core::manifest_delta::MoveStatus::AmbiguousContent
            );
        }
    }

    #[test]
    fn directory_report_move_analysis_handles_empty_dirs_and_invalid_root() {
        let base = unique_scan_temp_dir("move-empty-invalid");
        let left = base.join("left");
        let right = base.join("right");
        std::fs::create_dir_all(&left).unwrap();
        std::fs::create_dir_all(&right).unwrap();

        let options = DirectoryOptions::new(CompareRequest::new(
            "move-test",
            "root",
            CompareMode::Exact,
            SourceInput::new("left"),
            SourceInput::new("right"),
        ));
        let cancel = DirectoryCancel::new();
        let report = compare_directories(&left, &right, &options, &cancel);
        assert!(report.results_valid);
        let analysis = report.move_analysis.expect("move analysis present");
        assert!(analysis.deterministic_moves.is_empty());
        assert!(analysis.candidates.is_empty());

        std::fs::remove_dir(&left).unwrap();
        let invalid = compare_directories(&left, &right, &options, &cancel);
        assert!(!invalid.results_valid);
        assert!(invalid.move_analysis.is_none());

        std::fs::remove_dir_all(&base).unwrap();
    }
}
