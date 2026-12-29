//! Chunk-verified backup and restore-point store for the local layer.
//!
//! The vault stores every file as content-addressed chunks
//! (`root/chunks/<hex>`): FastCDC content-defined chunks when the vault chunk
//! size is at least 1024 bytes, and fixed-size chunks for smaller vaults,
//! plus one text manifest per snapshot (`root/manifests/<id>.manifest`). Each
//! manifest records the chunking mode, the per-file chunk layout, an
//! empty-directory list, zero-byte files, symlink metadata and the readonly
//! flag of every captured file, and a whole-manifest digest.
//!
//! Safety contract:
//!
//! - A snapshot created with `complete = false` is NEVER restorable;
//!   [`HistoryVault::restore_snapshot_to`] and
//!   [`HistoryVault::is_restorable`] fail closed for such snapshots.
//! - [`HistoryVault::restore_snapshot_to`] verifies every chunk file exists
//!   and hashes to its recorded [`ContentRevision`] BEFORE writing anything
//!   into the target directory, so a missing or corrupted chunk aborts the
//!   whole restore.
//! - Garbage collection never deletes a chunk still referenced by a pinned
//!   snapshot or a non-expired complete snapshot, and never drops the newest
//!   complete restore point in favor of a newer active incomplete snapshot.
//! - Unauthorized GC (`execute_authorized = false`) deletes zero chunk files
//!   and reports `bytes_reclaimed = 0`.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Default target chunk size, in bytes, used when opening a vault with the
/// standard chunking layout. Sizes of at least 1024 bytes select FastCDC
/// content-defined chunking; smaller sizes use fixed-size chunks.
pub const CHUNK_SIZE_DEFAULT: usize = 4096;

/// Smallest vault chunk size that selects FastCDC content-defined chunking.
const FASTCDC_MIN_CHUNK_SIZE: usize = 1024;

/// Classification of a captured directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoredEntryKind {
    /// A regular file whose bytes are split into content-addressed chunks.
    RegularFile,
    /// A directory that contained no files; recreated on restore.
    EmptyDirectory,
    /// A symlink, captured by its target path only.
    SymlinkRef {
        /// Filesystem path the symlink pointed at, stored as a hint.
        target_hint: String,
    },
}

/// One captured entry of a snapshot manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileEntry {
    /// Path of the entry relative to the snapshot root, using `/` separators.
    pub rel_path: String,
    /// Whether the entry is a file, an empty directory, or a symlink.
    pub kind: StoredEntryKind,
    /// Total byte length of the file contents (zero for empty files and
    /// non-file entries).
    pub byte_len: u64,
    /// Content revision of the whole file, `None` for non-file entries.
    pub content_revision: Option<ContentRevision>,
    /// Ordered chunk revisions covering the file contents; empty for
    /// zero-byte files and non-file entries.
    pub chunk_ids: Vec<ContentRevision>,
    /// Whether the source file carried the readonly attribute when captured.
    pub readonly: bool,
}

/// A recorded snapshot (restore point) of a source directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePoint {
    /// Unique identifier of this snapshot; also the manifest file name.
    pub snapshot_id: String,
    /// Capture time, in whole seconds since the Unix epoch.
    pub epoch_secs: u64,
    /// Identifier of the parent snapshot for incremental snapshots, `None`
    /// for full snapshots.
    pub parent_snapshot_id: Option<String>,
    /// Captured entries, sorted by `rel_path` for determinism.
    pub entries: Vec<SnapshotFileEntry>,
    /// Content revision of the canonical (sorted) JSON encoding of `entries`.
    pub manifest_digest: ContentRevision,
    /// Whether the snapshot captured the whole source tree without
    /// interruption. Incomplete snapshots are never restorable.
    pub complete: bool,
    /// Whether the snapshot is pinned against garbage collection.
    pub pinned: bool,
    /// Whether the snapshot has been revoked (withdrawn as restorable).
    pub revoked: bool,
}

/// Retention policy evaluated by [`HistoryVault::plan_or_run_gc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Snapshots at least this many seconds older than `now_epoch_secs` are
    /// considered expired, unless pinned.
    pub max_age_secs: u64,
    /// Byte budget for retained chunk data; `quota_alert` fires when retained
    /// bytes reach or exceed this value. Zero disables the alert.
    pub quota_bytes: u64,
    /// Records that the operator has authorized dry-run (plan-only) analysis.
    /// Plan-only mode is always safe; actual deletion additionally requires
    /// the explicit `execute_authorized` argument.
    pub dry_run_authorized: bool,
}

/// Outcome of a [`HistoryVault::plan_or_run_gc`] pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcPlanReport {
    /// Chunks eligible for deletion (referenced by no retained snapshot).
    pub reclaimable_chunks: Vec<ContentRevision>,
    /// Sum of sizes of [`Self::reclaimable_chunks`].
    pub reclaimable_bytes: u64,
    /// Number of chunk files on disk that are still referenced by a retained
    /// snapshot.
    pub protected_chunks: usize,
    /// Whether every chunk of every retained snapshot is present on disk.
    pub protected_snapshots_intact: bool,
    /// Whether retained bytes reached or exceeded `policy.quota_bytes`.
    pub quota_alert: bool,
    /// Bytes actually deleted in this pass; always `0` unless
    /// `execute_authorized` was `true`.
    pub bytes_reclaimed: u64,
    /// Explanation when a complete restore point was kept because a newer
    /// active incomplete snapshot existed, `None` otherwise.
    pub refused_reason: Option<String>,
}

/// On-disk backup vault: content-addressed chunk store plus JSON manifests.
#[derive(Debug, Clone)]
pub struct HistoryVault {
    root: PathBuf,
    chunk_size: usize,
}

impl HistoryVault {
    /// Opens (creating if needed) a vault rooted at `root`, using `chunk_size`
    /// bytes as the chunk-size target (FastCDC content-defined chunking when
    /// `chunk_size >= 1024`, fixed-size chunks otherwise).
    ///
    /// # Errors
    ///
    /// Returns an error when `chunk_size` is zero or when the `root`,
    /// `root/chunks` or `root/manifests` directories cannot be created.
    pub fn open(root: impl AsRef<Path>, chunk_size: usize) -> Result<Self, String> {
        if chunk_size == 0 {
            return Err("chunk_size must be positive".to_string());
        }
        let root = root.as_ref().to_path_buf();
        for dir in [root.clone(), root.join("chunks"), root.join("manifests")] {
            fs::create_dir_all(&dir)
                .map_err(|e| format!("cannot create vault directory {}: {e}", dir.display()))?;
        }
        Ok(Self { root, chunk_size })
    }

    /// Captures a full snapshot of `source_root`.
    ///
    /// Files are split into content-addressed chunks; identical chunk bytes
    /// are stored once. Empty directories, zero-byte files, symlinks and the
    /// readonly attribute are preserved as manifest metadata. When
    /// `complete` is `false` the snapshot is recorded as non-restorable.
    ///
    /// # Errors
    ///
    /// Returns an error when the identifier is invalid, the source tree
    /// cannot be walked, or any chunk/manifest write fails.
    pub fn create_full_snapshot(
        &self,
        snapshot_id: &str,
        epoch_secs: u64,
        source_root: &Path,
        complete: bool,
    ) -> Result<RestorePoint, String> {
        self.validate_snapshot_id(snapshot_id)?;
        if !source_root.is_dir() {
            return Err(format!(
                "source root {} is not a directory",
                source_root.display()
            ));
        }
        let mut entries = self.collect_entries(source_root)?;
        entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let manifest_digest = self.digest_entries(&entries)?;
        let point = RestorePoint {
            snapshot_id: snapshot_id.to_string(),
            epoch_secs,
            parent_snapshot_id: None,
            entries,
            manifest_digest,
            complete,
            pinned: false,
            revoked: false,
        };
        self.save_manifest(&point)?;
        Ok(point)
    }

    /// Captures an incremental snapshot of `source_root` against `parent_id`.
    ///
    /// Chunk storage is content-addressed, so chunks already present (from
    /// the parent or any earlier snapshot) are reused without rewriting;
    /// only genuinely new chunk bytes hit the disk. The manifest records the
    /// parent linkage.
    ///
    /// # Errors
    ///
    /// Same errors as [`Self::create_full_snapshot`], plus an error when the
    /// parent snapshot manifest does not exist.
    pub fn create_incremental_snapshot(
        &self,
        snapshot_id: &str,
        epoch_secs: u64,
        parent_id: &str,
        source_root: &Path,
        complete: bool,
    ) -> Result<RestorePoint, String> {
        self.validate_snapshot_id(snapshot_id)?;
        let parent = self.load_manifest(parent_id)?;
        if !source_root.is_dir() {
            return Err(format!(
                "source root {} is not a directory",
                source_root.display()
            ));
        }
        let mut entries = self.collect_entries(source_root)?;
        entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let manifest_digest = self.digest_entries(&entries)?;
        let point = RestorePoint {
            snapshot_id: snapshot_id.to_string(),
            epoch_secs,
            parent_snapshot_id: Some(parent.snapshot_id),
            entries,
            manifest_digest,
            complete,
            pinned: false,
            revoked: false,
        };
        self.save_manifest(&point)?;
        Ok(point)
    }

    /// Stores a single regular-file snapshot directly from a byte slice,
    /// splitting `data` into content-addressed chunks and saving a complete
    /// manifest.
    ///
    /// # Errors
    ///
    /// Returns an error when `snapshot_id` is invalid, `rel_path` is unsafe
    /// (see `validate_restore_rel_path`), or any chunk/manifest write fails.
    pub fn store_bytes_snapshot_single(
        &self,
        snapshot_id: &str,
        epoch_secs: u64,
        rel_path: &str,
        data: &[u8],
        readonly: bool,
    ) -> Result<RestorePoint, String> {
        self.validate_snapshot_id(snapshot_id)?;
        validate_restore_rel_path(rel_path)
            .map_err(|e| format!("unsafe snapshot path '{rel_path}': {e}"))?;
        let chunk_ids = self.store_chunks(data)?;
        let entry = SnapshotFileEntry {
            rel_path: rel_path.to_string(),
            kind: StoredEntryKind::RegularFile,
            byte_len: data.len() as u64,
            content_revision: Some(ContentRevision::of_bytes(data)),
            chunk_ids,
            readonly,
        };
        self.save_entries_snapshot(snapshot_id, epoch_secs, vec![entry], true)
    }

    /// Streams a regular file from disk into the vault in bounded memory and
    /// returns its manifest entry.
    ///
    /// The file is hashed in a single pass with BLAKE3 while consecutive
    /// `1 MiB` read-buffer slices are split into content-addressed chunks, so
    /// the whole file is never loaded into memory. Symlinks/reparse points and
    /// non-regular files are refused. A zero-byte file yields `byte_len = 0`,
    /// an empty `chunk_ids` list, and the BLAKE3 revision of the empty input,
    /// matching [`Self::create_full_snapshot`] semantics.
    ///
    /// # Errors
    ///
    /// Returns an error when `rel_path` is unsafe, `source_path` is a symlink,
    /// reparse point or non-regular file, or reading/chunk writing fails.
    pub fn ingest_regular_file_streaming(
        &self,
        rel_path: &str,
        source_path: &Path,
        readonly: bool,
    ) -> Result<SnapshotFileEntry, String> {
        validate_restore_rel_path(rel_path)
            .map_err(|e| format!("unsafe snapshot path '{rel_path}': {e}"))?;
        let meta = fs::symlink_metadata(source_path)
            .map_err(|e| format!("cannot stat source file {}: {e}", source_path.display()))?;
        if is_link_or_reparse(&meta) {
            return Err(format!(
                "refusing to ingest symlink or reparse point {}",
                source_path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "source path {} is not a regular file",
                source_path.display()
            ));
        }
        if crate::is_cloud_placeholder(&meta) {
            return Err(format!(
                "source path {} is a dehydrated cloud placeholder and will not be opened",
                source_path.display()
            ));
        }
        let mut file = fs::File::open(source_path)
            .map_err(|e| format!("cannot open source file {}: {e}", source_path.display()))?;
        let mut hasher = blake3::Hasher::new();
        let mut chunk_ids = Vec::new();
        let mut byte_len = 0u64;
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(format!(
                        "cannot read source file {}: {error}",
                        source_path.display()
                    ));
                }
            };
            let slice = &buf[..n];
            hasher.update(slice);
            chunk_ids.extend(self.store_chunks(slice)?);
            byte_len += n as u64;
        }
        let content_revision = ContentRevision(format!("blake3:{}", hasher.finalize().to_hex()));
        Ok(SnapshotFileEntry {
            rel_path: rel_path.to_string(),
            kind: StoredEntryKind::RegularFile,
            byte_len,
            content_revision: Some(content_revision),
            chunk_ids,
            readonly,
        })
    }

    /// Saves a caller-supplied set of entries as a snapshot manifest.
    ///
    /// Entries are validated for safe relative paths and sorted by `rel_path`
    /// before the manifest digest is computed and the manifest written.
    ///
    /// # Errors
    ///
    /// Returns an error when `snapshot_id` or any entry `rel_path` is unsafe,
    /// or when the manifest write fails.
    pub fn save_entries_snapshot(
        &self,
        snapshot_id: &str,
        epoch_secs: u64,
        mut entries: Vec<SnapshotFileEntry>,
        complete: bool,
    ) -> Result<RestorePoint, String> {
        self.validate_snapshot_id(snapshot_id)?;
        validate_restore_paths(&entries)?;
        entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let manifest_digest = self.digest_entries(&entries)?;
        let point = RestorePoint {
            snapshot_id: snapshot_id.to_string(),
            epoch_secs,
            parent_snapshot_id: None,
            entries,
            manifest_digest,
            complete,
            pinned: false,
            revoked: false,
        };
        self.save_manifest(&point)?;
        Ok(point)
    }

    /// Loads and integrity-checks the restore point manifest for
    /// `snapshot_id`.
    ///
    /// # Errors
    ///
    /// Returns an error when `snapshot_id` is invalid, the manifest is
    /// missing or unreadable, cannot be parsed, or fails its digest check.
    pub fn load_restore_point(&self, snapshot_id: &str) -> Result<RestorePoint, String> {
        self.load_manifest(snapshot_id)
    }

    /// Streams a regular-file entry's verified chunks into `writer` without
    /// buffering the whole file in memory, returning the verified whole-file
    /// [`ContentRevision`].
    ///
    /// Each chunk is read through verified content-addressed storage before
    /// being written. The whole-file BLAKE3 revision and total byte length are
    /// checked against the entry's recorded metadata; any missing or corrupted
    /// chunk, byte-length mismatch, or content-revision mismatch fails closed
    /// with an error.
    ///
    /// # Errors
    ///
    /// Returns an error when `entry` is not a regular file, a chunk is
    /// missing/corrupted, the writer fails, or the reassembled bytes do not
    /// match the recorded `byte_len` and `content_revision`.
    pub fn stream_entry_chunks_to_writer(
        &self,
        entry: &SnapshotFileEntry,
        writer: &mut impl std::io::Write,
    ) -> Result<ContentRevision, String> {
        if entry.kind != StoredEntryKind::RegularFile {
            return Err(format!(
                "cannot stream non-regular entry '{}'",
                entry.rel_path
            ));
        }
        let mut hasher = blake3::Hasher::new();
        let mut written = 0u64;
        for rev in &entry.chunk_ids {
            let bytes = self.read_verified_chunk(rev)?;
            writer
                .write_all(&bytes)
                .map_err(|e| format!("cannot write bytes for '{}': {e}", entry.rel_path))?;
            hasher.update(&bytes);
            written += bytes.len() as u64;
        }
        if written != entry.byte_len {
            return Err(format!(
                "streamed {} bytes for '{}' but manifest records {}",
                written, entry.rel_path, entry.byte_len
            ));
        }
        let actual = ContentRevision(format!("blake3:{}", hasher.finalize().to_hex()));
        match &entry.content_revision {
            Some(expected) if *expected == actual => Ok(actual),
            Some(expected) => Err(format!(
                "streamed content revision {} for '{}' does not match recorded {}",
                actual.0, entry.rel_path, expected.0
            )),
            None => Err(format!(
                "manifest entry '{}' has no recorded content revision",
                entry.rel_path
            )),
        }
    }

    /// Pins or unpins `snapshot_id` against garbage collection.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest cannot be read or written.
    pub fn set_pin(&self, snapshot_id: &str, pinned: bool) -> Result<RestorePoint, String> {
        let mut point = self.load_manifest(snapshot_id)?;
        point.pinned = pinned;
        self.save_manifest(&point)?;
        Ok(point)
    }

    /// Revokes `snapshot_id`, withdrawing it as a restorable restore point.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest cannot be read or written.
    pub fn revoke_snapshot(&self, snapshot_id: &str) -> Result<RestorePoint, String> {
        let mut point = self.load_manifest(snapshot_id)?;
        point.revoked = true;
        self.save_manifest(&point)?;
        Ok(point)
    }

    /// Reports whether `snapshot_id` is restorable: it must be `complete`
    /// (and not revoked), and every recorded chunk must exist on disk and
    /// hash to its recorded [`ContentRevision`].
    ///
    /// # Errors
    ///
    /// Returns an error only when the manifest itself cannot be read; a
    /// missing or corrupted chunk yields `Ok(false)` rather than an error.
    pub fn is_restorable(&self, snapshot_id: &str) -> Result<bool, String> {
        let point = self.load_manifest(snapshot_id)?;
        if !point.complete || point.revoked {
            return Ok(false);
        }
        for entry in &point.entries {
            for rev in &entry.chunk_ids {
                if self.read_verified_chunk(rev).is_err() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Restores `snapshot_id` into `target_dir`, returning the number of
    /// entries written (regular files plus created directories).
    ///
    /// Fails closed: the restore is refused when the snapshot is not
    /// `complete` or is revoked, and every chunk is verified (exists and
    /// hashes to its recorded revision) BEFORE anything is written into
    /// `target_dir`. Zero-byte files, empty directories and original file
    /// bytes are reproduced exactly. Symlink entries are recorded as
    /// metadata only and are not recreated.
    ///
    /// # Errors
    ///
    /// Returns an error when the snapshot is missing, not restorable, any
    /// chunk is missing/corrupted, or any target write fails.
    pub fn restore_snapshot_to(
        &self,
        snapshot_id: &str,
        target_dir: &Path,
    ) -> Result<usize, String> {
        let point = self.load_manifest(snapshot_id)?;
        if !point.complete || point.revoked {
            return Err(format!(
                "snapshot '{snapshot_id}' is not restorable (complete or revoked state)"
            ));
        }
        // Phase zero: validate every restore path and every already-existing
        // ancestor/target inside `target_dir` BEFORE any chunk is assembled or
        // any file/directory is created.
        let path_segments = validate_restore_paths(&point.entries)?;
        preflight_existing_restore_paths(target_dir, &point.entries, &path_segments)?;
        // Phase one: verify every chunk and every existing destination before
        // touching the target directory.
        let mut assembled: Vec<(usize, Vec<u8>, bool)> = Vec::new();
        for (index, entry) in point.entries.iter().enumerate() {
            if entry.kind != StoredEntryKind::RegularFile {
                continue;
            }
            let mut data = Vec::with_capacity(entry.byte_len as usize);
            for rev in &entry.chunk_ids {
                data.extend_from_slice(&self.read_verified_chunk(rev)?);
            }
            if data.len() as u64 != entry.byte_len {
                return Err(format!(
                    "chunk layout of '{}' does not match recorded byte_len {}",
                    entry.rel_path, entry.byte_len
                ));
            }
            let actual_rev = ContentRevision::of_bytes(&data);
            match &entry.content_revision {
                Some(recorded) if recorded == &actual_rev => {}
                _ => {
                    return Err(format!(
                        "assembled content of '{}' does not match recorded content_revision",
                        entry.rel_path
                    ));
                }
            }
            let target = join_validated_segments(target_dir, &path_segments[index]);
            let skip = match fs::symlink_metadata(&target) {
                Ok(meta) => {
                    if is_link_or_reparse(&meta) || meta.is_dir() {
                        return Err(format!(
                            "refusing to restore file '{}': destination '{}' is a symlink, reparse point, or directory",
                            entry.rel_path,
                            target.display()
                        ));
                    }
                    if crate::is_cloud_placeholder(&meta) {
                        return Err(format!(
                            "refusing to restore file '{}': destination '{}' is a cloud placeholder; refusing to hydrate or overwrite it",
                            entry.rel_path,
                            target.display()
                        ));
                    }
                    if !meta.is_file() {
                        return Err(format!(
                            "refusing to restore file '{}': destination '{}' is not a regular file",
                            entry.rel_path,
                            target.display()
                        ));
                    }
                    let existing = fs::read(&target).map_err(|error| {
                        format!(
                            "cannot read existing destination '{}': {error}",
                            target.display()
                        )
                    })?;
                    if existing == data && ContentRevision::of_bytes(&existing) == actual_rev {
                        true
                    } else {
                        return Err(format!(
                            "refusing to overwrite existing file '{}' with different content",
                            entry.rel_path
                        ));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => {
                    return Err(format!(
                        "cannot inspect restore target '{}': {error}",
                        target.display()
                    ));
                }
            };
            assembled.push((index, data, skip));
        }
        // Phase two: write into the target directory with checked, symlink-free
        // directory creation and destination verification.
        let mut written = 0usize;
        for (index, data, skip) in &assembled {
            if *skip {
                continue;
            }
            let entry = &point.entries[*index];
            let segments = &path_segments[*index];
            ensure_restore_dir_chain(target_dir, &segments[..segments.len() - 1])?;
            let target = join_validated_segments(target_dir, segments);
            ensure_restore_destination_is_regular(&target, &entry.rel_path)?;
            publish_bytes_no_overwrite(&target, data)
                .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
            written += 1;
        }
        for (index, entry) in point.entries.iter().enumerate() {
            if entry.kind == StoredEntryKind::EmptyDirectory {
                ensure_restore_dir_chain(target_dir, &path_segments[index])?;
                written += 1;
            }
        }
        Ok(written)
    }

    /// Plans, and optionally executes, garbage collection under `policy`.
    ///
    /// Chunks referenced by a retained snapshot (pinned, or complete,
    /// unrevoked and within `max_age_secs`) are always protected. A revoked
    /// complete snapshot is never shielded behind an incomplete snapshot, and
    /// an expired or revoked incomplete snapshot never shields an older
    /// complete restore point. Only an active (neither revoked nor expired)
    /// newer incomplete snapshot retains the single newest unrevoked complete
    /// restore point otherwise being dropped. When `execute_authorized` is
    /// `false` nothing is deleted and `bytes_reclaimed` stays `0`; only the
    /// explicit authorization deletes chunk files, and even then never a chunk
    /// still referenced by a retained snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifests or chunks directory cannot be
    /// read, or an authorized deletion fails.
    pub fn plan_or_run_gc(
        &self,
        now_epoch_secs: u64,
        policy: &RetentionPolicy,
        execute_authorized: bool,
    ) -> Result<GcPlanReport, String> {
        self.plan_or_run_gc_with_protected_snapshots(
            now_epoch_secs,
            policy,
            execute_authorized,
            &BTreeSet::new(),
        )
    }

    /// Run garbage collection while force-retaining the given snapshot IDs.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifests or chunks directory cannot be
    /// read, or an authorized deletion fails.
    pub fn plan_or_run_gc_with_protected_snapshots(
        &self,
        now_epoch_secs: u64,
        policy: &RetentionPolicy,
        execute_authorized: bool,
        protected_snapshot_ids: &BTreeSet<String>,
    ) -> Result<GcPlanReport, String> {
        let mut points = self.load_all_manifests()?;
        points.sort_by_key(|a| a.epoch_secs);

        // A complete restore point is only shielded from expiry during an
        // active backup window: a newer incomplete snapshot that is neither
        // revoked nor expired. Only the single newest unrevoked complete
        // restore point may be retained that way; revoked complete snapshots
        // are never shielded.
        let is_active_incomplete = |point: &RestorePoint| {
            !point.complete
                && !point.revoked
                && now_epoch_secs < point.epoch_secs.saturating_add(policy.max_age_secs)
        };
        let newest_unrevoked_complete = points
            .iter()
            .filter(|point| point.complete && !point.revoked)
            .max_by(|a, b| {
                a.epoch_secs
                    .cmp(&b.epoch_secs)
                    .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
            });
        let newest_complete_is_superseded_by_active_incomplete = newest_unrevoked_complete
            .is_some_and(|complete| {
                let expired =
                    now_epoch_secs >= complete.epoch_secs.saturating_add(policy.max_age_secs);
                !complete.pinned
                    && expired
                    && points.iter().any(|other| {
                        other.epoch_secs > complete.epoch_secs && is_active_incomplete(other)
                    })
            });

        let mut protected: BTreeSet<ContentRevision> = BTreeSet::new();
        let mut retained: Vec<&RestorePoint> = Vec::new();
        let mut kept_incomplete_complete = false;
        for point in &points {
            let expired = now_epoch_secs >= point.epoch_secs.saturating_add(policy.max_age_secs);
            let mut keep = point.pinned
                || (point.complete && !point.revoked && !expired)
                || protected_snapshot_ids.contains(&point.snapshot_id);
            if !keep
                && newest_complete_is_superseded_by_active_incomplete
                && newest_unrevoked_complete.is_some_and(|complete| std::ptr::eq(complete, point))
            {
                keep = true;
                kept_incomplete_complete = true;
            }
            if keep {
                for entry in &point.entries {
                    for rev in &entry.chunk_ids {
                        protected.insert(rev.clone());
                    }
                }
                retained.push(point);
            }
        }
        let refused_reason = kept_incomplete_complete.then(|| {
            "a complete restore point was retained because a newer incomplete snapshot \
             exists; dropping the complete point would lose the newest restorable state"
                .to_string()
        });

        let chunks_dir = self.root.join("chunks");
        let mut reclaimable: Vec<(ContentRevision, u64)> = Vec::new();
        let mut protected_count = 0usize;
        let mut retained_bytes = 0u64;
        for scanned in
            fs::read_dir(&chunks_dir).map_err(|e| format!("cannot read chunks directory: {e}"))?
        {
            let scanned =
                scanned.map_err(|e| format!("cannot read chunks directory entry: {e}"))?;
            let path = scanned.path();
            if !path.is_file() {
                continue;
            }
            let hex = scanned.file_name().to_string_lossy().into_owned();
            if !is_valid_chunk_hex(&hex) {
                // Not a content-addressed chunk file; leave it untouched.
                continue;
            }
            let rev = ContentRevision(format!("blake3:{hex}"));
            let size = scanned
                .metadata()
                .map_err(|e| format!("cannot stat chunk {hex}: {e}"))?
                .len();
            if protected.contains(&rev) {
                protected_count += 1;
                retained_bytes += size;
            } else {
                reclaimable.push((rev, size));
            }
        }

        let mut intact = true;
        for point in &retained {
            let missing = point.entries.iter().any(|entry| {
                entry.chunk_ids.iter().any(|rev| {
                    self.chunk_file_path(rev)
                        .map(|path| !path.exists())
                        .unwrap_or(true)
                })
            });
            if missing {
                intact = false;
                break;
            }
        }

        let quota_alert = policy.quota_bytes > 0 && retained_bytes >= policy.quota_bytes;
        let mut bytes_reclaimed = 0u64;
        if execute_authorized {
            for (rev, size) in &reclaimable {
                let path = self.chunk_file_path(rev)?;
                match fs::remove_file(&path) {
                    Ok(()) => bytes_reclaimed += *size,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("cannot delete chunk {}: {e}", rev.0)),
                }
            }
        }

        Ok(GcPlanReport {
            reclaimable_chunks: reclaimable.iter().map(|(rev, _)| rev.clone()).collect(),
            reclaimable_bytes: reclaimable.iter().map(|(_, size)| *size).sum(),
            protected_chunks: protected_count,
            protected_snapshots_intact: intact,
            quota_alert,
            bytes_reclaimed,
            refused_reason,
        })
    }

    fn validate_snapshot_id(&self, id: &str) -> Result<(), String> {
        if id.is_empty()
            || id == "."
            || id == ".."
            || id.contains('/')
            || id.contains('\\')
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(format!("invalid snapshot identifier '{id}'"));
        }
        Ok(())
    }

    fn chunk_file_path(&self, rev: &ContentRevision) -> Result<PathBuf, String> {
        let hex = rev
            .0
            .strip_prefix("blake3:")
            .ok_or_else(|| format!("invalid chunk identifier: {}", rev.0))?;
        if !is_valid_chunk_hex(hex) {
            return Err(format!("invalid chunk identifier: {}", rev.0));
        }
        Ok(self.root.join("chunks").join(hex))
    }

    fn manifest_path(&self, id: &str) -> Result<PathBuf, String> {
        self.validate_snapshot_id(id)?;
        Ok(self.root.join("manifests").join(format!("{id}.manifest")))
    }

    fn load_manifest(&self, id: &str) -> Result<RestorePoint, String> {
        let path = self.manifest_path(id)?;
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read manifest {}: {e}", path.display()))?;
        let point = decode_restore_point(&raw)
            .map_err(|e| format!("cannot parse manifest {}: {e}", path.display()))?;
        self.verify_manifest_digest(&point)
            .map_err(|e| format!("manifest {} failed integrity check: {e}", path.display()))?;
        Ok(point)
    }

    /// Recompute the canonical digest over the decoded entries and compare it
    /// with the digest recorded in the manifest header. Any mismatch means
    /// the entries were corrupted or tampered with after capture.
    fn verify_manifest_digest(&self, point: &RestorePoint) -> Result<(), String> {
        let actual = self.digest_entries(&point.entries)?;
        if actual != point.manifest_digest {
            return Err(format!(
                "manifest digest mismatch for snapshot '{}': recorded {}, recomputed {} (manifest corrupted or tampered)",
                point.snapshot_id, point.manifest_digest.0, actual.0
            ));
        }
        Ok(())
    }

    fn save_manifest(&self, point: &RestorePoint) -> Result<(), String> {
        let path = self.manifest_path(&point.snapshot_id)?;
        let mode = chunking_mode_for_size(self.chunk_size);
        let raw = encode_restore_point_with_mode(point, Some(&mode));
        write_atomic_bytes(&path, raw.as_bytes())
            .map_err(|e| format!("cannot write manifest {}: {e}", path.display()))?;
        Ok(())
    }

    fn digest_entries(&self, entries: &[SnapshotFileEntry]) -> Result<ContentRevision, String> {
        let mut buf = String::new();
        for e in entries {
            buf.push_str(&encode_entry_line(e));
            buf.push('\n');
        }
        Ok(ContentRevision::of_bytes(buf.as_bytes()))
    }

    fn collect_entries(&self, source_root: &Path) -> Result<Vec<SnapshotFileEntry>, String> {
        let mut out = Vec::new();
        self.collect_children(source_root, "", &mut out)?;
        out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(out)
    }

    fn collect_children(
        &self,
        dir: &Path,
        rel_prefix: &str,
        out: &mut Vec<SnapshotFileEntry>,
    ) -> Result<(), String> {
        let listing = fs::read_dir(dir)
            .map_err(|e| format!("cannot read directory {}: {e}", dir.display()))?;
        for scanned in listing {
            let scanned = scanned.map_err(|e| format!("cannot read entry: {e}"))?;
            let path = scanned.path();
            let name = scanned.file_name().to_string_lossy().into_owned();
            let rel = if rel_prefix.is_empty() {
                name
            } else {
                format!("{rel_prefix}/{name}")
            };
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
            let file_type = meta.file_type();
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt as _;
                if (meta.file_attributes() & 0x400) != 0 && (meta.file_attributes() & 0x10) != 0 {
                    continue;
                }
            }
            if file_type.is_symlink() {
                let target = fs::read_link(&path)
                    .map_err(|e| format!("cannot read symlink {}: {e}", path.display()))?;
                out.push(SnapshotFileEntry {
                    rel_path: rel,
                    kind: StoredEntryKind::SymlinkRef {
                        target_hint: target.to_string_lossy().into_owned(),
                    },
                    byte_len: 0,
                    content_revision: None,
                    chunk_ids: Vec::new(),
                    readonly: false,
                });
            } else if is_link_or_reparse(&meta) {
                continue;
            } else if file_type.is_dir() {
                self.collect_children(&path, &rel, out)?;
                if dir_is_empty(&path) {
                    out.push(SnapshotFileEntry {
                        rel_path: rel,
                        kind: StoredEntryKind::EmptyDirectory,
                        byte_len: 0,
                        content_revision: None,
                        chunk_ids: Vec::new(),
                        readonly: false,
                    });
                }
            } else if file_type.is_file() {
                if crate::is_cloud_placeholder(&meta) {
                    // Never open or read a dehydrated cloud-placeholder stub:
                    // doing so would trigger slow network hydration.
                    continue;
                }
                let bytes = fs::read(&path)
                    .map_err(|e| format!("cannot read file {}: {e}", path.display()))?;
                let chunk_ids = self.store_chunks(&bytes)?;
                out.push(SnapshotFileEntry {
                    rel_path: rel,
                    kind: StoredEntryKind::RegularFile,
                    byte_len: bytes.len() as u64,
                    content_revision: Some(ContentRevision::of_bytes(&bytes)),
                    chunk_ids,
                    readonly: meta.permissions().readonly(),
                });
            }
            // Other file types (fifos, sockets, ...) are skipped.
        }
        Ok(())
    }

    fn store_chunks(&self, data: &[u8]) -> Result<Vec<ContentRevision>, String> {
        let mut ids = Vec::new();
        if data.is_empty() {
            return Ok(ids);
        }
        if self.chunk_size >= FASTCDC_MIN_CHUNK_SIZE {
            let max_size = u32::try_from(self.chunk_size)
                .unwrap_or(16_777_216)
                .clamp(1024, 16_777_216);
            let avg_size = (max_size / 2).clamp(256, max_size);
            let min_size = (avg_size / 2).clamp(64, avg_size);
            for chunk in fastcdc::v2020::FastCDC::new(
                data,
                convert_chunk_bound(min_size)?,
                convert_chunk_bound(avg_size)?,
                convert_chunk_bound(max_size)?,
            ) {
                let offset = chunk_index_to_usize(chunk.offset)?;
                let length = chunk_index_to_usize(chunk.length)?;
                let end = offset
                    .checked_add(length)
                    .ok_or_else(|| "chunk bounds overflow".to_string())?;
                let slice = data
                    .get(offset..end)
                    .ok_or_else(|| "chunk range exceeds source buffer".to_string())?;
                self.store_chunk(slice, &mut ids)?;
            }
        } else {
            for chunk in data.chunks(self.chunk_size) {
                self.store_chunk(chunk, &mut ids)?;
            }
        }
        Ok(ids)
    }

    fn store_chunk(&self, chunk: &[u8], ids: &mut Vec<ContentRevision>) -> Result<(), String> {
        let rev = ContentRevision::of_bytes(chunk);
        let path = self.chunk_file_path(&rev)?;
        if fs::symlink_metadata(&path).is_ok() {
            if !fs::read(&path)
                .ok()
                .is_some_and(|b| ContentRevision::of_bytes(&b) == rev)
            {
                write_atomic_bytes(&path, chunk)
                    .map_err(|e| format!("cannot write chunk {}: {e}", path.display()))?;
            }
        } else {
            match publish_bytes_no_overwrite(&path, chunk) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if !fs::read(&path)
                        .ok()
                        .is_some_and(|b| ContentRevision::of_bytes(&b) == rev)
                    {
                        write_atomic_bytes(&path, chunk)
                            .map_err(|e| format!("cannot write chunk {}: {e}", path.display()))?;
                    }
                }
                Err(e) => return Err(format!("cannot write chunk {}: {e}", path.display())),
            }
        }
        ids.push(rev);
        Ok(())
    }

    fn read_verified_chunk(&self, rev: &ContentRevision) -> Result<Vec<u8>, String> {
        let path = self.chunk_file_path(rev)?;
        let bytes =
            fs::read(&path).map_err(|_| format!("chunk '{}' is missing from the vault", rev.0))?;
        let actual = ContentRevision::of_bytes(&bytes);
        if &actual != rev {
            return Err(format!("chunk '{}' fails content verification", rev.0));
        }
        Ok(bytes)
    }

    fn load_all_manifests(&self) -> Result<Vec<RestorePoint>, String> {
        let manifests_dir = self.root.join("manifests");
        let mut points = Vec::new();
        for scanned in fs::read_dir(&manifests_dir)
            .map_err(|e| format!("cannot read manifests directory: {e}"))?
        {
            let scanned =
                scanned.map_err(|e| format!("cannot read manifests directory entry: {e}"))?;
            let path = scanned.path();
            if path.extension().is_some_and(|ext| ext == "manifest") {
                let raw = fs::read_to_string(&path)
                    .map_err(|e| format!("cannot read manifest {}: {e}", path.display()))?;
                let point: RestorePoint = decode_restore_point(&raw)
                    .map_err(|e| format!("cannot parse manifest {}: {e}", path.display()))?;
                self.verify_manifest_digest(&point).map_err(|e| {
                    format!("manifest {} failed integrity check: {e}", path.display())
                })?;
                points.push(point);
            }
        }
        Ok(points)
    }
}

/// Strict validation for the hex payload of a `blake3:` chunk revision.
///
/// Only non-empty, even-length ASCII hexadecimal strings are accepted; this
/// rejects path separators, `.`/`..`, NUL bytes and any traversal attempt
/// before a chunk identifier is ever joined onto a filesystem path.
fn is_valid_chunk_hex(hex: &str) -> bool {
    !hex.is_empty()
        && hex.len().is_multiple_of(2)
        && hex != "."
        && hex != ".."
        && !hex.contains('/')
        && !hex.contains('\\')
        && !hex.contains('\0')
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Serialized chunking-mode tag recorded in new manifests.
fn chunking_mode_for_size(chunk_size: usize) -> String {
    if chunk_size >= FASTCDC_MIN_CHUNK_SIZE {
        "fastcdc-v2020".to_string()
    } else {
        format!("fixed-{chunk_size}")
    }
}

/// Convert a clamped u32 chunk bound to whatever integer type the FastCDC
/// constructor accepts.
fn convert_chunk_bound<T>(value: u32) -> Result<T, String>
where
    T: TryFrom<u32>,
{
    T::try_from(value).map_err(|_| format!("chunk bound {value} is not representable"))
}

/// Convert a FastCDC chunk offset or length to `usize` for slicing.
fn chunk_index_to_usize<T>(value: T) -> Result<usize, String>
where
    usize: TryFrom<T>,
{
    usize::try_from(value)
        .map_err(|_| "chunk offset or length exceeds addressable memory".to_string())
}

/// Validate a manifest `rel_path` and split it into safe, non-empty segments.
///
/// Rejects empty paths, NUL bytes, backslashes, absolute/rooted paths, `.`/`..`
/// components, empty components (`//`, leading/trailing `/`), Windows drive
/// prefixes (`C:...`), and any non-normal `std::path::Component`.
fn validate_restore_rel_path(rel_path: &str) -> Result<Vec<String>, String> {
    if rel_path.is_empty() {
        return Err("empty relative path".to_string());
    }
    if rel_path.contains('\0') {
        return Err("path contains a NUL byte".to_string());
    }
    if rel_path.contains('\\') {
        return Err("path contains a backslash separator".to_string());
    }
    let mut segments = Vec::new();
    for segment in rel_path.split('/') {
        if segment.is_empty() {
            return Err("path contains an empty component".to_string());
        }
        if segment == "." || segment == ".." {
            return Err(format!("path contains forbidden component '{segment}'"));
        }
        let bytes = segment.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err("path contains a Windows drive prefix".to_string());
        }
        segments.push(segment.to_string());
    }
    for component in Path::new(rel_path).components() {
        match component {
            Component::Normal(_) => {}
            _ => return Err("path contains a non-normal path component".to_string()),
        }
    }
    Ok(segments)
}

/// Validate every entry's `rel_path` up front.
fn validate_restore_paths(entries: &[SnapshotFileEntry]) -> Result<Vec<Vec<String>>, String> {
    let mut all = Vec::with_capacity(entries.len());
    for entry in entries {
        let segments = validate_restore_rel_path(&entry.rel_path)
            .map_err(|e| format!("unsafe restore path '{}': {e}", entry.rel_path))?;
        all.push(segments);
    }
    Ok(all)
}

/// Whether metadata describes a symlink or a Windows reparse point.
fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        // FILE_ATTRIBUTE_REPARSE_POINT
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}

/// Inspect already-existing components of every restore path inside
/// `target_dir` without writing anything. Any existing symlink/reparse point,
/// non-directory ancestor, or incompatible destination type fails the restore
/// before Phase One or Phase Two begin.
fn preflight_existing_restore_paths(
    target_dir: &Path,
    entries: &[SnapshotFileEntry],
    path_segments: &[Vec<String>],
) -> Result<(), String> {
    match fs::symlink_metadata(target_dir) {
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "refusing to restore into '{}': target root is a symlink, reparse point, or not a directory",
                    target_dir.display()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "cannot inspect restore target directory '{}': {error}",
                target_dir.display()
            ));
        }
    }
    for (entry, segments) in entries.iter().zip(path_segments) {
        // SymlinkRef entries are metadata only and are never recreated.
        if matches!(entry.kind, StoredEntryKind::SymlinkRef { .. }) {
            continue;
        }
        let mut current = target_dir.to_path_buf();
        for (index, segment) in segments.iter().enumerate() {
            current.push(segment);
            let is_last = index + 1 == segments.len();
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if is_link_or_reparse(&meta) {
                        return Err(format!(
                            "refusing to restore '{}' through symlink or reparse point '{}'",
                            entry.rel_path,
                            current.display()
                        ));
                    }
                    if !is_last && !meta.is_dir() {
                        return Err(format!(
                            "restore path '{}' has non-directory ancestor '{}'",
                            entry.rel_path,
                            current.display()
                        ));
                    }
                    if is_last {
                        match entry.kind {
                            StoredEntryKind::RegularFile if meta.is_dir() => {
                                return Err(format!(
                                    "cannot restore file '{}': destination '{}' is a directory",
                                    entry.rel_path,
                                    current.display()
                                ));
                            }
                            StoredEntryKind::RegularFile if crate::is_cloud_placeholder(&meta) => {
                                return Err(format!(
                                    "cannot restore file '{}': destination '{}' is a cloud placeholder",
                                    entry.rel_path,
                                    current.display()
                                ));
                            }
                            StoredEntryKind::EmptyDirectory if !meta.is_dir() => {
                                return Err(format!(
                                    "cannot restore directory '{}': destination '{}' is not a directory",
                                    entry.rel_path,
                                    current.display()
                                ));
                            }
                            _ => {}
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Err(error) => {
                    return Err(format!(
                        "cannot inspect restore path '{}': {error}",
                        current.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn create_unique_sibling_temp(parent: &Path) -> io::Result<(PathBuf, fs::File)> {
    let pid = std::process::id();
    for _ in 0..128 {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".diffspan_tmp_{pid}_{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exhausted unique temporary file names",
    ))
}

/// Publish `data` to `dest` without ever overwriting an existing destination.
pub fn publish_bytes_no_overwrite(dest: &Path, data: &[u8]) -> io::Result<()> {
    match fs::symlink_metadata(dest) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination already exists",
            ));
        }
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        Err(_) => {}
    }
    let parent = match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent_meta = fs::symlink_metadata(parent)?;
    if is_link_or_reparse(&parent_meta) || !parent_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "destination parent is not a real directory",
        ));
    }
    let (tmp_path, mut file) = create_unique_sibling_temp(parent)?;
    let write_result = match file.write_all(data) {
        Ok(()) => file.sync_all(),
        Err(error) => Err(error),
    };
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    match fs::hard_link(&tmp_path, dest) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            return Err(error);
        }
        Err(_) => {
            let _ = fs::remove_file(&tmp_path);
            let mut dest_file = OpenOptions::new().write(true).create_new(true).open(dest)?;
            let write_result = match dest_file.write_all(data) {
                Ok(()) => dest_file.sync_all(),
                Err(error) => Err(error),
            };
            drop(dest_file);
            if let Err(error) = write_result {
                let _ = fs::remove_file(dest);
                return Err(error);
            }
        }
    }
    let read_back = fs::read(dest)?;
    if read_back != data || ContentRevision::of_bytes(&read_back) != ContentRevision::of_bytes(data)
    {
        return Err(io::Error::other(
            "read-back verification mismatch after publish",
        ));
    }
    Ok(())
}

fn write_atomic_bytes(dest: &Path, data: &[u8]) -> io::Result<()> {
    let parent = match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let (tmp_path, mut file) = create_unique_sibling_temp(parent)?;
    let write_result = match file.write_all(data) {
        Ok(()) => file.sync_all(),
        Err(error) => Err(error),
    };
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    if let Err(error) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    Ok(())
}

/// Join already-validated normal path segments onto `base`.
fn join_validated_segments(base: &Path, segments: &[String]) -> PathBuf {
    let mut path = base.to_path_buf();
    for segment in segments {
        path.push(segment);
    }
    path
}

/// Ensure `target_dir` and every directory in `segments` exist as real
/// directories, refusing to traverse or create through a symlink/reparse
/// point or to reuse a non-directory.
fn ensure_restore_dir_chain(target_dir: &Path, segments: &[String]) -> Result<(), String> {
    match fs::symlink_metadata(target_dir) {
        Ok(meta) => {
            if is_link_or_reparse(&meta) {
                return Err(format!(
                    "refusing to restore inside symlink or reparse target directory '{}'",
                    target_dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "restore target '{}' is not a directory",
                    target_dir.display()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(target_dir)
                .map_err(|e| format!("cannot create {}: {e}", target_dir.display()))?;
        }
        Err(error) => {
            return Err(format!(
                "cannot inspect restore target '{}': {error}",
                target_dir.display()
            ));
        }
    }
    let mut current = target_dir.to_path_buf();
    for segment in segments {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_link_or_reparse(&meta) || !meta.is_dir() {
                    return Err(format!(
                        "refusing to restore through unsafe directory '{}'",
                        current.display()
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(create_error)
                        if create_error.kind() == std::io::ErrorKind::AlreadyExists =>
                    {
                        let meta = fs::symlink_metadata(&current).map_err(|e| {
                            format!("cannot inspect directory '{}': {e}", current.display())
                        })?;
                        if is_link_or_reparse(&meta) || !meta.is_dir() {
                            return Err(format!(
                                "refusing to restore through unsafe directory '{}'",
                                current.display()
                            ));
                        }
                    }
                    Err(create_error) => {
                        return Err(format!(
                            "cannot create {}: {create_error}",
                            current.display()
                        ));
                    }
                }
            }
            Err(error) => {
                return Err(format!(
                    "cannot inspect directory '{}': {error}",
                    current.display()
                ));
            }
        }
    }
    Ok(())
}

/// Re-check immediately before writing that the destination file itself is not
/// a symlink/reparse point or a directory.
fn ensure_restore_destination_is_regular(target: &Path, rel_path: &str) -> Result<(), String> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if is_link_or_reparse(&meta) {
                return Err(format!(
                    "refusing to write '{}' through symlink or reparse point '{}'",
                    rel_path,
                    target.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "cannot restore file '{}': destination '{}' is a directory",
                    rel_path,
                    target.display()
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "cannot inspect destination '{}': {error}",
            target.display()
        )),
    }
}

fn dir_is_empty(path: &Path) -> bool {
    fs::read_dir(path).is_ok_and(|mut listing| listing.next().is_none())
}

fn hex_str(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn unhex_str(hex: &str) -> Result<String, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd hex length".to_string());
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut idx = 0;
    while idx + 1 < bytes.len() {
        let hi = hex_nibble(bytes[idx])?;
        let lo = hex_nibble(bytes[idx + 1])?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    String::from_utf8(out).map_err(|e| format!("invalid utf-8: {e}"))
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex digit {}", b as char)),
    }
}

fn encode_entry_line(e: &SnapshotFileEntry) -> String {
    let (kind_tag, hint) = match &e.kind {
        StoredEntryKind::RegularFile => ("F", ""),
        StoredEntryKind::EmptyDirectory => ("D", ""),
        StoredEntryKind::SymlinkRef { target_hint } => ("S", target_hint.as_str()),
    };
    let rev = e
        .content_revision
        .as_ref()
        .map(|r| r.0.as_str())
        .unwrap_or("");
    let chunks = e
        .chunk_ids
        .iter()
        .map(|c| c.0.as_str())
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "E|{}|{}|{}|{}|{}|{}|{}",
        hex_str(&e.rel_path),
        kind_tag,
        hex_str(hint),
        e.byte_len,
        hex_str(rev),
        chunks,
        u8::from(e.readonly)
    )
}

/// Serialize a restore point in the legacy 8-field header format without a
/// chunking-mode tag.
#[cfg(test)]
fn encode_restore_point(p: &RestorePoint) -> String {
    encode_restore_point_with_mode(p, None)
}

/// Serialize a restore point, optionally appending a 9th header field with the
/// chunking-mode tag (`fastcdc-v2020` or `fixed-<N>`).
fn encode_restore_point_with_mode(p: &RestorePoint, chunking_mode: Option<&str>) -> String {
    let parent = p.parent_snapshot_id.as_deref().unwrap_or("");
    let mut out = format!(
        "H|{}|{}|{}|{}|{}|{}|{}",
        hex_str(&p.snapshot_id),
        p.epoch_secs,
        hex_str(parent),
        hex_str(&p.manifest_digest.0),
        u8::from(p.complete),
        u8::from(p.pinned),
        u8::from(p.revoked),
    );
    if let Some(mode) = chunking_mode {
        out.push('|');
        out.push_str(mode);
    }
    out.push('\n');
    for e in &p.entries {
        out.push_str(&encode_entry_line(e));
        out.push('\n');
    }
    out
}

fn decode_restore_point(raw: &str) -> Result<RestorePoint, String> {
    decode_restore_point_with_mode(raw).map(|(point, _)| point)
}

/// Decode a restore point plus its recorded chunking mode. Legacy 8-field
/// headers without a mode tag decode as `"legacy-fixed-4096"`.
fn decode_restore_point_with_mode(raw: &str) -> Result<(RestorePoint, String), String> {
    let mut lines = raw.lines().filter(|l| !l.is_empty());
    let header = lines.next().ok_or_else(|| "missing header".to_string())?;
    let h: Vec<&str> = header.split('|').collect();
    if !matches!(h.len(), 8 | 9) || h[0] != "H" {
        return Err("invalid manifest header".to_string());
    }
    let chunking_mode = match h.get(8) {
        Some(mode) if !mode.is_empty() => (*mode).to_string(),
        _ => "legacy-fixed-4096".to_string(),
    };
    let snapshot_id = unhex_str(h[1])?;
    let epoch_secs = h[2]
        .parse::<u64>()
        .map_err(|e| format!("bad epoch_secs: {e}"))?;
    let parent_raw = unhex_str(h[3])?;
    let parent_snapshot_id = (!parent_raw.is_empty()).then_some(parent_raw);
    let manifest_digest = ContentRevision(unhex_str(h[4])?);
    let complete = h[5] == "1";
    let pinned = h[6] == "1";
    let revoked = h[7] == "1";

    let mut entries = Vec::new();
    for line in lines {
        let p: Vec<&str> = line.split('|').collect();
        if p.len() != 8 || p[0] != "E" {
            return Err("invalid entry line".to_string());
        }
        let rel_path = unhex_str(p[1])?;
        let hint = unhex_str(p[3])?;
        let kind = match p[2] {
            "F" => StoredEntryKind::RegularFile,
            "D" => StoredEntryKind::EmptyDirectory,
            "S" => StoredEntryKind::SymlinkRef { target_hint: hint },
            other => return Err(format!("unknown kind {other}")),
        };
        let byte_len = p[4]
            .parse::<u64>()
            .map_err(|e| format!("bad byte_len: {e}"))?;
        let rev_str = unhex_str(p[5])?;
        let content_revision = (!rev_str.is_empty()).then_some(ContentRevision(rev_str));
        let chunk_ids = if p[6].is_empty() {
            Vec::new()
        } else {
            p[6].split(',')
                .map(|c| ContentRevision(c.to_string()))
                .collect()
        };
        let readonly = p[7] == "1";
        entries.push(SnapshotFileEntry {
            rel_path,
            kind,
            byte_len,
            content_revision,
            chunk_ids,
            readonly,
        });
    }

    Ok((
        RestorePoint {
            snapshot_id,
            epoch_secs,
            parent_snapshot_id,
            entries,
            manifest_digest,
            complete,
            pinned,
            revoked,
        },
        chunking_mode,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "diffspan_history_unit_{label}_{}_{}_{}",
            std::process::id(),
            seq,
            nanos
        ));
        fs::create_dir_all(&root).expect("create temp root");
        root
    }

    fn manifest_file(vault_root: &Path, id: &str) -> PathBuf {
        vault_root.join("manifests").join(format!("{id}.manifest"))
    }

    fn overwrite_manifest(vault_root: &Path, id: &str, point: &RestorePoint) {
        fs::write(
            manifest_file(vault_root, id),
            encode_restore_point(point).as_bytes(),
        )
        .expect("write manifest");
    }

    #[test]
    fn manifest_digest_and_restore_path_validation_fail_closed() {
        let base = temp_root("tamper");
        let source = base.join("source");
        let vault_root = base.join("vault");
        let target = base.join("target");
        fs::create_dir_all(source.join("dir")).expect("create source dir");
        fs::write(source.join("dir/a.txt"), b"hello world").expect("write source file");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");
        let original = vault
            .create_full_snapshot("snap", 100, &source, true)
            .expect("snapshot");
        let manifest = manifest_file(&vault_root, "snap");
        let original_text = fs::read_to_string(&manifest).expect("read manifest");
        assert!(!original.entries.is_empty());

        // 1. Changed rel_path with the ORIGINAL manifest_digest fails digest
        // verification immediately.
        let mut tampered = original.clone();
        tampered.entries[0].rel_path = "../escaped.txt".to_string();
        overwrite_manifest(&vault_root, "snap", &tampered);
        let err = vault
            .load_manifest("snap")
            .expect_err("digest mismatch must fail");
        assert!(err.contains("digest"), "expected digest error: {err}");
        assert!(vault.is_restorable("snap").is_err());
        assert!(vault.restore_snapshot_to("snap", &target).is_err());
        assert!(!base.join("escaped.txt").exists());
        fs::write(&manifest, &original_text).expect("restore manifest");

        // 2. Tampered byte_len and chunk list fail digest verification too.
        let mut tampered_len = original.clone();
        tampered_len.entries[0].byte_len += 1;
        overwrite_manifest(&vault_root, "snap", &tampered_len);
        assert!(vault.load_manifest("snap").is_err());
        assert!(vault.is_restorable("snap").is_err());
        assert!(vault.restore_snapshot_to("snap", &target).is_err());
        fs::write(&manifest, &original_text).expect("restore manifest");

        let mut tampered_chunks = original.clone();
        tampered_chunks.entries[0].chunk_ids.clear();
        overwrite_manifest(&vault_root, "snap", &tampered_chunks);
        assert!(vault.load_manifest("snap").is_err());
        assert!(vault.is_restorable("snap").is_err());
        assert!(vault.restore_snapshot_to("snap", &target).is_err());
        fs::write(&manifest, &original_text).expect("restore manifest");

        // 3. Malicious manifest with a recomputed VALID digest containing
        // traversal/absolute/drive-prefix paths passes load but is rejected by
        // restore before creating anything.
        for evil in [
            "../escaped.txt",
            "a/../../outside.txt",
            "C:evil.txt",
            "/abs.txt",
            "sub/evil\\name.txt",
            "dir/./evil.txt",
            "dir//evil.txt",
            "evil\u{0}.txt",
            "",
        ] {
            let mut malicious = original.clone();
            malicious.entries[0].rel_path = evil.to_string();
            malicious.manifest_digest = vault
                .digest_entries(&malicious.entries)
                .expect("recompute digest");
            overwrite_manifest(&vault_root, "snap", &malicious);
            assert!(
                vault.load_manifest("snap").is_ok(),
                "valid digest must load for {evil:?}"
            );
            let err = vault
                .restore_snapshot_to("snap", &target)
                .expect_err("malicious path must be rejected");
            assert!(
                err.contains("unsafe restore path"),
                "unexpected error for {evil:?}: {err}"
            );
            assert!(!base.join("escaped.txt").exists());
            assert!(!base.join("outside.txt").exists());
            assert!(
                !target.exists(),
                "rejected manifest must not create the target directory"
            );
        }
        fs::write(&manifest, &original_text).expect("restore manifest");

        // 4. The restored original manifest still restores exactly.
        let written = vault
            .restore_snapshot_to("snap", &target)
            .expect("restore original");
        assert_eq!(written, 1);
        assert_eq!(
            fs::read(target.join("dir/a.txt")).expect("read restored"),
            b"hello world"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn restore_handles_utf8_empty_dirs_and_skips_symlink_refs() {
        let base = temp_root("utf8");
        let source = base.join("source");
        let vault_root = base.join("vault");
        let target = base.join("target");
        fs::create_dir_all(source.join("文档")).expect("create utf8 dir");
        fs::write(source.join("文档/测试 文件.txt"), b"utf8-content").expect("write utf8 file");
        fs::create_dir_all(source.join("空目录")).expect("create empty dir");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");
        let mut point = vault
            .create_full_snapshot("snap", 10, &source, true)
            .expect("snapshot");
        point.entries.push(SnapshotFileEntry {
            rel_path: "文档/链接".to_string(),
            kind: StoredEntryKind::SymlinkRef {
                target_hint: "测试 文件.txt".to_string(),
            },
            byte_len: 0,
            content_revision: None,
            chunk_ids: Vec::new(),
            readonly: false,
        });
        point.entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        point.manifest_digest = vault.digest_entries(&point.entries).expect("digest");
        overwrite_manifest(&vault_root, "snap", &point);

        let written = vault
            .restore_snapshot_to("snap", &target)
            .expect("restore utf8 snapshot");
        assert_eq!(written, 2, "one file + one empty dir; symlink ref skipped");
        assert_eq!(
            fs::read(target.join("文档/测试 文件.txt")).expect("read utf8 file"),
            b"utf8-content"
        );
        assert!(target.join("空目录").is_dir());
        assert!(fs::symlink_metadata(target.join("文档/链接")).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_symlink_escape_inside_target() {
        use std::os::unix::fs::symlink;

        let base = temp_root("symlink");
        let source = base.join("source");
        let vault_root = base.join("vault");
        let outside = base.join("outside");
        let target = base.join("target");
        fs::create_dir_all(source.join("sub")).expect("create source sub");
        fs::write(source.join("sub/escape.txt"), b"ATTACK").expect("write source file");
        fs::create_dir_all(&outside).expect("create outside");
        fs::write(outside.join("escape.txt"), b"ORIGINAL-OUTSIDE").expect("write outside file");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");
        vault
            .create_full_snapshot("snap", 10, &source, true)
            .expect("snapshot");

        // Case 1: an intermediate directory inside target is a symlink.
        fs::create_dir_all(&target).expect("create target");
        symlink(&outside, target.join("sub")).expect("create dir symlink");
        let err = vault
            .restore_snapshot_to("snap", &target)
            .expect_err("symlink ancestor must be refused");
        assert!(
            err.contains("symlink") || err.contains("unsafe"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read(outside.join("escape.txt")).expect("read outside"),
            b"ORIGINAL-OUTSIDE"
        );
        fs::remove_file(target.join("sub")).expect("remove dir symlink");

        // Case 2: the destination file itself is a symlink to an outside file.
        fs::create_dir_all(target.join("sub")).expect("create real target sub");
        let payload = outside.join("payload.txt");
        fs::write(&payload, b"ORIGINAL-PAYLOAD").expect("write payload");
        symlink(&payload, target.join("sub/escape.txt")).expect("create file symlink");
        let err = vault
            .restore_snapshot_to("snap", &target)
            .expect_err("symlink destination must be refused");
        assert!(
            err.contains("symlink") || err.contains("unsafe"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read(&payload).expect("read payload"),
            b"ORIGINAL-PAYLOAD"
        );
        fs::remove_file(target.join("sub/escape.txt")).ok();
        let _ = fs::remove_dir_all(&base);
    }

    fn retention_policy(max_age_secs: u64) -> RetentionPolicy {
        RetentionPolicy {
            max_age_secs,
            quota_bytes: 0,
            dry_run_authorized: true,
        }
    }

    fn pseudorandom_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state = seed;
        while out.len() < len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            out.push((state >> 33) as u8);
        }
        out
    }

    #[test]
    fn chunk_file_path_and_read_verified_chunk_reject_unsafe_identifiers() {
        let base = temp_root("chunk-id");
        let vault_root = base.join("vault");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");

        // Sentinels that a `blake3:../secret` or `blake3:a/b` traversal would
        // reach if the chunk identifier were joined without validation.
        let parent_sentinel = vault_root.join("secret");
        fs::write(&parent_sentinel, b"TOP-SECRET").expect("write sentinel");
        let nested_sentinel = vault_root.join("chunks").join("a").join("b");
        fs::create_dir_all(nested_sentinel.parent().expect("nested parent"))
            .expect("create nested chunk dir");
        fs::write(&nested_sentinel, b"NESTED-SECRET").expect("write nested sentinel");

        for bad in [
            "blake3:../secret",
            "blake3:a/b",
            "blake3:a\\b",
            "blake3:..",
            "blake3:.",
            "blake3:",
            "blake3:zzzz",
            "blake3:abc",
            "blake3:a\0b",
            "sha256:abcd",
        ] {
            let rev = ContentRevision(bad.to_string());
            let path_result = vault.chunk_file_path(&rev);
            assert!(path_result.is_err(), "chunk_file_path must reject {bad:?}");
            let err = path_result.expect_err("checked error");
            assert!(
                err.contains("invalid chunk identifier"),
                "unexpected chunk_file_path error for {bad:?}: {err}"
            );
            let read_result = vault.read_verified_chunk(&rev);
            assert!(
                read_result.is_err(),
                "read_verified_chunk must reject {bad:?}"
            );
            let err = read_result.expect_err("checked error");
            assert!(
                err.contains("invalid chunk identifier"),
                "unexpected read_verified_chunk error for {bad:?}: {err}"
            );
        }

        // Traversal targets were never read or modified.
        assert_eq!(
            fs::read(&parent_sentinel).expect("read parent sentinel"),
            b"TOP-SECRET"
        );
        assert_eq!(
            fs::read(&nested_sentinel).expect("read nested sentinel"),
            b"NESTED-SECRET"
        );

        // A well-formed revision still maps inside root/chunks.
        let good = ContentRevision::of_bytes(b"hello");
        let expected = vault_root
            .join("chunks")
            .join(good.0.strip_prefix("blake3:").expect("blake3 prefix"));
        assert_eq!(
            vault.chunk_file_path(&good).expect("valid chunk path"),
            expected
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn gc_reclaims_expired_complete_snapshot_behind_expired_or_revoked_incomplete() {
        // Case 1: the newer incomplete snapshot is itself expired.
        let base = temp_root("gc-expired-incomplete");
        let source = base.join("source");
        let vault_root = base.join("vault");
        fs::create_dir_all(&source).expect("create source");
        fs::write(source.join("state.bin"), b"AAAA").expect("write state");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");
        let complete = vault
            .create_full_snapshot("complete-old", 100, &source, true)
            .expect("complete snapshot");
        let complete_chunk = complete.entries[0].chunk_ids[0].clone();
        fs::write(source.join("state.bin"), b"BBBB").expect("write newer state");
        vault
            .create_full_snapshot("incomplete-expired", 200, &source, false)
            .expect("incomplete snapshot");
        let plan = vault
            .plan_or_run_gc(1_000, &retention_policy(100), true)
            .expect("gc with expired incomplete snapshot");
        assert!(
            plan.reclaimable_chunks.contains(&complete_chunk),
            "expired complete chunk must be reclaimable behind an expired incomplete snapshot"
        );
        assert!(plan.refused_reason.is_none());
        assert!(!vault
            .chunk_file_path(&complete_chunk)
            .expect("complete chunk path")
            .exists());
        let _ = fs::remove_dir_all(&base);

        // Case 2: the newer incomplete snapshot is still in its age window but
        // has been revoked.
        let base = temp_root("gc-revoked-incomplete");
        let source = base.join("source");
        let vault_root = base.join("vault");
        fs::create_dir_all(&source).expect("create source");
        fs::write(source.join("state.bin"), b"CCCC").expect("write state");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");
        let complete = vault
            .create_full_snapshot("complete-old", 100, &source, true)
            .expect("complete snapshot");
        let complete_chunk = complete.entries[0].chunk_ids[0].clone();
        fs::write(source.join("state.bin"), b"DDDD").expect("write newer state");
        vault
            .create_full_snapshot("incomplete-revoked", 200, &source, false)
            .expect("incomplete snapshot");
        vault
            .revoke_snapshot("incomplete-revoked")
            .expect("revoke incomplete snapshot");
        let plan = vault
            .plan_or_run_gc(250, &retention_policy(100), true)
            .expect("gc with revoked incomplete snapshot");
        assert!(
            plan.reclaimable_chunks.contains(&complete_chunk),
            "revoked incomplete snapshot must not protect an expired complete snapshot"
        );
        assert!(plan.refused_reason.is_none());
        assert!(!vault
            .chunk_file_path(&complete_chunk)
            .expect("complete chunk path")
            .exists());
        let _ = fs::remove_dir_all(&base);

        // Case 3: the complete snapshot itself was explicitly revoked and must
        // never be shielded behind an active incomplete snapshot.
        let base = temp_root("gc-revoked-complete");
        let source = base.join("source");
        let vault_root = base.join("vault");
        fs::create_dir_all(&source).expect("create source");
        fs::write(source.join("state.bin"), b"EEEE").expect("write state");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");
        let complete = vault
            .create_full_snapshot("complete-revoked", 100, &source, true)
            .expect("complete snapshot");
        let complete_chunk = complete.entries[0].chunk_ids[0].clone();
        vault
            .revoke_snapshot("complete-revoked")
            .expect("revoke complete snapshot");
        fs::write(source.join("state.bin"), b"FFFF").expect("write newer state");
        vault
            .create_full_snapshot("incomplete-active", 200, &source, false)
            .expect("incomplete snapshot");
        let plan = vault
            .plan_or_run_gc(250, &retention_policy(100), true)
            .expect("gc with revoked complete snapshot");
        assert!(
            plan.reclaimable_chunks.contains(&complete_chunk),
            "revoked complete snapshot must never be pinned behind an incomplete snapshot"
        );
        assert!(plan.refused_reason.is_none());
        assert!(!vault
            .chunk_file_path(&complete_chunk)
            .expect("complete chunk path")
            .exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn gc_retains_only_newest_complete_restore_point_during_active_backup_window() {
        let base = temp_root("gc-active-window");
        let source = base.join("source");
        let vault_root = base.join("vault");
        fs::create_dir_all(&source).expect("create source");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");

        fs::write(source.join("state.bin"), b"ONE1").expect("write one");
        let oldest = vault
            .create_full_snapshot("complete-oldest", 100, &source, true)
            .expect("oldest snapshot");
        fs::write(source.join("state.bin"), b"TWO2").expect("write two");
        let newest = vault
            .create_full_snapshot("complete-newest", 150, &source, true)
            .expect("newest snapshot");
        fs::write(source.join("state.bin"), b"NEW3").expect("write new");
        vault
            .create_full_snapshot("incomplete-active", 200, &source, false)
            .expect("active incomplete snapshot");

        let oldest_chunk = oldest.entries[0].chunk_ids[0].clone();
        let newest_chunk = newest.entries[0].chunk_ids[0].clone();

        // now=250 with max_age=100: complete points at 100 and 150 are expired;
        // the incomplete snapshot at 200 stays active until 300.
        let first = vault
            .plan_or_run_gc(250, &retention_policy(100), true)
            .expect("gc with active incomplete snapshot");
        assert!(
            first.reclaimable_chunks.contains(&oldest_chunk),
            "only the newest complete point may be retained"
        );
        assert!(
            !first.reclaimable_chunks.contains(&newest_chunk),
            "newest complete point must be protected"
        );
        assert!(first.refused_reason.is_some());
        assert!(first.protected_snapshots_intact);
        assert!(vault
            .chunk_file_path(&newest_chunk)
            .expect("newest chunk path")
            .exists());
        assert!(!vault
            .chunk_file_path(&oldest_chunk)
            .expect("oldest chunk path")
            .exists());

        // Revoking the incomplete snapshot ends the backup window; the
        // expired complete point becomes reclaimable.
        vault
            .revoke_snapshot("incomplete-active")
            .expect("revoke incomplete snapshot");
        let second = vault
            .plan_or_run_gc(250, &retention_policy(100), true)
            .expect("gc after revoke");
        assert!(
            second.reclaimable_chunks.contains(&newest_chunk),
            "revoked incomplete snapshot must not keep protecting complete points"
        );
        assert!(second.refused_reason.is_none());
        assert!(!vault
            .chunk_file_path(&newest_chunk)
            .expect("newest chunk path")
            .exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn b13_protected_snapshot_ids_survive_expiry_while_revoked_orphans_reclaim_bytes() {
        let vault_root = temp_root("b13_protected_vault");
        let vault =
            HistoryVault::open(&vault_root, CHUNK_SIZE_DEFAULT).expect("open history vault");

        let sole_src = temp_root("b13_protected_sole_src");
        let sole_payload: &[u8] = b"sole-anchor-must-survive-payload-1234567890";
        fs::write(sole_src.join("sole-anchor.bin"), sole_payload).expect("write sole payload");

        let old_src = temp_root("b13_protected_old_src");
        let old_payload: Vec<u8> = vec![0x5Au8; 16 * 1024];
        fs::write(old_src.join("old-orphan.bin"), &old_payload).expect("write old payload");

        vault
            .create_full_snapshot("sole-protected", 100, &sole_src, true)
            .expect("create sole-protected snapshot");
        vault
            .create_full_snapshot("old-revoked", 110, &old_src, true)
            .expect("create old-revoked snapshot");
        vault
            .revoke_snapshot("old-revoked")
            .expect("revoke old-revoked snapshot");

        let manifests = vault.load_all_manifests().expect("load manifests");
        let chunks_for = |snapshot_id: &str| {
            manifests
                .iter()
                .find(|point| point.snapshot_id == snapshot_id)
                .expect("snapshot manifest")
                .entries
                .iter()
                .flat_map(|entry| entry.chunk_ids.iter().cloned())
                .collect::<Vec<_>>()
        };
        let sole_chunks = chunks_for("sole-protected");
        let old_chunks = chunks_for("old-revoked");
        assert!(!sole_chunks.is_empty());
        assert!(!old_chunks.is_empty());

        let report = vault
            .plan_or_run_gc_with_protected_snapshots(
                10_000,
                &RetentionPolicy {
                    max_age_secs: 0,
                    quota_bytes: 0,
                    dry_run_authorized: true,
                },
                true,
                &BTreeSet::from(["sole-protected".to_string()]),
            )
            .expect("gc with protected snapshot");

        assert!(report.bytes_reclaimed > 0);
        assert!(report.protected_snapshots_intact);
        for chunk in &sole_chunks {
            let path = vault.chunk_file_path(chunk).expect("sole chunk path");
            assert!(path.exists(), "protected chunk must remain on disk");
            assert!(
                !report.reclaimable_chunks.contains(chunk),
                "protected chunk must not be marked reclaimable"
            );
        }
        for chunk in &old_chunks {
            let path = vault.chunk_file_path(chunk).expect("old chunk path");
            assert!(!path.exists(), "revoked orphan chunk must be deleted");
            assert!(
                report.reclaimable_chunks.contains(chunk),
                "revoked orphan chunk must be marked reclaimable"
            );
        }

        drop(vault);
        let _ = fs::remove_dir_all(&vault_root);
        let _ = fs::remove_dir_all(&sole_src);
        let _ = fs::remove_dir_all(&old_src);
    }

    #[test]
    fn fastcdc_shift_resilient_chunking_round_trips() {
        let base = temp_root("fastcdc");
        let source = base.join("source");
        let vault_root = base.join("vault");
        let target = base.join("target");
        fs::create_dir_all(&source).expect("create source");

        let original = pseudorandom_bytes(64 * 1024, 0x9E37_79B9_7F4A_7C15);
        fs::write(source.join("blob.bin"), &original).expect("write original");
        let vault = HistoryVault::open(&vault_root, CHUNK_SIZE_DEFAULT).expect("open vault");
        let first = vault
            .create_full_snapshot("base", 100, &source, true)
            .expect("base snapshot");
        let original_chunks = first.entries[0].chunk_ids.clone();
        assert!(
            original_chunks.len() >= 4,
            "64 KiB must span multiple chunks"
        );

        let raw = fs::read_to_string(manifest_file(&vault_root, "base")).expect("read manifest");
        let header = raw.lines().next().expect("manifest header");
        assert!(
            header.ends_with("|fastcdc-v2020"),
            "unexpected manifest header: {header}"
        );

        // Insert one byte at offset 0; content-defined boundaries should
        // resynchronise so most original chunks reappear verbatim.
        let mut shifted = vec![0xA5u8];
        shifted.extend_from_slice(&original);
        fs::write(source.join("blob.bin"), &shifted).expect("write shifted");
        let second = vault
            .create_full_snapshot("shifted", 200, &source, true)
            .expect("shifted snapshot");
        let shifted_chunks = second.entries[0].chunk_ids.clone();
        let retained = original_chunks
            .iter()
            .filter(|rev| shifted_chunks.contains(rev))
            .count();
        assert!(
            retained * 2 >= original_chunks.len(),
            "inserting one byte kept only {retained}/{} chunks",
            original_chunks.len()
        );

        let written = vault
            .restore_snapshot_to("shifted", &target)
            .expect("restore shifted snapshot");
        assert_eq!(written, 1);
        assert_eq!(
            fs::read(target.join("blob.bin")).expect("read restored"),
            shifted
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn legacy_eight_field_manifest_decodes_with_default_chunking_mode() {
        let base = temp_root("legacy");
        let source = base.join("source");
        let vault_root = base.join("vault");
        let target = base.join("target");
        fs::create_dir_all(&source).expect("create source");
        fs::write(source.join("note.txt"), b"legacy payload").expect("write file");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");
        let point = vault
            .create_full_snapshot("legacy", 42, &source, true)
            .expect("snapshot");

        // The freshly saved manifest carries an explicit mode tag.
        let fresh =
            fs::read_to_string(manifest_file(&vault_root, "legacy")).expect("read fresh manifest");
        let fresh_header = fresh.lines().next().expect("fresh header");
        assert_eq!(fresh_header.split('|').count(), 9);
        assert!(
            fresh_header.ends_with("|fixed-4"),
            "unexpected header: {fresh_header}"
        );

        // Rewrite it as a legacy 8-field header with no mode tag.
        let legacy = encode_restore_point(&point);
        let legacy_header = legacy.lines().next().expect("legacy header");
        assert_eq!(legacy_header.split('|').count(), 8);
        fs::write(manifest_file(&vault_root, "legacy"), legacy.as_bytes())
            .expect("write legacy manifest");

        let (decoded, mode) =
            decode_restore_point_with_mode(&legacy).expect("decode legacy manifest");
        assert_eq!(decoded, point);
        assert_eq!(mode, "legacy-fixed-4096");

        let loaded = vault.load_manifest("legacy").expect("load legacy manifest");
        assert_eq!(loaded, point);
        assert!(vault.is_restorable("legacy").expect("restorable check"));

        let written = vault
            .restore_snapshot_to("legacy", &target)
            .expect("restore legacy snapshot");
        assert_eq!(written, 1);
        assert_eq!(
            fs::read(target.join("note.txt")).expect("read restored"),
            b"legacy payload"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn streaming_ingest_and_restore_roundtrips_multi_mb_file() {
        let base = temp_root("stream-multi-mb");
        let source = base.join("source");
        let vault_root = base.join("vault");
        let restored_path = base.join("restored.bin");
        fs::create_dir_all(&source).expect("create source dir");

        let len = 2_200_000usize;
        let original: Vec<u8> = (0..len)
            .map(|index| ((index * 37 + 11) % 251 + 1) as u8)
            .collect();
        let source_path = source.join("payload.bin");
        fs::write(&source_path, &original).expect("write source payload");

        let vault = HistoryVault::open(&vault_root, CHUNK_SIZE_DEFAULT).expect("open vault");
        let entry = vault
            .ingest_regular_file_streaming("big/payload.bin", &source_path, false)
            .expect("streaming ingest");
        assert_eq!(entry.kind, StoredEntryKind::RegularFile);
        assert_eq!(entry.rel_path, "big/payload.bin");
        assert_eq!(entry.byte_len, len as u64);
        assert_eq!(
            entry.content_revision,
            Some(ContentRevision::of_bytes(&original))
        );
        assert!(
            entry.chunk_ids.len() >= 3,
            "2.2 MiB must span multiple 1 MiB read buffers and chunks"
        );

        let point = vault
            .save_entries_snapshot("streamed", 123, vec![entry.clone()], true)
            .expect("save entries snapshot");
        assert!(point.complete);
        assert_eq!(point.entries.len(), 1);
        assert_eq!(
            vault
                .load_restore_point("streamed")
                .expect("load restore point"),
            point
        );
        assert!(vault.is_restorable("streamed").expect("restorable check"));

        let mut restored_file = fs::File::create(&restored_path).expect("create restored file");
        let verified = vault
            .stream_entry_chunks_to_writer(&point.entries[0], &mut restored_file)
            .expect("stream chunks to writer");
        drop(restored_file);
        assert_eq!(Some(verified), entry.content_revision);
        let restored = fs::read(&restored_path).expect("read restored payload");
        assert_eq!(restored.len(), original.len());
        assert_eq!(restored, original);

        // Streaming a corrupted chunk must fail closed.
        let first_chunk = vault
            .chunk_file_path(&entry.chunk_ids[0])
            .expect("first chunk path");
        fs::write(&first_chunk, b"corrupted chunk bytes").expect("corrupt chunk");
        let mut sink = Vec::new();
        let err = vault
            .stream_entry_chunks_to_writer(&point.entries[0], &mut sink)
            .expect_err("corrupted chunk must fail verification");
        assert!(
            err.contains("verification") || err.contains("missing"),
            "unexpected error: {err}"
        );

        // Zero-byte files follow collect_children semantics.
        let empty_path = source.join("empty.bin");
        fs::write(&empty_path, b"").expect("write empty file");
        let empty_entry = vault
            .ingest_regular_file_streaming("empty.bin", &empty_path, false)
            .expect("ingest empty file");
        assert_eq!(empty_entry.byte_len, 0);
        assert!(empty_entry.chunk_ids.is_empty());
        assert_eq!(
            empty_entry.content_revision,
            Some(ContentRevision::of_bytes(&[]))
        );
        let mut empty_sink = Vec::new();
        let empty_rev = vault
            .stream_entry_chunks_to_writer(&empty_entry, &mut empty_sink)
            .expect("stream empty file");
        assert_eq!(Some(empty_rev), empty_entry.content_revision);
        assert!(empty_sink.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn store_bytes_snapshot_single_captures_and_verifies() {
        let base = temp_root("single-bytes");
        let vault_root = base.join("vault");
        let target = base.join("target");
        let vault = HistoryVault::open(&vault_root, CHUNK_SIZE_DEFAULT).expect("open vault");

        let data: Vec<u8> = (0..32 * 1024u32)
            .map(|index| (index % 251 + 1) as u8)
            .collect();
        let point = vault
            .store_bytes_snapshot_single("single", 55, "notes/a.txt", &data, true)
            .expect("store bytes snapshot");
        assert!(point.complete);
        assert_eq!(point.entries.len(), 1);
        let entry = &point.entries[0];
        assert_eq!(entry.rel_path, "notes/a.txt");
        assert_eq!(entry.kind, StoredEntryKind::RegularFile);
        assert_eq!(entry.byte_len, data.len() as u64);
        assert!(entry.readonly);
        assert_eq!(
            entry.content_revision,
            Some(ContentRevision::of_bytes(&data))
        );
        assert!(!entry.chunk_ids.is_empty());

        assert!(vault.is_restorable("single").expect("restorable check"));
        let written = vault
            .restore_snapshot_to("single", &target)
            .expect("restore single snapshot");
        assert_eq!(written, 1);
        assert_eq!(
            fs::read(target.join("notes/a.txt")).expect("read restored file"),
            data
        );

        // Unsafe relative paths and snapshot identifiers are rejected.
        assert!(vault
            .store_bytes_snapshot_single("bad-path", 55, "../escape.txt", b"x", false)
            .is_err());
        assert!(vault
            .store_bytes_snapshot_single("bad/id", 55, "ok.txt", b"x", false)
            .is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn publish_bytes_no_overwrite_refuses_existing_file_and_directory() {
        let base = temp_root("publish");
        let dest = base.join("payload.bin");
        publish_bytes_no_overwrite(&dest, b"hello").expect("publish new file");
        assert_eq!(fs::read(&dest).expect("read payload"), b"hello".to_vec());

        let mut leftover = 0usize;
        for entry in fs::read_dir(&base).expect("read base") {
            let entry = entry.expect("base entry");
            if entry
                .file_name()
                .to_string_lossy()
                .contains(".diffspan_tmp_")
            {
                leftover += 1;
            }
        }
        assert_eq!(leftover, 0);

        let err = publish_bytes_no_overwrite(&dest, b"changed").expect_err("refuse existing file");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(&dest).expect("read payload after refusal"),
            b"hello".to_vec()
        );

        let existing_dir = base.join("existing_dir");
        fs::create_dir_all(&existing_dir).expect("create existing dir");
        let err = publish_bytes_no_overwrite(&existing_dir, b"x").expect_err("refuse existing dir");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(existing_dir.is_dir());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn restore_snapshot_to_detects_whole_file_revision_tamper_and_refuses_overwrite() {
        let base = temp_root("restore_tamper");
        let source = base.join("source");
        let vault_root = base.join("vault");
        let target = base.join("target");
        fs::create_dir_all(&source).expect("create source");
        fs::write(source.join("a.txt"), b"alpha").expect("write a");
        fs::write(source.join("b.txt"), b"beta").expect("write b");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");
        vault
            .create_full_snapshot("snap", 100, &source, true)
            .expect("snapshot");
        let original_text =
            fs::read_to_string(manifest_file(&vault_root, "snap")).expect("read manifest");

        // (a) Whole-file content revision that disagrees with the stored chunks.
        let mut tampered = decode_restore_point(&original_text).expect("decode manifest");
        tampered.entries[0].content_revision = Some(ContentRevision::of_bytes(b"wrong"));
        tampered.manifest_digest = vault
            .digest_entries(&tampered.entries)
            .expect("recompute digest");
        overwrite_manifest(&vault_root, "snap", &tampered);
        assert!(vault.restore_snapshot_to("snap", &target).is_err());
        assert!(!target.exists());

        // (b) Truncated byte_len with a valid recomputed manifest digest.
        let mut tampered = decode_restore_point(&original_text).expect("decode manifest");
        tampered.entries[0].byte_len = tampered.entries[0].byte_len.saturating_sub(1);
        tampered.manifest_digest = vault
            .digest_entries(&tampered.entries)
            .expect("recompute digest");
        overwrite_manifest(&vault_root, "snap", &tampered);
        assert!(vault.restore_snapshot_to("snap", &target).is_err());
        assert!(!target.exists());

        // (c) Missing chunk payload.
        let original = decode_restore_point(&original_text).expect("decode manifest");
        overwrite_manifest(&vault_root, "snap", &original);
        let chunk_path = fs::read_dir(vault_root.join("chunks"))
            .expect("read chunks")
            .map(|entry| entry.expect("chunk entry").path())
            .next()
            .expect("at least one chunk");
        let chunk_bytes = fs::read(&chunk_path).expect("read chunk");
        fs::remove_file(&chunk_path).expect("remove chunk");
        assert!(vault.restore_snapshot_to("snap", &target).is_err());
        fs::write(&chunk_path, &chunk_bytes).expect("restore chunk");

        // (d) Refuses to overwrite an existing differing file.
        let _ = fs::remove_dir_all(&target);
        fs::create_dir_all(&target).expect("create target");
        fs::write(target.join("a.txt"), b"different").expect("write existing target file");
        assert!(vault.restore_snapshot_to("snap", &target).is_err());
        assert_eq!(
            fs::read(target.join("a.txt")).expect("read a"),
            b"different".to_vec()
        );
        assert!(!target.join("b.txt").exists());

        // (e) Idempotent restore into a fresh directory skips identical files.
        let target2 = base.join("target2");
        let written = vault
            .restore_snapshot_to("snap", &target2)
            .expect("restore fresh target");
        assert_eq!(written, 2);
        let a_path = target2.join("a.txt");
        let modified = fs::metadata(&a_path)
            .expect("metadata")
            .modified()
            .expect("mtime");
        let written_again = vault
            .restore_snapshot_to("snap", &target2)
            .expect("restore idempotently");
        assert_eq!(written_again, 0);
        assert_eq!(
            fs::metadata(&a_path)
                .expect("metadata")
                .modified()
                .expect("mtime"),
            modified
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn store_chunk_and_save_manifest_atomic_idempotent() {
        let base = temp_root("atomic");
        let source = base.join("source");
        let vault_root = base.join("vault");
        fs::create_dir_all(&source).expect("create source");
        fs::write(source.join("shared.bin"), b"AAAABBBB").expect("write source file");
        let vault = HistoryVault::open(&vault_root, 4).expect("open vault");
        vault
            .create_full_snapshot("one", 10, &source, true)
            .expect("first snapshot");
        vault
            .create_full_snapshot("two", 20, &source, true)
            .expect("second snapshot");

        let mut chunk_contents: Vec<Vec<u8>> = fs::read_dir(vault_root.join("chunks"))
            .expect("read chunks dir")
            .map(|entry| entry.expect("chunk entry"))
            .map(|entry| fs::read(entry.path()).expect("read chunk file"))
            .collect();
        chunk_contents.sort();
        assert_eq!(chunk_contents, vec![b"AAAA".to_vec(), b"BBBB".to_vec()]);

        let count_temp = |dir: &Path| -> usize {
            fs::read_dir(dir)
                .expect("read dir")
                .map(|entry| entry.expect("dir entry"))
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .contains(".diffspan_tmp_")
                })
                .count()
        };
        assert_eq!(count_temp(&vault_root.join("chunks")), 0);
        assert_eq!(count_temp(&vault_root.join("manifests")), 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_children_skips_reparse_junction_and_symlink_not_followed() {
        let base = temp_root("reparse");
        let source = base.join("source");
        let outside = base.join("outside");
        let vault_root = base.join("vault");
        fs::create_dir_all(&source).expect("create source");
        fs::create_dir_all(&outside).expect("create outside");
        fs::write(outside.join("secret.txt"), b"secret").expect("write secret");
        fs::write(source.join("ok.txt"), b"ok").expect("write ok");
        let vault = HistoryVault::open(&vault_root, CHUNK_SIZE_DEFAULT).expect("open vault");

        #[cfg(windows)]
        {
            let junc = source.join("junc");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&junc)
                .arg(&outside)
                .status()
                .expect("spawn mklink");
            assert!(status.success(), "mklink /J failed");
            vault
                .create_full_snapshot("snap", 100, &source, true)
                .expect("snapshot");
            let point = decode_restore_point(
                &fs::read_to_string(manifest_file(&vault_root, "snap")).expect("read manifest"),
            )
            .expect("decode manifest");
            for entry in &point.entries {
                assert!(!entry.rel_path.contains("secret.txt"));
                assert!(!entry.rel_path.contains("junc"));
            }
            fs::remove_dir(&junc).expect("remove junction");
        }

        #[cfg(unix)]
        {
            let link_dir = source.join("link_dir");
            std::os::unix::fs::symlink(&outside, &link_dir).expect("create symlink");
            vault
                .create_full_snapshot("snap", 100, &source, true)
                .expect("snapshot");
            let point = decode_restore_point(
                &fs::read_to_string(manifest_file(&vault_root, "snap")).expect("read manifest"),
            )
            .expect("decode manifest");
            for entry in &point.entries {
                assert!(!entry.rel_path.contains("secret.txt"));
            }
            let link_entry = point
                .entries
                .iter()
                .find(|entry| entry.rel_path == "link_dir")
                .expect("link entry");
            assert!(matches!(
                link_entry.kind,
                StoredEntryKind::SymlinkRef { .. }
            ));
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn m4_gc_protected_sole_anchor_vs_unprotected_reclaim_under_zero_max_age() {
        let base = std::env::temp_dir().join(format!(
            "diff_local_m4_gc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        let source = base.join("source");
        fs::create_dir_all(&source).expect("create source");
        let mut payload = vec![0u8; 24 * 1024];
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte = ((index * 31 + 7) % 251) as u8;
        }
        fs::write(source.join("payload.bin"), &payload).expect("write payload");

        let vault_protected_root = base.join("vault_protected");
        let vault_unprotected_root = base.join("vault_unprotected");
        let vault_protected =
            HistoryVault::open(&vault_protected_root, 4096).expect("open protected vault");
        let vault_unprotected =
            HistoryVault::open(&vault_unprotected_root, 4096).expect("open unprotected vault");
        vault_protected
            .create_full_snapshot("anchor_sole_001", 100, &source, true)
            .expect("snapshot protected");
        vault_unprotected
            .create_full_snapshot("anchor_sole_001", 100, &source, true)
            .expect("snapshot unprotected");

        let mut sole_anchor_ids = BTreeSet::new();
        sole_anchor_ids.insert("anchor_sole_001".to_string());
        let snapshot_ids: BTreeSet<String> = vault_protected
            .load_all_manifests()
            .expect("load manifests")
            .into_iter()
            .map(|manifest| manifest.snapshot_id)
            .collect();
        assert!(sole_anchor_ids.iter().all(|id| snapshot_ids.contains(id)));

        fn chunks_dir_bytes(root: &std::path::Path) -> u64 {
            fn walk(dir: &std::path::Path, total: &mut u64) {
                let entries = match fs::read_dir(dir) {
                    Ok(entries) => entries,
                    Err(_) => return,
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        walk(&path, total);
                    } else if let Ok(meta) = entry.metadata() {
                        *total += meta.len();
                    }
                }
            }
            let mut total = 0;
            walk(&root.join("chunks"), &mut total);
            total
        }

        let chunks_before = chunks_dir_bytes(&vault_protected_root);
        assert!(chunks_before > 0);
        assert_eq!(chunks_dir_bytes(&vault_unprotected_root), chunks_before);

        let policy = RetentionPolicy {
            max_age_secs: 0,
            quota_bytes: 0,
            dry_run_authorized: true,
        };

        let protected_report = vault_protected
            .plan_or_run_gc_with_protected_snapshots(200, &policy, true, &sole_anchor_ids)
            .expect("protected gc runs");
        assert_eq!(protected_report.bytes_reclaimed, 0);
        assert!(protected_report.protected_chunks > 0);
        assert!(protected_report.protected_snapshots_intact);
        assert_eq!(chunks_dir_bytes(&vault_protected_root), chunks_before);

        let unprotected_report = vault_unprotected
            .plan_or_run_gc_with_protected_snapshots(200, &policy, true, &BTreeSet::new())
            .expect("unprotected gc runs");
        assert!(unprotected_report.bytes_reclaimed > 0);
        assert!(chunks_dir_bytes(&vault_unprotected_root) < chunks_before);

        let _ = fs::remove_dir_all(&base);
    }
}
