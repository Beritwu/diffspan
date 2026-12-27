//! Bounded streaming chunk-manifest and external staging-copy verifier.
//!
//! This module verifies a [`ChunkManifest`] against a byte stream supplied by
//! a caller-provided reader callback, without ever materializing the whole
//! object in memory. Every read slice handed to the callback is bounded by
//! `budget.max_buffer_bytes`, and the optional whole-object digest is
//! reproduced deterministically by combining ordered sub-block revisions with
//! length-prefixed framing (see [`combine_chunk_revisions`]).
//!
//! The staging-copy path ([`verify_staging_copy_files`]) additionally checks
//! an external staging directory against the source file: quota admission,
//! source stability across the check, and read-only behavior (nothing
//! is ever written or deleted here).

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use diff_core::ContentRevision;

/// One contiguous byte range declared by a [`ChunkManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkSpec {
    /// Position of this chunk in the manifest; must form the strict sequence 0, 1, 2, ...
    pub index: u64,
    /// Relative path of the backing file for this chunk (must be non-empty).
    pub rel_path: String,
    /// Absolute byte offset of the chunk inside the logical object.
    pub offset: u64,
    /// Length of the chunk in bytes (may be zero for empty chunks).
    pub len: u64,
    /// Expected digest of exactly these `len` bytes.
    pub expected_digest: ContentRevision,
}

/// Bounded manifest describing how a logical object is split into chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkManifest {
    /// Total size of the logical object in bytes.
    pub total_bytes: u64,
    /// Optional digest of the whole object; when present it must equal the
    /// deterministically combined digest of all verified chunks.
    pub expected_whole_digest: Option<ContentRevision>,
    /// Ordered chunk specifications (index 0, 1, 2, ... with no gaps).
    pub chunks: Vec<ChunkSpec>,
    /// When true, two chunks may not share the same `rel_path`; when false,
    /// distinct chunks may reference the same file at disjoint offsets.
    pub require_unique_chunk_paths: bool,
}

/// Resource limits enforced while verifying a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkBudget {
    /// Maximum cumulative number of bytes that may be read during verification.
    pub max_read_bytes: u64,
    /// Maximum size of any single read slice handed to the reader callback.
    /// Must be at least 1 for verification to proceed.
    pub max_buffer_bytes: usize,
}

/// Failure categories reported by [`verify_chunk_stream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChunkErrorKind {
    /// Manifest declares no bytes but non-empty chunk list (or an empty `rel_path`).
    EmptyInput,
    /// Chunk index regressed or repeated a previous index.
    OutOfOrderChunk,
    /// Duplicate `rel_path` (or duplicate `(rel_path, offset)`) where forbidden.
    DuplicatePath,
    /// Chunk index skipped forward, leaving a gap in the sequence.
    MissingChunkGap,
    /// Read slice length differs from the requested length, or the chunk range
    /// escapes `total_bytes`.
    LengthMismatch,
    /// Cumulative reads would exceed `ChunkBudget::max_read_bytes`.
    BudgetExceeded,
    /// Verified bytes do not match the expected chunk digest.
    DigestMismatch,
    /// Verification stopped early; the object tail was never checked.
    TailUnverified,
    /// The reader callback reported an I/O failure.
    UnreadableSource,
}

/// Outcome of a bounded streaming verification pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkVerifyReport {
    /// Number of bytes successfully verified so far.
    pub verified_bytes: u64,
    /// Merged `(start, end)` byte ranges confirmed against their digests.
    pub verified_intervals: Vec<(u64, u64)>,
    /// Largest read slice actually requested during the pass.
    pub peak_buffer_bytes: usize,
    /// Combined whole-object digest of the verified chunks, when computable.
    pub whole_digest: Option<ContentRevision>,
    /// Absolute byte offset of the first failing read, if any.
    pub first_failure_offset: Option<u64>,
    /// First failure category, if any.
    pub first_error: Option<ChunkErrorKind>,
    /// True when verification stopped before covering `total_bytes`.
    pub tail_unverified: bool,
    /// True when every byte of the manifest was verified without failure.
    pub complete: bool,
    /// `Some(true)` only for a complete, tail-covered, digest-consistent pass;
    /// `Some(false)` on a definitive digest mismatch; `None` when undetermined.
    pub verified_equal: Option<bool>,
}

/// Reasons a staging-copy check refuses to certify the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagingRejectReason {
    /// Caller asked for digest-only mode, which certifies nothing byte-wise.
    DigestOnlyNoBytes,
    /// The source file changed (length or mtime) while the check ran.
    SourceDriftedMidCheck,
    /// Staging bytes failed their expected digest.
    CorruptedChunk,
    /// Required staging space exceeds the admitted quota.
    InsufficientSpace {
        /// Bytes the manifest requires.
        required_bytes: u64,
        /// Bytes the quota allows.
        limit_bytes: u64,
    },
    /// A source or staging file could not be opened or read.
    UnreadableStaging,
}

/// Outcome of an external staging-copy verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingCheckReport {
    /// Byte ranges confirmed identical between source and staging copies.
    pub usable_intervals: Vec<(u64, u64)>,
    /// Absolute offsets whose digests failed during staging verification.
    pub digest_gaps: Vec<u64>,
    /// Space the manifest requires for a full copy.
    pub required_space_bytes: u64,
    /// Refusal reason, if the check did not certify the copy.
    pub rejected_reason: Option<StagingRejectReason>,
    /// True when the failure is repairable by re-copying from the source.
    pub recoverable: bool,
}

/// Deterministically combine ordered sub-block revisions into a single
/// revision using length-prefixed framing over each part's textual form.
///
/// This lets a chunk larger than the buffer budget be represented by the
/// digest tree of its `max_buffer_bytes`-sized sub-slices, so verification
/// never needs the whole chunk in memory. The framing is injective for any
/// injective `ContentRevision` textual representation.
pub fn combine_chunk_revisions(parts: &[ContentRevision]) -> ContentRevision {
    let mut framed: Vec<u8> = Vec::new();
    framed.extend_from_slice(&(parts.len() as u64).to_le_bytes());
    for part in parts {
        let text = part.as_str().as_bytes();
        framed.extend_from_slice(&(text.len() as u64).to_le_bytes());
        framed.extend_from_slice(text);
    }
    ContentRevision::of_bytes(&framed)
}

fn merge_intervals(mut iv: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    iv.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(iv.len());
    for (start, end) in iv {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

fn chunk_revision(
    read_chunk: &mut impl FnMut(&ChunkSpec, u64, usize) -> Result<Vec<u8>, String>,
    spec: &ChunkSpec,
    max_buffer_bytes: usize,
    peak: &mut usize,
) -> Result<ContentRevision, ChunkErrorKind> {
    if spec.len <= max_buffer_bytes as u64 {
        let buf =
            read_chunk(spec, 0, spec.len as usize).map_err(|_| ChunkErrorKind::UnreadableSource)?;
        if buf.len() != spec.len as usize {
            return Err(ChunkErrorKind::LengthMismatch);
        }
        *peak = (*peak).max(buf.len());
        return Ok(ContentRevision::of_bytes(&buf));
    }
    let mut parts: Vec<ContentRevision> = Vec::new();
    let mut pos: u64 = 0;
    while pos < spec.len {
        let sub_len = std::cmp::min(spec.len - pos, max_buffer_bytes as u64) as usize;
        let buf = read_chunk(spec, pos, sub_len).map_err(|_| ChunkErrorKind::UnreadableSource)?;
        if buf.len() != sub_len {
            return Err(ChunkErrorKind::LengthMismatch);
        }
        *peak = (*peak).max(buf.len());
        parts.push(ContentRevision::of_bytes(&buf));
        pos += sub_len as u64;
    }
    Ok(combine_chunk_revisions(&parts))
}

/// Verify `manifest` by streaming chunks through `read_chunk`, which is
/// invoked with at most `budget.max_buffer_bytes` bytes per call and returns
/// exactly the requested slice or an error string.
///
/// The pass enforces strict contiguous indexing (0, 1, 2, ...), path
/// uniqueness rules, the read budget, and per-chunk and whole-object digests.
/// It never loads the entire object: `peak_buffer_bytes <= max_buffer_bytes`
/// holds for every successful pass. `verified_equal` is only `Some(true)`
/// when the pass is complete and no tail region is unverified.
pub fn verify_chunk_stream<F>(
    manifest: &ChunkManifest,
    budget: &ChunkBudget,
    mut read_chunk: F,
) -> ChunkVerifyReport
where
    F: FnMut(&ChunkSpec, u64, usize) -> Result<Vec<u8>, String>,
{
    let mut report = ChunkVerifyReport {
        verified_bytes: 0,
        verified_intervals: Vec::new(),
        peak_buffer_bytes: 0,
        whole_digest: None,
        first_failure_offset: None,
        first_error: None,
        tail_unverified: false,
        complete: false,
        verified_equal: None,
    };
    if budget.max_buffer_bytes == 0 {
        report.first_error = Some(ChunkErrorKind::BudgetExceeded);
        report.tail_unverified = true;
        return report;
    }

    if manifest.chunks.is_empty() {
        if manifest.total_bytes != 0 {
            report.first_error = Some(ChunkErrorKind::MissingChunkGap);
            report.first_failure_offset = Some(0);
            return report;
        }
        let empty = ContentRevision::of_bytes(&[]);
        report.whole_digest = Some(empty.clone());
        match &manifest.expected_whole_digest {
            Some(expected) if *expected != empty => {
                report.first_error = Some(ChunkErrorKind::DigestMismatch);
                report.first_failure_offset = Some(0);
                report.verified_equal = Some(false);
            }
            _ => {
                report.complete = true;
                report.verified_equal = Some(true);
            }
        }
        return report;
    }
    if manifest.total_bytes == 0 {
        report.first_error = Some(ChunkErrorKind::EmptyInput);
        report.first_failure_offset = Some(0);
        return report;
    }

    let mut seen_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_pairs: std::collections::HashSet<(String, u64)> = std::collections::HashSet::new();
    let mut raw_intervals: Vec<(u64, u64)> = Vec::with_capacity(manifest.chunks.len());
    let mut chunk_digests: Vec<ContentRevision> = Vec::with_capacity(manifest.chunks.len());

    for (i, spec) in manifest.chunks.iter().enumerate() {
        if spec.index != i as u64 {
            report.first_error = Some(if spec.index < i as u64 {
                ChunkErrorKind::OutOfOrderChunk
            } else {
                ChunkErrorKind::MissingChunkGap
            });
            report.first_failure_offset = Some(spec.offset);
            return report;
        }
        if spec.rel_path.is_empty() {
            report.first_error = Some(ChunkErrorKind::EmptyInput);
            report.first_failure_offset = Some(spec.offset);
            return report;
        }
        if manifest.require_unique_chunk_paths && !seen_paths.insert(spec.rel_path.clone()) {
            report.first_error = Some(ChunkErrorKind::DuplicatePath);
            report.first_failure_offset = Some(spec.offset);
            return report;
        }
        if !seen_pairs.insert((spec.rel_path.clone(), spec.offset)) {
            report.first_error = Some(ChunkErrorKind::DuplicatePath);
            report.first_failure_offset = Some(spec.offset);
            return report;
        }
        let end = match spec.offset.checked_add(spec.len) {
            Some(end) if end <= manifest.total_bytes => end,
            _ => {
                report.first_error = Some(ChunkErrorKind::LengthMismatch);
                report.first_failure_offset = Some(spec.offset);
                return report;
            }
        };
        if report.verified_bytes.saturating_add(spec.len) > budget.max_read_bytes {
            report.first_error = Some(ChunkErrorKind::BudgetExceeded);
            report.first_failure_offset = Some(spec.offset);
            report.tail_unverified = true;
            return report;
        }

        let revision = chunk_revision(
            &mut read_chunk,
            spec,
            budget.max_buffer_bytes,
            &mut report.peak_buffer_bytes,
        );
        let revision = match revision {
            Ok(rev) => rev,
            Err(kind) => {
                report.first_error = Some(kind);
                report.first_failure_offset = Some(spec.offset);
                return report;
            }
        };
        if revision != spec.expected_digest {
            report.first_error = Some(ChunkErrorKind::DigestMismatch);
            report.first_failure_offset = Some(spec.offset);
            report.verified_equal = Some(false);
            return report;
        }

        report.verified_bytes += spec.len;
        raw_intervals.push((spec.offset, end));
        chunk_digests.push(revision);
    }

    let merged_intervals = merge_intervals(raw_intervals);
    report.verified_intervals = merged_intervals.clone();
    // The verified chunks must cover the entire logical object [0, total_bytes)
    // with no missing gaps and no overlapping double-counted ranges.
    let mut first_gap: Option<u64> = None;
    let mut cursor: u64 = 0;
    for &(start, end) in &merged_intervals {
        if start > cursor {
            first_gap = Some(cursor);
            break;
        }
        if end > cursor {
            cursor = end;
        }
    }
    if first_gap.is_none() && cursor < manifest.total_bytes {
        first_gap = Some(cursor);
    }
    if let Some(gap_offset) = first_gap {
        report.first_error = Some(ChunkErrorKind::MissingChunkGap);
        report.first_failure_offset = Some(gap_offset);
        report.tail_unverified = true;
        report.complete = false;
        report.verified_equal = None;
        return report;
    }
    if report.verified_bytes != manifest.total_bytes {
        // Overlapping chunks verified some bytes more than once; the manifest
        // is not a clean partition of the object.
        report.first_error = Some(ChunkErrorKind::LengthMismatch);
        report.first_failure_offset = Some(0);
        report.tail_unverified = true;
        report.complete = false;
        report.verified_equal = None;
        return report;
    }
    let combined = combine_chunk_revisions(&chunk_digests);
    report.whole_digest = Some(combined.clone());
    match &manifest.expected_whole_digest {
        Some(expected) if *expected != combined => {
            report.first_error = Some(ChunkErrorKind::DigestMismatch);
            report.first_failure_offset = Some(manifest.total_bytes);
            report.verified_equal = Some(false);
            return report;
        }
        _ => {}
    }
    report.complete = true;
    report.verified_equal = Some(true);
    report
}

fn source_snapshot(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

fn file_reader(
    file: &mut File,
) -> impl FnMut(&ChunkSpec, u64, usize) -> Result<Vec<u8>, String> + '_ {
    move |spec: &ChunkSpec, sub_offset: u64, sub_len: usize| -> Result<Vec<u8>, String> {
        file.seek(SeekFrom::Start(spec.offset + sub_offset))
            .map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; sub_len];
        file.read_exact(&mut buf).map_err(|e| e.to_string())?;
        Ok(buf)
    }
}

/// Verify an external staging copy against `source_path` under the given
/// manifest, read budget, and space quota admission.
///
/// The check is strictly read-only: it never writes or deletes anything. It
/// refuses `DigestOnlyNoBytes` in digest-only mode and `InsufficientSpace`
/// when the manifest even exceeds the quota by a single byte. The source
/// `(length, mtime)` snapshot is captured before and after the check; any
/// change yields `SourceDriftedMidCheck`. Digest failures on the staging
/// bytes are reported as `CorruptedChunk` with `recoverable = true` (a
/// re-copy repairs them); all other failures are `UnreadableStaging`.
pub fn verify_staging_copy_files(
    source_path: &Path,
    staging_path: &Path,
    manifest: &ChunkManifest,
    budget: &ChunkBudget,
    space_limit_bytes: u64,
    digest_only: bool,
) -> StagingCheckReport {
    let required = manifest.total_bytes;
    let refuse = |reason: StagingRejectReason, recoverable: bool| StagingCheckReport {
        usable_intervals: Vec::new(),
        digest_gaps: Vec::new(),
        required_space_bytes: required,
        rejected_reason: Some(reason),
        recoverable,
    };

    if digest_only {
        return refuse(StagingRejectReason::DigestOnlyNoBytes, false);
    }
    if required > space_limit_bytes {
        return refuse(
            StagingRejectReason::InsufficientSpace {
                required_bytes: required,
                limit_bytes: space_limit_bytes,
            },
            false,
        );
    }

    let before = source_snapshot(source_path);
    if before.is_none() {
        return refuse(StagingRejectReason::UnreadableStaging, false);
    }

    let staging_report = match File::open(staging_path) {
        Ok(mut file) => verify_chunk_stream(manifest, budget, file_reader(&mut file)),
        Err(_) => ChunkVerifyReport {
            first_error: Some(ChunkErrorKind::UnreadableSource),
            ..ChunkVerifyReport {
                verified_bytes: 0,
                verified_intervals: Vec::new(),
                peak_buffer_bytes: 0,
                whole_digest: None,
                first_failure_offset: None,
                first_error: None,
                tail_unverified: false,
                complete: false,
                verified_equal: None,
            }
        },
    };

    // Verify the source itself against the same manifest so staging and
    // source digests are tied to identical expectations.
    let source_report = match File::open(source_path) {
        Ok(mut file) => verify_chunk_stream(manifest, budget, file_reader(&mut file)),
        Err(_) => ChunkVerifyReport {
            verified_bytes: 0,
            verified_intervals: Vec::new(),
            peak_buffer_bytes: 0,
            whole_digest: None,
            first_failure_offset: None,
            first_error: Some(ChunkErrorKind::UnreadableSource),
            tail_unverified: false,
            complete: false,
            verified_equal: None,
        },
    };

    let after = source_snapshot(source_path);
    if after != before {
        return refuse(StagingRejectReason::SourceDriftedMidCheck, false);
    }

    if let Some(kind) = staging_report.first_error {
        if kind == ChunkErrorKind::DigestMismatch {
            let gaps = staging_report.first_failure_offset.into_iter().collect();
            return StagingCheckReport {
                usable_intervals: staging_report.verified_intervals,
                digest_gaps: gaps,
                required_space_bytes: required,
                rejected_reason: Some(StagingRejectReason::CorruptedChunk),
                recoverable: true,
            };
        }
        return refuse(StagingRejectReason::UnreadableStaging, false);
    }
    if source_report.first_error.is_some()
        || source_report.verified_equal != Some(true)
        || source_report.whole_digest != staging_report.whole_digest
    {
        return StagingCheckReport {
            usable_intervals: staging_report.verified_intervals,
            digest_gaps: source_report.first_failure_offset.into_iter().collect(),
            required_space_bytes: required,
            rejected_reason: Some(StagingRejectReason::CorruptedChunk),
            recoverable: false,
        };
    }

    StagingCheckReport {
        usable_intervals: staging_report.verified_intervals,
        digest_gaps: Vec::new(),
        required_space_bytes: required,
        rejected_reason: None,
        recoverable: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::env::temp_dir().join(format!("diffspan_chunks_{tag}_{n}.bin"))
    }

    fn pattern_bytes(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state: u32 = 0x9E3779B9;
        for _ in 0..len {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            out.push((state >> 24) as u8);
        }
        out
    }

    fn spec(index: u64, rel: &str, offset: u64, len: u64, data: &[u8]) -> ChunkSpec {
        ChunkSpec {
            index,
            rel_path: rel.to_string(),
            offset,
            len,
            expected_digest: ContentRevision::of_bytes(
                &data[offset as usize..(offset + len) as usize],
            ),
        }
    }

    fn reader_for(data: Vec<u8>) -> impl FnMut(&ChunkSpec, u64, usize) -> Result<Vec<u8>, String> {
        move |spec: &ChunkSpec, sub_offset: u64, sub_len: usize| -> Result<Vec<u8>, String> {
            let start = (spec.offset + sub_offset) as usize;
            if start + sub_len > data.len() {
                return Err("eof".into());
            }
            Ok(data[start..start + sub_len].to_vec())
        }
    }

    fn budget(max_read: u64, buffer: usize) -> ChunkBudget {
        ChunkBudget {
            max_read_bytes: max_read,
            max_buffer_bytes: buffer,
        }
    }

    #[test]
    fn empty_file_verifies_cleanly() {
        let manifest = ChunkManifest {
            total_bytes: 0,
            expected_whole_digest: Some(ContentRevision::of_bytes(&[])),
            chunks: Vec::new(),
            require_unique_chunk_paths: true,
        };
        let report = verify_chunk_stream(&manifest, &budget(16, 16), reader_for(Vec::new()));
        assert!(report.complete);
        assert_eq!(report.verified_equal, Some(true));
        assert_eq!(report.verified_bytes, 0);
        assert_eq!(report.first_error, None);
    }

    #[test]
    fn empty_file_wrong_digest_fails() {
        let manifest = ChunkManifest {
            total_bytes: 0,
            expected_whole_digest: Some(ContentRevision::of_bytes(b"not-empty")),
            chunks: Vec::new(),
            require_unique_chunk_paths: true,
        };
        let report = verify_chunk_stream(&manifest, &budget(16, 16), reader_for(Vec::new()));
        assert_eq!(report.first_error, Some(ChunkErrorKind::DigestMismatch));
        assert_eq!(report.verified_equal, Some(false));
    }

    #[test]
    fn missing_chunk_gap_detected() {
        let data = pattern_bytes(24);
        let manifest = ChunkManifest {
            total_bytes: 24,
            expected_whole_digest: None,
            chunks: vec![spec(0, "a", 0, 8, &data), spec(2, "a", 16, 8, &data)],
            require_unique_chunk_paths: false,
        };
        let report = verify_chunk_stream(&manifest, &budget(64, 64), reader_for(data.clone()));
        assert_eq!(report.first_error, Some(ChunkErrorKind::MissingChunkGap));
        assert_eq!(report.verified_equal, None);
    }

    #[test]
    fn incomplete_chunk_coverage_never_certifies_complete_or_equal() {
        let data = pattern_bytes(128);

        // Only the first half of the object is covered.
        let partial = ChunkManifest {
            total_bytes: 128,
            expected_whole_digest: None,
            chunks: vec![spec(0, "a", 0, 64, &data)],
            require_unique_chunk_paths: true,
        };
        let report = verify_chunk_stream(&partial, &budget(256, 64), reader_for(data.clone()));
        assert!(!report.complete);
        assert_ne!(report.verified_equal, Some(true));
        assert_eq!(report.verified_equal, None);
        assert_eq!(report.first_error, Some(ChunkErrorKind::MissingChunkGap));
        assert_eq!(report.first_failure_offset, Some(64));
        assert!(report.tail_unverified);
        assert_eq!(report.verified_intervals, vec![(0, 64)]);

        // A hole is skipped in the middle: [0, 64) + [96, 128).
        let gapped = ChunkManifest {
            total_bytes: 128,
            expected_whole_digest: None,
            chunks: vec![spec(0, "a", 0, 64, &data), spec(1, "b", 96, 32, &data)],
            require_unique_chunk_paths: true,
        };
        let report = verify_chunk_stream(&gapped, &budget(256, 64), reader_for(data));
        assert!(!report.complete);
        assert_ne!(report.verified_equal, Some(true));
        assert_eq!(report.verified_equal, None);
        assert_eq!(report.first_error, Some(ChunkErrorKind::MissingChunkGap));
        assert_eq!(report.first_failure_offset, Some(64));
        assert!(report.tail_unverified);
        assert_eq!(report.verified_intervals, vec![(0, 64), (96, 128)]);
    }

    #[test]
    fn out_of_order_and_duplicate_index_detected() {
        let data = pattern_bytes(16);
        let manifest = ChunkManifest {
            total_bytes: 16,
            expected_whole_digest: None,
            chunks: vec![spec(0, "a", 0, 8, &data), spec(0, "a", 8, 8, &data)],
            require_unique_chunk_paths: false,
        };
        let report = verify_chunk_stream(&manifest, &budget(64, 64), reader_for(data.clone()));
        assert_eq!(report.first_error, Some(ChunkErrorKind::OutOfOrderChunk));
    }

    #[test]
    fn duplicate_path_rejected_when_required() {
        let data = pattern_bytes(8);
        let manifest = ChunkManifest {
            total_bytes: 8,
            expected_whole_digest: None,
            chunks: vec![spec(0, "same", 0, 4, &data), spec(1, "same", 4, 4, &data)],
            require_unique_chunk_paths: true,
        };
        let report = verify_chunk_stream(&manifest, &budget(64, 64), reader_for(data.clone()));
        assert_eq!(report.first_error, Some(ChunkErrorKind::DuplicatePath));

        let mut loose = manifest.clone();
        loose.require_unique_chunk_paths = false;
        let report = verify_chunk_stream(&loose, &budget(64, 64), reader_for(data));
        assert_eq!(report.first_error, None);
        assert_eq!(report.verified_equal, Some(true));
    }

    #[test]
    fn one_byte_corruption_reports_exact_offset() {
        let mut data = pattern_bytes(12);
        let manifest = ChunkManifest {
            total_bytes: 12,
            expected_whole_digest: None,
            chunks: vec![spec(0, "a", 2, 4, &data)],
            require_unique_chunk_paths: true,
        };
        data[3] ^= 0xFF; // corrupt byte at absolute offset 3, inside the chunk
        let report = verify_chunk_stream(&manifest, &budget(64, 64), reader_for(data.clone()));
        assert_eq!(report.first_error, Some(ChunkErrorKind::DigestMismatch));
        assert_eq!(report.first_failure_offset, Some(2)); // chunk start; byte 3 is within it
        assert_eq!(report.verified_equal, Some(false));
        assert!(!report.complete);
    }

    #[test]
    fn larger_than_buffer_stays_bounded_and_verifies() {
        let data = pattern_bytes(1000);
        let buffer = 64;
        let expected = {
            let mut parts = Vec::new();
            let mut pos = 0;
            while pos < data.len() {
                let end = std::cmp::min(pos + buffer, data.len());
                parts.push(ContentRevision::of_bytes(&data[pos..end]));
                pos = end;
            }
            combine_chunk_revisions(&parts)
        };
        let manifest = ChunkManifest {
            total_bytes: 1000,
            expected_whole_digest: None,
            chunks: vec![ChunkSpec {
                index: 0,
                rel_path: "big".into(),
                offset: 0,
                len: 1000,
                expected_digest: expected,
            }],
            require_unique_chunk_paths: true,
        };
        let mut calls = 0usize;
        let mut peak_seen = 0usize;
        let report = verify_chunk_stream(&manifest, &budget(2048, buffer), |s, off, len| {
            calls += 1;
            peak_seen = peak_seen.max(len);
            reader_for(data.clone())(s, off, len)
        });
        assert_eq!(report.first_error, None);
        assert_eq!(report.verified_equal, Some(true));
        assert!(report.peak_buffer_bytes <= buffer);
        assert_eq!(peak_seen, buffer);
        assert_eq!(calls, 16); // ceil(1000 / 64)
    }

    #[test]
    fn budget_exceeded_marks_tail_unverified() {
        let data = pattern_bytes(10);
        let manifest = ChunkManifest {
            total_bytes: 10,
            expected_whole_digest: None,
            chunks: vec![spec(0, "a", 0, 10, &data)],
            require_unique_chunk_paths: true,
        };
        let report = verify_chunk_stream(&manifest, &budget(5, 64), reader_for(data));
        assert_eq!(report.first_error, Some(ChunkErrorKind::BudgetExceeded));
        assert!(report.tail_unverified);
        assert_eq!(report.verified_equal, None);
        assert!(!report.complete);
    }

    #[test]
    fn staging_success_and_source_untouched_digest_parity() {
        let source = temp_path("src");
        let staging = temp_path("stg");
        let data = pattern_bytes(64);
        fs::write(&source, &data).unwrap();
        fs::write(&staging, &data).unwrap();

        let before_bytes = fs::read(&source).unwrap();
        let before_digest = ContentRevision::of_bytes(&before_bytes);

        let manifest = ChunkManifest {
            total_bytes: 64,
            expected_whole_digest: Some(combine_chunk_revisions(&[ContentRevision::of_bytes(
                &data,
            )])),
            chunks: vec![spec(0, "a", 0, 64, &data)],
            require_unique_chunk_paths: true,
        };
        let report =
            verify_staging_copy_files(&source, &staging, &manifest, &budget(256, 128), 64, false);
        assert_eq!(report.rejected_reason, None);
        assert_eq!(report.required_space_bytes, 64);
        assert_eq!(report.usable_intervals, vec![(0, 64)]);

        // SHA/digest parity: the source file is bit-identical after the check.
        let after_bytes = fs::read(&source).unwrap();
        assert_eq!(before_bytes, after_bytes);
        assert_eq!(before_digest, ContentRevision::of_bytes(&after_bytes));
        fs::remove_file(&source).ok();
        fs::remove_file(&staging).ok();
    }

    #[test]
    fn staging_one_byte_short_quota_refused() {
        let source = temp_path("src");
        let staging = temp_path("stg");
        let data = pattern_bytes(10);
        fs::write(&source, &data).unwrap();
        fs::write(&staging, &data).unwrap();
        let manifest = ChunkManifest {
            total_bytes: 10,
            expected_whole_digest: None,
            chunks: vec![spec(0, "a", 0, 10, &data)],
            require_unique_chunk_paths: true,
        };
        let report =
            verify_staging_copy_files(&source, &staging, &manifest, &budget(64, 64), 9, false);
        assert_eq!(
            report.rejected_reason,
            Some(StagingRejectReason::InsufficientSpace {
                required_bytes: 10,
                limit_bytes: 9
            })
        );
        assert!(!report.recoverable);
        fs::remove_file(&source).ok();
        fs::remove_file(&staging).ok();
    }

    #[test]
    fn staging_digest_only_refused() {
        let source = temp_path("src");
        let staging = temp_path("stg");
        let data = pattern_bytes(4);
        fs::write(&source, &data).unwrap();
        fs::write(&staging, &data).unwrap();
        let manifest = ChunkManifest {
            total_bytes: 4,
            expected_whole_digest: None,
            chunks: vec![spec(0, "a", 0, 4, &data)],
            require_unique_chunk_paths: true,
        };
        let report =
            verify_staging_copy_files(&source, &staging, &manifest, &budget(64, 64), 64, true);
        assert_eq!(
            report.rejected_reason,
            Some(StagingRejectReason::DigestOnlyNoBytes)
        );
        assert!(!report.recoverable);
        fs::remove_file(&source).ok();
        fs::remove_file(&staging).ok();
    }

    #[test]
    fn staging_corrupted_chunk_is_recoverable() {
        let source = temp_path("src");
        let staging = temp_path("stg");
        let data = pattern_bytes(16);
        let mut corrupted = data.clone();
        corrupted[5] ^= 0xFF;
        fs::write(&source, &data).unwrap();
        fs::write(&staging, &corrupted).unwrap();
        let manifest = ChunkManifest {
            total_bytes: 16,
            expected_whole_digest: None,
            chunks: vec![spec(0, "a", 0, 16, &data)],
            require_unique_chunk_paths: true,
        };
        let report =
            verify_staging_copy_files(&source, &staging, &manifest, &budget(64, 64), 16, false);
        assert_eq!(
            report.rejected_reason,
            Some(StagingRejectReason::CorruptedChunk)
        );
        assert!(report.recoverable);
        assert_eq!(report.digest_gaps, vec![0]);
        fs::remove_file(&source).ok();
        fs::remove_file(&staging).ok();
    }

    #[test]
    fn source_drift_detected_via_snapshot() {
        let source = temp_path("drift");
        fs::write(&source, pattern_bytes(8)).unwrap();
        let first = source_snapshot(&source);
        assert!(first.is_some());
        // Simulate an external writer mutating the source between snapshots.
        std::thread::sleep(std::time::Duration::from_millis(50));
        fs::write(&source, pattern_bytes(12)).unwrap();
        let second = source_snapshot(&source);
        assert_ne!(first, second);
        fs::remove_file(&source).ok();
    }

    #[test]
    fn staging_missing_source_unreadable() {
        let missing = temp_path("missing");
        let staging = temp_path("stg");
        let data = pattern_bytes(4);
        fs::write(&staging, &data).unwrap();
        let manifest = ChunkManifest {
            total_bytes: 4,
            expected_whole_digest: None,
            chunks: vec![spec(0, "a", 0, 4, &data)],
            require_unique_chunk_paths: true,
        };
        let report =
            verify_staging_copy_files(&missing, &staging, &manifest, &budget(64, 64), 64, false);
        assert_eq!(
            report.rejected_reason,
            Some(StagingRejectReason::UnreadableStaging)
        );
        assert!(!report.recoverable);
        fs::remove_file(&staging).ok();
    }
}
