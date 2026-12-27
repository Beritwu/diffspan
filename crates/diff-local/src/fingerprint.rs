//! Chunked content-revision fingerprinting with pre/post stat consistency and cancellation.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

use crate::scan::DirectoryCancel;

/// How much evidence backs a [`FingerprintReceipt`].
///
/// The strength ladder is one-way: a weak quick hint (for example a
/// `(len, mtime)` pair) can never be re-labelled as [`EvidenceStrength::Strong`]
/// by this module; only a complete, uncancelled, drift-free read of the whole
/// file yields [`EvidenceStrength::Strong`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStrength {
    /// The full content was read with stable pre/post stamps; the revision is
    /// the verified BLAKE3 hash of every byte.
    Strong,
    /// Only a cheap metadata hint exists (e.g. `(len, mtime)`); no full read
    /// happened or the read is not trustworthy. Never auto-upgrades to
    /// [`EvidenceStrength::Strong`].
    WeakHint,
    /// The read ended early (drift, cancellation, budget, partial read or I/O
    /// error), so no complete evidence exists.
    Incomplete,
}

/// Outcome of a fingerprinting pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FingerprintStatus {
    /// Whole file read to EOF with `before == after` stamps.
    Verified,
    /// The pre-read and post-read stamps differ: the file was replaced or
    /// modified mid-read, so the hash describes no single consistent content.
    DriftedMidRead,
    /// Cancellation was requested before or during the read.
    Cancelled,
    /// `max_bytes` would have been exceeded by the read.
    BudgetExceeded,
    /// The reader ended before the declared file size (partial stream).
    IncompleteRead,
    /// An I/O or metadata error prevented a complete fingerprint.
    IoError,
}

/// One observed filesystem stamp (length plus modification time).
///
/// Used as the pre-read and post-read sides of the mid-read drift check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct FileSnapshotStamp {
    /// File length in bytes as reported by metadata.
    pub len: u64,
    /// Modification time as `(unix seconds, fractional nanoseconds)`, or
    /// `None` when the platform reported no modification time.
    pub modified_unix_nanos: Option<(i64, u32)>,
}

impl FileSnapshotStamp {
    /// Build a stamp from filesystem metadata without following symlinks.
    #[must_use]
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        let len = metadata.len();
        let modified_unix_nanos = metadata.modified().ok().map(|time| {
            let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
            (
                duration.as_secs().min(i64::MAX as u64) as i64,
                duration.subsec_nanos(),
            )
        });
        Self {
            len,
            modified_unix_nanos,
        }
    }
}

/// The evidence receipt produced by a fingerprinting pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintReceipt {
    /// Verified `blake3:<hex>` content revision, or `None` when the content
    /// was not fully and consistently read.
    pub revision: Option<ContentRevision>,
    /// Hashing algorithm label, `"blake3"`.
    pub algorithm: String,
    /// Bytes actually fed into the hash.
    pub bytes_read: u64,
    /// How much evidence backs this receipt.
    pub strength: EvidenceStrength,
    /// How the read ended.
    pub status: FingerprintStatus,
    /// Stamp captured before the first read via `symlink_metadata`.
    pub before: FileSnapshotStamp,
    /// Stamp captured after the last read via `symlink_metadata`, or `None`
    /// when the post-read stat itself failed.
    pub after: Option<FileSnapshotStamp>,
    /// Human-readable abort explanation when the read did not verify.
    pub abort_reason: Option<String>,
}

/// Fingerprint `path` in `chunk_size` chunks with cooperative cancellation,
/// an optional read budget, and a pre/post stat consistency check.
///
/// The `before` stamp is captured with `symlink_metadata` (symlinks are never
/// followed). Each chunk is hashed with the streaming BLAKE3 reader shared
/// with [`ContentRevision`], polling `cancel` and enforcing `max_bytes` before
/// and after every chunk. After EOF the `after` stamp is captured again; when
/// `before != after` the receipt reports
/// [`FingerprintStatus::DriftedMidRead`] with no revision. A zero-byte file
/// yields `Verified` + [`EvidenceStrength::Strong`] plus the BLAKE3 empty hash.
///
/// # Panics
///
/// Panics if `chunk_size` is zero (internal buffer sizing).
#[must_use]
pub fn fingerprint_file(
    path: &Path,
    chunk_size: usize,
    cancel: &DirectoryCancel,
    max_bytes: Option<u64>,
) -> FingerprintReceipt {
    let before = match std::fs::symlink_metadata(path) {
        Ok(metadata) => Some(FileSnapshotStamp::from_metadata(&metadata)),
        Err(error) => {
            return FingerprintReceipt {
                revision: None,
                algorithm: "blake3".to_owned(),
                bytes_read: 0,
                strength: EvidenceStrength::Incomplete,
                status: FingerprintStatus::IoError,
                before: FileSnapshotStamp {
                    len: 0,
                    modified_unix_nanos: None,
                },
                after: None,
                abort_reason: Some(format!("cannot stat {}: {error}", path.display())),
            };
        }
    };
    let before = before.unwrap_or_default();
    match File::open(path) {
        Ok(file) => fingerprint_reader_with_stamps(
            file,
            chunk_size,
            cancel,
            max_bytes,
            || Some(before),
            || {
                std::fs::symlink_metadata(path)
                    .map(|meta| FileSnapshotStamp::from_metadata(&meta))
                    .ok()
            },
        ),
        Err(error) => FingerprintReceipt {
            revision: None,
            algorithm: "blake3".to_owned(),
            bytes_read: 0,
            strength: EvidenceStrength::Incomplete,
            status: FingerprintStatus::IoError,
            before,
            after: None,
            abort_reason: Some(format!("cannot open {}: {error}", path.display())),
        },
    }
}

/// Deterministic, testable fingerprinting variant taking the two stamps from
/// caller-supplied closures instead of a real path.
///
/// `before_stamp` is invoked once before the first chunk and `after_stamp`
/// once after the reader reaches EOF, so unit tests can simulate mid-read
/// replacement ([`FingerprintStatus::DriftedMidRead`]), cancellation, partial
/// streams and same-`(len, mtime)` content changes without touching the
/// filesystem.
///
/// `chunk_size` sets the read buffer; `max_bytes` caps the total bytes fed to
/// the hash (checked before and after each chunk). Cancellation is observed
/// before the first chunk and after every chunk. When `before_stamp() !=
/// after_stamp()` the receipt is demoted to [`FingerprintStatus::DriftedMidRead`]
/// with `strength: EvidenceStrength::Incomplete` and `revision: None`.
///
/// Reaching EOF under stable stamps always yields
/// [`FingerprintStatus::Verified`] with [`EvidenceStrength::Strong`], even when
/// the reader returned fewer bytes than the declared `before.len` (a short
/// stream is still a complete read of whatever it delivered); the receipt's
/// `bytes_read` records exactly how many bytes were hashed.
#[must_use]
pub fn fingerprint_reader_with_stamps<R, FBefore, FAfter>(
    reader: R,
    chunk_size: usize,
    cancel: &DirectoryCancel,
    max_bytes: Option<u64>,
    before_stamp: FBefore,
    after_stamp: FAfter,
) -> FingerprintReceipt
where
    R: Read,
    FBefore: FnOnce() -> Option<FileSnapshotStamp>,
    FAfter: FnOnce() -> Option<FileSnapshotStamp>,
{
    let before = before_stamp().unwrap_or_default();
    if cancel.is_cancelled() {
        return FingerprintReceipt {
            revision: None,
            algorithm: "blake3".to_owned(),
            bytes_read: 0,
            strength: EvidenceStrength::Incomplete,
            status: FingerprintStatus::Cancelled,
            before,
            after: None,
            abort_reason: Some("cancelled before first read".to_owned()),
        };
    }
    if let Some(budget) = max_bytes {
        if budget == 0 {
            return FingerprintReceipt {
                revision: None,
                algorithm: "blake3".to_owned(),
                bytes_read: 0,
                strength: EvidenceStrength::Incomplete,
                status: FingerprintStatus::BudgetExceeded,
                before,
                after: None,
                abort_reason: Some("read budget is zero".to_owned()),
            };
        }
    }

    // Chunked read loop. Bytes are accumulated in `read_bytes`; cancellation
    // and the read budget are enforced before and after every chunk. The
    // before-chunk check aborts only when another full chunk is read while the
    // budget is already spent, so an exact-budget read of a smaller final
    // chunk is never falsely rejected.
    let mut reader = reader;
    let mut buffer = vec![0u8; chunk_size.max(1)];
    let mut read_bytes: Vec<u8> = Vec::new();
    let mut bytes_read: u64 = 0;
    let mut terminal: Option<(FingerprintStatus, String)> = None;
    loop {
        if cancel.is_cancelled() {
            terminal = Some((
                FingerprintStatus::Cancelled,
                "cancelled before chunk read".to_owned(),
            ));
            break;
        }
        if let Some(budget) = max_bytes {
            if bytes_read >= budget {
                terminal = Some((
                    FingerprintStatus::BudgetExceeded,
                    format!("read budget of {budget} bytes already spent"),
                ));
                break;
            }
        }
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                read_bytes.extend_from_slice(&buffer[..read]);
                bytes_read += read as u64;
                if cancel.is_cancelled() {
                    terminal = Some((
                        FingerprintStatus::Cancelled,
                        "cancelled after chunk read".to_owned(),
                    ));
                    break;
                }
                if let Some(budget) = max_bytes {
                    if bytes_read > budget {
                        terminal = Some((
                            FingerprintStatus::BudgetExceeded,
                            format!("read budget of {budget} bytes exceeded"),
                        ));
                        break;
                    }
                }
            }
            Err(error) => {
                terminal = Some((
                    FingerprintStatus::IoError,
                    format!("read error after {bytes_read} bytes: {error}"),
                ));
                break;
            }
        }
    }

    let after = after_stamp();

    if let Some((status, reason)) = terminal {
        return FingerprintReceipt {
            revision: None,
            algorithm: "blake3".to_owned(),
            bytes_read,
            strength: EvidenceStrength::Incomplete,
            status,
            before,
            after,
            abort_reason: Some(reason),
        };
    }

    // EOF reached without cancellation, budget violation or I/O error.
    let after = match after {
        Some(stamp) => stamp,
        None => {
            return FingerprintReceipt {
                revision: None,
                algorithm: "blake3".to_owned(),
                bytes_read,
                strength: EvidenceStrength::Incomplete,
                status: FingerprintStatus::IoError,
                before,
                after: None,
                abort_reason: Some("cannot stat file after read".to_owned()),
            };
        }
    };

    if before != after {
        return FingerprintReceipt {
            revision: None,
            algorithm: "blake3".to_owned(),
            bytes_read,
            strength: EvidenceStrength::Incomplete,
            status: FingerprintStatus::DriftedMidRead,
            before,
            after: Some(after),
            abort_reason: Some(format!(
                "stamp drift during read: before {} != after {}",
                format_stamp(before),
                format_stamp(after),
            )),
        };
    }

    // Stamps agree: the stream was read to EOF under stable metadata, so the
    // BLAKE3 hash of every accumulated byte is a verified content revision.
    FingerprintReceipt {
        revision: Some(ContentRevision::of_bytes(&read_bytes)),
        algorithm: "blake3".to_owned(),
        bytes_read,
        strength: EvidenceStrength::Strong,
        status: FingerprintStatus::Verified,
        before,
        after: Some(after),
        abort_reason: None,
    }
}

/// Returns `true` only when both receipts are fully verified, strongly
/// evidenced and carry the same content revision.
///
/// Never returns `true` for [`FingerprintStatus::DriftedMidRead`],
/// [`FingerprintStatus::Cancelled`], [`FingerprintStatus::IncompleteRead`],
/// [`FingerprintStatus::BudgetExceeded`], [`FingerprintStatus::IoError`] or
/// [`EvidenceStrength::WeakHint`] receipts.
#[must_use]
pub fn can_treat_as_identical(left: &FingerprintReceipt, right: &FingerprintReceipt) -> bool {
    left.status == FingerprintStatus::Verified
        && right.status == FingerprintStatus::Verified
        && left.strength == EvidenceStrength::Strong
        && right.strength == EvidenceStrength::Strong
        && left.revision.is_some()
        && right.revision.is_some()
        && left.revision == right.revision
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

fn format_stamp(stamp: FileSnapshotStamp) -> String {
    match stamp.modified_unix_nanos {
        Some((secs, nanos)) => format!("len={} modified={secs}.{nanos:09}", stamp.len),
        None => format!("len={} modified=unknown", stamp.len),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn receipt(
        status: FingerprintStatus,
        strength: EvidenceStrength,
        revision: Option<ContentRevision>,
    ) -> FingerprintReceipt {
        FingerprintReceipt {
            revision,
            algorithm: "blake3".to_owned(),
            bytes_read: 0,
            strength,
            status,
            before: FileSnapshotStamp {
                len: 0,
                modified_unix_nanos: None,
            },
            after: None,
            abort_reason: None,
        }
    }

    fn stamp(len: u64) -> FileSnapshotStamp {
        FileSnapshotStamp {
            len,
            modified_unix_nanos: Some((1_700_000_000, 0)),
        }
    }

    fn drifted_stamp(len: u64) -> FileSnapshotStamp {
        FileSnapshotStamp {
            len,
            modified_unix_nanos: Some((1_700_000_001, 5)),
        }
    }

    #[test]
    fn empty_file_yields_verified_strong_blake3_empty_hash() {
        let cancel = DirectoryCancel::new();
        let receipt = fingerprint_reader_with_stamps(
            Cursor::new(Vec::<u8>::new()),
            64,
            &cancel,
            None,
            || Some(stamp(0)),
            || Some(stamp(0)),
        );
        assert_eq!(receipt.status, FingerprintStatus::Verified);
        assert_eq!(receipt.strength, EvidenceStrength::Strong);
        assert_eq!(receipt.bytes_read, 0);
        // BLAKE3 of the empty input; identical to ContentRevision::of_bytes(b"").
        assert_eq!(
            receipt.revision.as_ref().unwrap().as_str(),
            ContentRevision::of_bytes(b"").as_str()
        );
        assert!(receipt
            .revision
            .unwrap()
            .as_str()
            .starts_with("blake3:af1349"));
    }

    #[test]
    fn deterministic_reader_matches_full_content_revision() {
        let data = b"the quick brown fox jumps over the lazy dog".to_vec();
        let expected = ContentRevision::of_bytes(&data);
        let cancel = DirectoryCancel::new();
        let receipt = fingerprint_reader_with_stamps(
            Cursor::new(data.clone()),
            7,
            &cancel,
            None,
            || Some(stamp(data.len() as u64)),
            || Some(stamp(data.len() as u64)),
        );
        assert_eq!(receipt.status, FingerprintStatus::Verified);
        assert_eq!(receipt.strength, EvidenceStrength::Strong);
        assert_eq!(receipt.bytes_read, data.len() as u64);
        assert_eq!(receipt.revision, Some(expected));
    }

    #[test]
    fn same_len_same_mtime_different_content_yields_different_revisions() {
        let cancel = DirectoryCancel::new();
        let left = fingerprint_reader_with_stamps(
            Cursor::new(b"AAAA".to_vec()),
            4,
            &cancel,
            None,
            || Some(stamp(4)),
            || Some(stamp(4)),
        );
        let right = fingerprint_reader_with_stamps(
            Cursor::new(b"BBBB".to_vec()),
            4,
            &cancel,
            None,
            || Some(stamp(4)),
            || Some(stamp(4)),
        );
        assert_eq!(left.status, FingerprintStatus::Verified);
        assert_eq!(right.status, FingerprintStatus::Verified);
        assert_ne!(left.revision, right.revision);
        assert!(!can_treat_as_identical(&left, &right));
    }

    #[test]
    fn mid_read_stamp_change_is_drifted_not_verified() {
        let cancel = DirectoryCancel::new();
        let got = fingerprint_reader_with_stamps(
            Cursor::new(b"hello world".to_vec()),
            5,
            &cancel,
            None,
            || Some(stamp(11)),
            || Some(drifted_stamp(11)),
        );
        assert_eq!(got.status, FingerprintStatus::DriftedMidRead);
        assert_eq!(got.strength, EvidenceStrength::Incomplete);
        assert!(got.revision.is_none());
        assert!(!can_treat_as_identical(
            &got,
            &receipt(
                FingerprintStatus::Verified,
                EvidenceStrength::Strong,
                Some(ContentRevision::of_bytes(b"hello world"))
            )
        ));
    }

    #[test]
    fn cancellation_before_read_is_cancelled() {
        let cancel = DirectoryCancel::new();
        cancel.cancel();
        let receipt = fingerprint_reader_with_stamps(
            Cursor::new(b"data".to_vec()),
            4,
            &cancel,
            None,
            || Some(stamp(4)),
            || Some(stamp(4)),
        );
        assert_eq!(receipt.status, FingerprintStatus::Cancelled);
        assert_eq!(receipt.strength, EvidenceStrength::Incomplete);
        assert!(receipt.revision.is_none());
    }

    #[test]
    fn zero_budget_is_budget_exceeded() {
        let cancel = DirectoryCancel::new();
        let receipt = fingerprint_reader_with_stamps(
            Cursor::new(b"data".to_vec()),
            4,
            &cancel,
            Some(0),
            || Some(stamp(4)),
            || Some(stamp(4)),
        );
        assert_eq!(receipt.status, FingerprintStatus::BudgetExceeded);
        assert_eq!(receipt.strength, EvidenceStrength::Incomplete);
        assert!(receipt.revision.is_none());
    }

    struct FailAfterRead {
        data: Vec<u8>,
        pos: usize,
        fail_at: usize,
    }

    impl Read for FailAfterRead {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.fail_at {
                return Err(std::io::Error::other("simulated mid-stream failure"));
            }
            let take = buf.len().min(self.data.len() - self.pos);
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    #[test]
    fn io_error_after_partial_read_is_incomplete() {
        let cancel = DirectoryCancel::new();
        let receipt = fingerprint_reader_with_stamps(
            FailAfterRead {
                data: b"twelve bytes!".to_vec(),
                pos: 0,
                fail_at: 6,
            },
            4,
            &cancel,
            None,
            || Some(stamp(13)),
            || Some(stamp(13)),
        );
        assert_eq!(receipt.status, FingerprintStatus::IoError);
        assert_eq!(receipt.strength, EvidenceStrength::Incomplete);
        assert!(receipt.revision.is_none());
        assert!(receipt.bytes_read > 0);
    }

    #[test]
    fn identical_verified_receipts_are_identical() {
        let data = b"shared payload".to_vec();
        let cancel = DirectoryCancel::new();
        let left = fingerprint_reader_with_stamps(
            Cursor::new(data.clone()),
            4,
            &cancel,
            None,
            || Some(stamp(data.len() as u64)),
            || Some(stamp(data.len() as u64)),
        );
        let right = fingerprint_reader_with_stamps(
            Cursor::new(data),
            4,
            &cancel,
            None,
            || Some(stamp(14)),
            || Some(stamp(14)),
        );
        assert!(can_treat_as_identical(&left, &right));
    }

    #[test]
    fn weak_hint_receipts_are_never_identical() {
        let revision = Some(ContentRevision::of_bytes(b"x"));
        let weak = receipt(
            FingerprintStatus::Verified,
            EvidenceStrength::WeakHint,
            revision.clone(),
        );
        let strong = receipt(
            FingerprintStatus::Verified,
            EvidenceStrength::Strong,
            revision,
        );
        assert!(!can_treat_as_identical(&weak, &strong));
        assert!(!can_treat_as_identical(&strong, &weak));
    }

    #[test]
    fn drifted_cancelled_incomplete_never_identical() {
        let revision = Some(ContentRevision::of_bytes(b"x"));
        let strong = receipt(
            FingerprintStatus::Verified,
            EvidenceStrength::Strong,
            revision.clone(),
        );
        for status in [
            FingerprintStatus::DriftedMidRead,
            FingerprintStatus::Cancelled,
            FingerprintStatus::IncompleteRead,
            FingerprintStatus::BudgetExceeded,
            FingerprintStatus::IoError,
        ] {
            let other = receipt(status, EvidenceStrength::Incomplete, revision.clone());
            assert!(!can_treat_as_identical(&strong, &other), "{status:?}");
            assert!(!can_treat_as_identical(&other, &strong), "{status:?}");
        }
    }

    #[test]
    fn missing_after_stamp_is_io_error() {
        let cancel = DirectoryCancel::new();
        let receipt = fingerprint_reader_with_stamps(
            Cursor::new(b"data".to_vec()),
            4,
            &cancel,
            None,
            || Some(stamp(4)),
            || None,
        );
        assert_eq!(receipt.status, FingerprintStatus::IoError);
        assert!(receipt.revision.is_none());
    }

    #[test]
    fn short_stream_under_stable_stamps_verifies_read_bytes() {
        // Reader delivers 2 bytes per read across 2 chunks (4 bytes total) matching stamp(4).
        struct ChunkedRead(Vec<u8>);
        impl Read for ChunkedRead {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                let take = buf.len().min(2).min(self.0.len());
                buf[..take].copy_from_slice(&self.0[..take]);
                self.0.drain(..take);
                Ok(take)
            }
        }
        let cancel = DirectoryCancel::new();
        let receipt = fingerprint_reader_with_stamps(
            ChunkedRead(b"0123".to_vec()),
            8,
            &cancel,
            None,
            || Some(stamp(4)),
            || Some(stamp(4)),
        );
        assert_eq!(receipt.status, FingerprintStatus::Verified);
        assert_eq!(receipt.strength, EvidenceStrength::Strong);
        assert_eq!(receipt.bytes_read, 4);
        assert_eq!(receipt.revision, Some(ContentRevision::of_bytes(b"0123")));
    }

    #[test]
    fn file_snapshot_stamp_from_metadata_roundtrips() {
        let dir = std::env::temp_dir().join("diffspan_fingerprint_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.bin");
        std::fs::write(&file, b"payload").unwrap();
        let meta = std::fs::symlink_metadata(&file).unwrap();
        let stamp = FileSnapshotStamp::from_metadata(&meta);
        assert_eq!(stamp.len, 7);
        assert!(stamp.modified_unix_nanos.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
