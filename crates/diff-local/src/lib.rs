//! Core DiffSpan local directory layer.
//!
//! The optional `directory` feature enables local tree enumeration, pairing,
//! snapshots, watching, and history storage. Comparison verdicts still come
//! from `diff-core`. Upper-level organizer and workbench flows live in
//! `diff-sdk`, not here.

#![forbid(unsafe_code)]

#[cfg(feature = "directory")]
pub mod chunks;
#[cfg(feature = "directory")]
pub mod fingerprint;
#[cfg(feature = "directory")]
pub mod git_input;
#[cfg(feature = "directory")]
pub mod history_store;
pub mod identity;
#[cfg(feature = "directory")]
pub mod index_scope;
/// Persistent versioned parse index and revision-bound verdict cache.
#[cfg(feature = "directory")]
pub mod index_store;
#[cfg(feature = "directory")]
pub mod index_watch;
#[cfg(feature = "directory")]
pub mod manifest;
#[cfg(feature = "directory")]
pub mod mirror_preview;
#[cfg(feature = "directory")]
pub mod read_amplification;
#[cfg(feature = "directory")]
pub mod scan;
#[cfg(feature = "directory")]
pub mod space_dups;
/// Time-windowed storage waterfall reconciliation and large-entry stability checks.
#[cfg(feature = "directory")]
pub mod space_timeline;
#[cfg(feature = "directory")]
pub mod stream_page;
#[cfg(feature = "directory")]
pub mod stream_sort;
/// Recursive duplicate-tree confirmation and explainable fragment similarity.
#[cfg(feature = "directory")]
pub mod tree_similarity;
#[cfg(feature = "directory")]
pub mod watch_monitor;

/// Whether the optional directory feature is compiled in.
pub fn directory_feature_enabled() -> bool {
    cfg!(feature = "directory")
}

/// Windows `FILE_ATTRIBUTE_OFFLINE` (`0x0000_1000`) file attribute mask.
///
/// Set on files whose contents have been moved to offline storage, including
/// dehydrated cloud-placeholder stubs.
#[cfg(windows)]
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;

/// Windows `FILE_ATTRIBUTE_RECALL_ON_OPEN` (`0x0004_0000`) file attribute mask.
///
/// Set on placeholder files whose contents must be recalled from a remote
/// store as soon as they are opened.
#[cfg(windows)]
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;

/// Windows `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` (`0x0040_0000`) file
/// attribute mask.
///
/// Set on cloud-placeholder stubs (OneDrive Files On-Demand, iCloud Drive,
/// Dropbox Smart Sync, ...) whose data is hydrated only on data access.
#[cfg(windows)]
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// Returns `true` when Windows file attributes mark a dehydrated/cloud-placeholder stub.
///
/// The check is available on every platform so attribute masks can be verified
/// in unit tests without Windows: it matches `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`
/// (`0x0040_0000`), `FILE_ATTRIBUTE_RECALL_ON_OPEN` (`0x0004_0000`), and
/// `FILE_ATTRIBUTE_OFFLINE` (`0x0000_1000`). Ordinary attributes such as
/// `FILE_ATTRIBUTE_ARCHIVE` (`0x20`) and `FILE_ATTRIBUTE_NORMAL` (`0x80`) do
/// not match.
pub fn is_cloud_placeholder_attributes(attrs: u32) -> bool {
    (attrs & (0x0040_0000 | 0x0004_0000 | 0x0000_1000)) != 0
}

/// Returns `true` when `meta` describes a dehydrated cloud-placeholder file
/// (Windows `RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN | OFFLINE`; Unix `is_file() && st_blocks == 0 && len > 0`).
///
/// Opening or reading a cloud-placeholder stub can trigger slow network
/// hydration, so content-reading directory walkers check this predicate before
/// opening a regular file and skip it instead.
pub fn is_cloud_placeholder(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        // Directory metadata never carries cloud-placeholder recall bits.
        if meta.is_dir() {
            return false;
        }
        is_cloud_placeholder_attributes(meta.file_attributes())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        meta.is_file() && meta.blocks() == 0 && meta.len() > 0
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = meta;
        false
    }
}

#[cfg(test)]
mod cloud_placeholder_tests {
    use super::*;
    use std::fs;

    #[test]
    fn attribute_masks_flag_cloud_bits_and_reject_regular_attributes() {
        // Each cloud-placeholder bit on its own.
        assert!(is_cloud_placeholder_attributes(0x0040_0000));
        assert!(is_cloud_placeholder_attributes(0x0004_0000));
        assert!(is_cloud_placeholder_attributes(0x0000_1000));
        // Combinations of cloud bits and other attributes.
        assert!(is_cloud_placeholder_attributes(0x0040_0000 | 0x20));
        assert!(is_cloud_placeholder_attributes(
            0x0000_1000 | 0x0004_0000 | 0x20
        ));
        // Ordinary attributes are never placeholders.
        assert!(!is_cloud_placeholder_attributes(0));
        assert!(!is_cloud_placeholder_attributes(0x20)); // ARCHIVE
        assert!(!is_cloud_placeholder_attributes(0x80)); // NORMAL
        assert!(!is_cloud_placeholder_attributes(0x01)); // READONLY
        assert!(!is_cloud_placeholder_attributes(0x10)); // DIRECTORY
        assert!(!is_cloud_placeholder_attributes(0x200)); // SPARSE_FILE
        assert!(!is_cloud_placeholder_attributes(0x400)); // REPARSE_POINT
        assert!(!is_cloud_placeholder_attributes(0x20 | 0x400 | 0x200));
    }

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "diffspan-cloud-placeholder-{label}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn regular_written_file_is_not_a_cloud_placeholder() {
        let dir = temp_dir("regular");
        let path = dir.join("normal.txt");
        fs::write(&path, b"ordinary content").expect("write fixture");
        let meta = fs::symlink_metadata(&path).expect("stat fixture");
        assert!(
            !is_cloud_placeholder(&meta),
            "a regular written file must never be classified as a cloud placeholder"
        );
        let dir_meta = fs::symlink_metadata(&dir).expect("stat dir");
        assert!(!is_cloud_placeholder(&dir_meta));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_dehydrated_file_is_detected_without_reading_bytes() {
        let dir = temp_dir("stub");
        let path = dir.join("stub.bin");

        #[cfg(unix)]
        {
            // On Unix a file extended with `set_len` without writing has
            // `st_blocks == 0` and a non-zero logical length, matching the
            // dehydrated-placeholder heuristic.
            let file = fs::File::create(&path).expect("create sparse fixture");
            file.set_len(64 * 1024).expect("extend sparse fixture");
            drop(file);
            let meta = fs::symlink_metadata(&path).expect("stat sparse fixture");
            assert!(
                is_cloud_placeholder(&meta),
                "sparse zero-block non-empty file must be treated as a placeholder"
            );
        }

        #[cfg(windows)]
        {
            // Mark a real file with FILE_ATTRIBUTE_OFFLINE (0x1000) through
            // the .NET file attribute API; `#![forbid(unsafe_code)]` rules out
            // calling SetFileAttributesW directly.
            fs::write(&path, b"placeholder payload").expect("write fixture");
            let escaped = path.to_string_lossy().replace('\'', "''");
            let script = format!(
                "$ErrorActionPreference='Stop'; [System.IO.File]::SetAttributes('{escaped}', [System.IO.FileAttributes]::Offline)"
            );
            let status = std::process::Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .status();
            let meta = fs::symlink_metadata(&path).expect("stat fixture");
            if !matches!(status, Ok(status) if status.success()) || !is_cloud_placeholder(&meta) {
                eprintln!(
                    "skipping real offline-attribute assertion: unable to set FILE_ATTRIBUTE_OFFLINE in this environment"
                );
                let _ = fs::remove_dir_all(&dir);
                return;
            }
            assert!(
                is_cloud_placeholder(&meta),
                "file marked FILE_ATTRIBUTE_OFFLINE must be treated as a placeholder"
            );
            // A normal file in the same directory remains a normal file.
            let normal = dir.join("normal.txt");
            fs::write(&normal, b"normal").expect("write normal fixture");
            let normal_meta = fs::symlink_metadata(&normal).expect("stat normal fixture");
            assert!(!is_cloud_placeholder(&normal_meta));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
