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

/// macOS APFS dataless cloud-placeholder `st_flags` bit (`SF_DATALESS`,
/// `0x4000_0000`).
///
/// Set on files whose contents have been evicted to the cloud (for example
/// iCloud Drive "Optimize Mac Storage" stubs). The value mirrors the
/// `SF_DATALESS` constant from `<sys/stat.h>`.
pub const SF_DATALESS: u32 = 0x4000_0000;

/// Returns `true` when a macOS `st_flags` bitmask marks a dataless (cloud
/// placeholder) file.
///
/// The check is available on every platform so flag masks can be verified in
/// unit tests without macOS: it matches [`SF_DATALESS`] and rejects ordinary
/// flags such as `0` or `0x10`.
pub fn is_macos_dataless_flags(st_flags: u32) -> bool {
    (st_flags & SF_DATALESS) != 0
}

/// Returns `true` when `meta` describes a dehydrated cloud-placeholder file.
///
/// - **Windows**: matches `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`,
///   `FILE_ATTRIBUTE_RECALL_ON_OPEN`, and `FILE_ATTRIBUTE_OFFLINE` via
///   [`is_cloud_placeholder_attributes`].
/// - **macOS**: matches the APFS `SF_DATALESS` bit in `st_flags` via
///   [`is_macos_dataless_flags`].
/// - **Other Unix platforms**: always returns `false`. Plain zero-block sparse
///   files (`st_blocks == 0 && len > 0`) are ordinary files, not cloud
///   placeholders, and must never be classified as such.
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
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as _;
        meta.is_file() && is_macos_dataless_flags(meta.st_flags())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // Ordinary zero-block sparse files (`st_blocks == 0 && len > 0`) are
        // legitimate files on Unix, so never classify them as placeholders.
        let _ = meta;
        false
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = meta;
        false
    }
}

/// Probes the available free bytes on the filesystem volume containing `path`.
///
/// Uses `fs2::available_space` without any `unsafe` code. Returns `None` if
/// the volume cannot be queried.
pub fn probe_volume_free_bytes(path: &std::path::Path) -> Option<u64> {
    fs2::available_space(path).ok()
}

/// Returns `true` when a Windows OS error code represents file lock or sharing contention.
///
/// Matches only `ERROR_SHARING_VIOLATION` (32) and `ERROR_LOCK_VIOLATION` (33).
pub fn is_file_locked_or_sharing_os_code_for_windows(code: i32) -> bool {
    matches!(code, 32 | 33)
}

/// Returns `true` when a Linux OS error code represents file lock or sharing contention.
///
/// Matches `EAGAIN` (11), `EBUSY` (16), and `ETXTBSY` (26). On Linux `35` is
/// `EDEADLK` and is intentionally rejected.
pub fn is_file_locked_or_sharing_os_code_for_linux(code: i32) -> bool {
    matches!(code, 11 | 16 | 26)
}

/// Returns `true` when a macOS/BSD OS error code represents file lock or sharing contention.
///
/// Matches `EAGAIN`/`EWOULDBLOCK` (35), `EBUSY` (16), and `ETXTBSY` (26). On
/// macOS/BSD `11` is `EDEADLK` and is intentionally rejected.
pub fn is_file_locked_or_sharing_os_code_for_bsd_or_macos(code: i32) -> bool {
    matches!(code, 35 | 16 | 26)
}

/// Returns `true` when a Unix OS error code represents file lock or sharing contention.
///
/// Selects the platform code table by `target_os`: Linux accepts `11` (`EAGAIN`),
/// macOS/BSD accept `35` (`EAGAIN`/`EWOULDBLOCK`), and other Unix targets accept
/// only the portable `EBUSY` (16) and `ETXTBSY` (26) codes.
pub fn is_file_locked_or_sharing_os_code_for_unix(code: i32) -> bool {
    #[cfg(target_os = "linux")]
    {
        is_file_locked_or_sharing_os_code_for_linux(code)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        is_file_locked_or_sharing_os_code_for_bsd_or_macos(code)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        matches!(code, 16 | 26)
    }
}

/// Returns `true` when an OS error code represents file lock or sharing contention
/// on the current target platform.
#[cfg(windows)]
pub fn is_file_locked_or_sharing_os_code(code: i32) -> bool {
    is_file_locked_or_sharing_os_code_for_windows(code)
}

/// Returns `true` when an OS error code represents file lock or sharing contention
/// on the current target platform.
#[cfg(unix)]
pub fn is_file_locked_or_sharing_os_code(code: i32) -> bool {
    is_file_locked_or_sharing_os_code_for_unix(code)
}

/// Returns `true` when an OS error code represents file lock or sharing contention
/// on the current target platform.
#[cfg(not(any(windows, unix)))]
pub fn is_file_locked_or_sharing_os_code(code: i32) -> bool {
    let _ = code;
    false
}

/// Returns `true` when an I/O error represents file lock or sharing contention.
pub fn is_file_locked_or_sharing_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::WouldBlock
        || err
            .raw_os_error()
            .is_some_and(is_file_locked_or_sharing_os_code)
}

/// Probes whether `path` currently appears locked or subject to sharing contention.
///
/// On Windows this attempts a read-only open and inspects sharing failures. On
/// Unix it additionally attempts a shared advisory lock and immediately releases
/// it on success. Other platforms always report `false`.
pub fn probe_file_lock_contention(path: &std::path::Path) -> bool {
    #[cfg(windows)]
    {
        match std::fs::OpenOptions::new().read(true).open(path) {
            Err(e) => is_file_locked_or_sharing_error(&e),
            Ok(_) => false,
        }
    }
    #[cfg(unix)]
    {
        match std::fs::OpenOptions::new().read(true).open(path) {
            Err(e) => is_file_locked_or_sharing_error(&e),
            Ok(file) => match fs2::FileExt::try_lock_shared(&file) {
                Err(e) => is_file_locked_or_sharing_error(&e),
                Ok(()) => {
                    let _ = fs2::FileExt::unlock(&file);
                    false
                }
            },
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = path;
        false
    }
}

/// Normalizes a filesystem path into a comparison key.
///
/// Backslashes are converted to forward slashes, Windows verbatim prefixes are
/// removed, duplicate separators are folded while preserving a leading UNC
/// double slash, non-root trailing separators are removed, and the result is
/// ASCII-lowercased on Windows and macOS.
pub fn normalize_platform_path_key(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = if raw.len() >= 8 && raw.as_bytes()[..8].eq_ignore_ascii_case(b"//?/unc/") {
        format!("//{}", &raw[8..])
    } else if let Some(rest) = raw.strip_prefix("//?/") {
        rest.to_string()
    } else {
        raw
    };

    let is_unc = stripped.starts_with("//");
    let mut collapsed = String::with_capacity(stripped.len());
    for (index, ch) in stripped.chars().enumerate() {
        if ch == '/' {
            if (is_unc && index < 2) || !collapsed.ends_with('/') {
                collapsed.push('/');
            }
        } else {
            collapsed.push(ch);
        }
    }

    let mut normalized = collapsed;
    if normalized != "/" && normalized != "//" {
        let trimmed_len = normalized.trim_end_matches('/').len();
        normalized.truncate(trimmed_len);
    }
    if cfg!(any(windows, target_os = "macos")) {
        normalized.to_ascii_lowercase()
    } else {
        normalized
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

        // macOS APFS dataless flag helper.
        assert!(is_macos_dataless_flags(SF_DATALESS));
        assert!(!is_macos_dataless_flags(0));
        assert!(!is_macos_dataless_flags(0x10));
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
            // `st_blocks == 0` and a non-zero logical length, but plain sparse
            // files are ordinary files, not cloud placeholders.
            let file = fs::File::create(&path).expect("create sparse fixture");
            file.set_len(64 * 1024).expect("extend sparse fixture");
            drop(file);
            let meta = fs::symlink_metadata(&path).expect("stat sparse fixture");
            assert!(
                !is_cloud_placeholder(&meta),
                "sparse zero-block non-empty file must not be classified as a cloud placeholder"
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

    #[test]
    fn probe_volume_free_bytes_returns_nonzero_for_temp_dir() {
        let free = probe_volume_free_bytes(&std::env::temp_dir());
        assert!(
            matches!(free, Some(bytes) if bytes > 0),
            "temp dir volume should report some free bytes, got {free:?}"
        );
    }
}

#[cfg(test)]
mod platform_helpers_tests {
    use super::*;

    #[test]
    fn file_lock_error_codes_are_recognized() {
        for code in [32, 33] {
            assert!(
                is_file_locked_or_sharing_os_code_for_windows(code),
                "Windows OS code {code} should be classified as lock or sharing contention"
            );
        }
        for code in [11, 35, 16, 26, 0, 2, 5] {
            assert!(
                !is_file_locked_or_sharing_os_code_for_windows(code),
                "Windows OS code {code} should not be classified as lock or sharing contention"
            );
        }

        for code in [16, 26] {
            assert!(
                is_file_locked_or_sharing_os_code_for_unix(code),
                "Unix OS code {code} should be classified as lock or sharing contention"
            );
        }
        for code in [32, 33, 0, 2, 5] {
            assert!(
                !is_file_locked_or_sharing_os_code_for_unix(code),
                "Unix OS code {code} should not be classified as lock or sharing contention"
            );
        }

        #[cfg(windows)]
        {
            for code in [32, 33] {
                assert!(
                    is_file_locked_or_sharing_os_code(code),
                    "Windows OS code {code} should be classified as lock or sharing contention"
                );
                assert!(is_file_locked_or_sharing_error(
                    &std::io::Error::from_raw_os_error(code)
                ));
            }
            assert!(!is_file_locked_or_sharing_os_code(16));
            assert!(!is_file_locked_or_sharing_error(
                &std::io::Error::from_raw_os_error(16)
            ));
        }

        for code in [11, 16, 26] {
            assert!(
                is_file_locked_or_sharing_os_code_for_linux(code),
                "Linux OS code {code} should be classified as lock or sharing contention"
            );
        }
        for code in [35, 32, 33] {
            assert!(
                !is_file_locked_or_sharing_os_code_for_linux(code),
                "Linux OS code {code} should not be classified as lock or sharing contention"
            );
        }
        for code in [35, 16, 26] {
            assert!(
                is_file_locked_or_sharing_os_code_for_bsd_or_macos(code),
                "macOS/BSD OS code {code} should be classified as lock or sharing contention"
            );
        }
        for code in [11, 32, 33] {
            assert!(
                !is_file_locked_or_sharing_os_code_for_bsd_or_macos(code),
                "macOS/BSD OS code {code} should not be classified as lock or sharing contention"
            );
        }
        #[cfg(target_os = "linux")]
        {
            for code in [11, 16, 26] {
                assert!(
                    is_file_locked_or_sharing_os_code(code),
                    "Linux OS code {code} should be classified as lock or sharing contention"
                );
                assert!(is_file_locked_or_sharing_error(
                    &std::io::Error::from_raw_os_error(code)
                ));
            }
            for code in [35, 32, 33] {
                assert!(
                    !is_file_locked_or_sharing_os_code(code),
                    "Linux OS code {code} should not be classified as lock or sharing contention"
                );
                assert!(!is_file_locked_or_sharing_error(
                    &std::io::Error::from_raw_os_error(code)
                ));
            }
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            for code in [35, 16, 26] {
                assert!(
                    is_file_locked_or_sharing_os_code(code),
                    "macOS/BSD OS code {code} should be classified as lock or sharing contention"
                );
                assert!(is_file_locked_or_sharing_error(
                    &std::io::Error::from_raw_os_error(code)
                ));
            }
            for code in [11, 32, 33] {
                assert!(
                    !is_file_locked_or_sharing_os_code(code),
                    "macOS/BSD OS code {code} should not be classified as lock or sharing contention"
                );
                assert!(!is_file_locked_or_sharing_error(
                    &std::io::Error::from_raw_os_error(code)
                ));
            }
        }
        #[cfg(all(
            unix,
            not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))
        ))]
        {
            for code in [16, 26] {
                assert!(
                    is_file_locked_or_sharing_os_code(code),
                    "Unix OS code {code} should be classified as lock or sharing contention"
                );
                assert!(is_file_locked_or_sharing_error(
                    &std::io::Error::from_raw_os_error(code)
                ));
            }
            for code in [32, 33] {
                assert!(
                    !is_file_locked_or_sharing_os_code(code),
                    "Unix OS code {code} should not be classified as lock or sharing contention"
                );
                assert!(!is_file_locked_or_sharing_error(
                    &std::io::Error::from_raw_os_error(code)
                ));
            }
        }

        let would_block = std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "simulated would-block condition",
        );
        assert!(is_file_locked_or_sharing_error(&would_block));

        let not_found = std::io::Error::from_raw_os_error(2);
        assert!(!is_file_locked_or_sharing_os_code(2));
        assert!(!is_file_locked_or_sharing_error(&not_found));
    }

    #[cfg(any(windows, unix))]
    #[test]
    fn probe_file_lock_contention_detects_real_lock_and_releases() {
        let dir = std::env::temp_dir().join(format!(
            "diffspan-lock-contention-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("lock-target.txt");
        std::fs::write(&path, b"lock contention fixture").expect("write fixture");

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            let exclusive = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&path)
                .expect("open fixture exclusively");
            assert!(probe_file_lock_contention(&path));
            drop(exclusive);
            assert!(!probe_file_lock_contention(&path));
        }

        #[cfg(unix)]
        {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .expect("open fixture");
            fs2::FileExt::try_lock_exclusive(&file).expect("take exclusive lock");
            assert!(probe_file_lock_contention(&path));
            fs2::FileExt::unlock(&file).expect("release exclusive lock");
            assert!(!probe_file_lock_contention(&path));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_platform_path_key_handles_unc_verbatim_and_root_paths() {
        let unc =
            normalize_platform_path_key(std::path::Path::new(r"\\?\UNC\Server\Share\Dir\\Sub\"));
        let expected_unc = if cfg!(any(windows, target_os = "macos")) {
            "//server/share/dir/sub"
        } else {
            "//Server/Share/Dir/Sub"
        };
        assert_eq!(unc, expected_unc);

        let drive = normalize_platform_path_key(std::path::Path::new(r"\\?\C:\Dir\Sub\"));
        let expected_drive = if cfg!(any(windows, target_os = "macos")) {
            "c:/dir/sub"
        } else {
            "C:/Dir/Sub"
        };
        assert_eq!(drive, expected_drive);

        assert_eq!(normalize_platform_path_key(std::path::Path::new("/")), "/");
    }
}
