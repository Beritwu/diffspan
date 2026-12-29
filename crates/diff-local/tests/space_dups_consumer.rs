//! Consumer-side integration tests for physical-identity space accounting
//! and byte-verified duplicate discovery over real on-disk directory trees.
//!
//! Every expectation is derived from the bytes actually written to disk or
//! from the record contents this file constructs; the consumer never trusts
//! aggregate numbers without cross-checking them against per-file truth.

#![forbid(unsafe_code)]

#[cfg(feature = "directory")]
use std::fs;
#[cfg(feature = "directory")]
use std::path::{Path, PathBuf};
#[cfg(feature = "directory")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "directory")]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "directory")]
use diff_core::ContentRevision;
#[cfg(feature = "directory")]
use diff_local::space_dups::{
    compute_space_tree, discover_exact_duplicates, scan_real_directory, DuplicateDisposition,
    PhysicalObjectId, SpaceFileRecord,
};

#[cfg(feature = "directory")]
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "directory")]
struct TempRoot {
    path: PathBuf,
}

#[cfg(feature = "directory")]
impl TempRoot {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let id = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-local-space-dups-{label}-{}-{nonce}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let full = self.path().join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, bytes).unwrap();
    }
}

#[cfg(feature = "directory")]
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(feature = "directory")]
fn read_all(root: &Path, rel: &str) -> Vec<u8> {
    fs::read(root.join(rel)).unwrap()
}

/// True only for the deliberately distinct `b/data.bin` copy in the happy-path
/// fixture; used to prove same-name/different-content files are never promised
/// as reclaimable duplicates.
#[cfg(feature = "directory")]
fn is_reclaimable_member(path: &str, disposition: &DuplicateDisposition) -> bool {
    path == "b/data.bin" && *disposition == DuplicateDisposition::ByteVerifiedDuplicateReclaimable
}

#[cfg(feature = "directory")]
fn synthetic_record(
    rel_path: &str,
    physical_id: Option<(u64, u64)>,
    logical_bytes: u64,
    hint_digest: Option<ContentRevision>,
) -> SpaceFileRecord {
    SpaceFileRecord {
        rel_path: rel_path.to_string(),
        physical_id: physical_id.map(|(volume_id, object_id)| PhysicalObjectId {
            volume_id,
            object_id,
        }),
        logical_bytes,
        allocated_bytes: logical_bytes,
        is_sparse: false,
        unreadable: false,
        symlink_loop: false,
        bytes: None,
        hint_digest,
    }
}

#[cfg(feature = "directory")]
fn unreadable_record(rel_path: &str) -> SpaceFileRecord {
    SpaceFileRecord {
        rel_path: rel_path.to_string(),
        physical_id: None,
        logical_bytes: 0,
        allocated_bytes: 0,
        is_sparse: false,
        unreadable: true,
        symlink_loop: false,
        bytes: None,
        hint_digest: None,
    }
}

/// Consumer happy path: a real nested tree with duplicates, a unique file, and
/// same-named files with different content must produce space and duplicate
/// totals that match the bytes actually on disk.
#[cfg(feature = "directory")]
#[test]
fn space_tree_and_duplicates_match_real_files() {
    let root = TempRoot::new("real-tree");
    let shared_a = b"payload-shared-alpha-0123456789";
    let shared_b = b"payload-shared-alpha-0123456789";
    let a_data = b"a-directory-content-block";
    let b_data = b"b-directory-content-block"; // same length as a_data, different bytes
    let unique = b"unique-file-content-xyz";
    assert_eq!(a_data.len(), b_data.len(), "fixture must pair equal sizes");
    assert_ne!(a_data, b_data, "fixture must differ in content");

    root.write("a/data.bin", a_data);
    root.write("a/shared.bin", shared_a);
    root.write("b/data.bin", b_data);
    root.write("b/nested/shared-copy.bin", shared_b);
    root.write("solo/only.txt", unique);

    let (records, complete) = scan_real_directory(root.path());
    assert!(complete, "plain readable tree must scan completely");
    assert_eq!(records.len(), 5, "every file yields exactly one record");
    assert!(
        records.iter().all(|r| !r.unreadable && !r.symlink_loop),
        "no marker records expected for a clean tree"
    );

    // --- Independent per-file truth from disk, keyed by relative path. ---
    let truth: Vec<(&str, Vec<u8>)> = vec![
        ("a/data.bin", read_all(root.path(), "a/data.bin")),
        ("a/shared.bin", read_all(root.path(), "a/shared.bin")),
        ("b/data.bin", read_all(root.path(), "b/data.bin")),
        (
            "b/nested/shared-copy.bin",
            read_all(root.path(), "b/nested/shared-copy.bin"),
        ),
        ("solo/only.txt", read_all(root.path(), "solo/only.txt")),
    ];
    let mut expected_logical = 0u64;
    for (_, bytes) in &truth {
        expected_logical += bytes.len() as u64;
    }
    let report = compute_space_tree(&records);
    assert!(report.complete);
    assert!(report.unknown_entries.is_empty());
    assert_eq!(report.total_logical_bytes, expected_logical);
    // Distinct non-sparse files carry distinct physical identities, so unique
    // physical bytes equals the sum of OS-reported allocated bytes per file and
    // is accounted on their real volume (not a hardcoded surrogate volume 0).
    let expected_allocated: u64 = records.iter().map(|r| r.allocated_bytes).sum();
    let expected_vol = records[0].physical_id.expect("physical id").volume_id;
    assert_eq!(report.total_unique_physical_bytes, expected_allocated);
    assert_eq!(report.by_volume_physical[&expected_vol], expected_allocated);

    // Per-top-level-directory sums recomputed from the record list itself.
    for dir_name in ["a", "b", "solo"] {
        let dir = report
            .dirs
            .iter()
            .find(|d| d.dir_path == dir_name)
            .unwrap_or_else(|| panic!("directory {dir_name} must be summarized"));
        let mut dir_logical = 0u64;
        let mut dir_allocated = 0u64;
        for rec in &records {
            if rec.rel_path.starts_with(&format!("{dir_name}/")) {
                dir_logical += rec.logical_bytes;
                dir_allocated += rec.allocated_bytes;
            }
        }
        assert_eq!(dir.logical_bytes, dir_logical, "subtree sum for {dir_name}");
        assert_eq!(
            dir.unique_physical_bytes, dir_allocated,
            "no identity sharing expected in {dir_name}"
        );
        assert_eq!(dir.hardlink_shared_bytes, 0);
        assert_eq!(dir.unknown_count, 0);
        assert!(dir.complete);
    }
    assert_eq!(report.dirs.len(), 3);

    // --- Duplicate discovery: real reads, no hint digests. ---
    let base = root.path().to_path_buf();
    let dup_report = discover_exact_duplicates(&records, |rel| {
        fs::read(base.join(rel)).map_err(|e| format!("read failed: {e}"))
    });
    assert!(dup_report.complete);
    assert!(dup_report.unverified_or_drifted.is_empty());
    assert_eq!(
        dup_report.groups.len(),
        1,
        "only the shared content is a duplicate"
    );

    let group = &dup_report.groups[0];
    let expected_shared = shared_a.len() as u64;
    assert_eq!(group.size_bytes, expected_shared);
    let mut member_paths: Vec<&str> = group.members.iter().map(|(p, _)| p.as_str()).collect();
    member_paths.sort_unstable();
    assert_eq!(
        member_paths,
        vec!["a/shared.bin", "b/nested/shared-copy.bin"]
    );
    // Directory enumeration order is not contractual, so the retained original
    // is whichever shared path the scanner saw first; exactly one member of
    // each kind must be present.
    assert!(
        group.retained_original == "a/shared.bin"
            || group.retained_original == "b/nested/shared-copy.bin"
    );
    let retained_count = group
        .members
        .iter()
        .filter(|(_, d)| *d == DuplicateDisposition::LastRetainedOriginal)
        .count();
    let reclaimable_count = group
        .members
        .iter()
        .filter(|(_, d)| *d == DuplicateDisposition::ByteVerifiedDuplicateReclaimable)
        .count();
    assert_eq!(retained_count, 1);
    assert_eq!(reclaimable_count, 1);
    assert_eq!(
        group
            .members
            .iter()
            .find(|(_, d)| *d == DuplicateDisposition::LastRetainedOriginal)
            .map(|(p, _)| p.as_str()),
        Some(group.retained_original.as_str())
    );
    assert_eq!(group.reclaimable_min_bytes, expected_shared);
    assert_eq!(group.reclaimable_max_bytes, expected_shared);
    // B-15: discover_exact_duplicates now computes and records the real
    // full-file BLAKE3 content revision rather than falling back to the
    // empty-input digest.
    assert_eq!(group.content_revision, ContentRevision::of_bytes(shared_a));
    assert_ne!(group.content_revision, ContentRevision::of_bytes(&[]));

    // Same-named files with different bytes must never be conflated, even
    // though `a/data.bin` and `b/data.bin` share a filename and a size.
    for (path, disp) in &group.members {
        assert!(
            !is_reclaimable_member(path, disp),
            "same-name/different-content path {path} must not be reclaimable"
        );
    }
    assert_ne!(
        ContentRevision::of_bytes(a_data),
        ContentRevision::of_bytes(b_data),
        "guard: fixture must exercise different bytes under one filename"
    );
}

/// Consumer failure path: hardlink aliases, fingerprint collisions, and
/// post-scan drift or unreadable candidates must never be promised as
/// reclaimable bytes.
#[cfg(feature = "directory")]
#[test]
fn hardlink_same_name_and_unreadable_never_promise_reclaim() {
    // (a) Two paths sharing one PhysicalObjectId: a hardlink alias reclaims
    //     nothing even though the bytes are byte-identical.
    let alias_records = vec![
        synthetic_record("h/one.bin", Some((1, 9)), 16, None),
        synthetic_record("h/two.bin", Some((1, 9)), 16, None),
    ];
    let alias_report = discover_exact_duplicates(&alias_records, |_| Ok(vec![7u8; 16]));
    assert!(alias_report.complete);
    assert_eq!(alias_report.groups.len(), 1);
    let alias_group = &alias_report.groups[0];
    assert!(
        alias_group.retained_original == "h/one.bin"
            || alias_group.retained_original == "h/two.bin"
    );
    assert_eq!(
        alias_group
            .members
            .iter()
            .filter(|(_, d)| *d == DuplicateDisposition::HardlinkAliasNoReclaim)
            .count(),
        1,
        "shared object id must surface exactly one non-reclaiming alias"
    );
    assert_eq!(
        alias_group
            .members
            .iter()
            .filter(|(_, d)| *d == DuplicateDisposition::LastRetainedOriginal)
            .count(),
        1
    );
    assert_eq!(alias_group.reclaimable_min_bytes, 0);
    assert_eq!(alias_group.reclaimable_max_bytes, 0);
    // Space accounting agrees: one allocation, two logical paths.
    let tree = compute_space_tree(&alias_records);
    assert_eq!(tree.total_logical_bytes, 32);
    assert_eq!(tree.total_unique_physical_bytes, 16);

    // (b) Hint-digest collision: equal sizes and one shared fingerprint hint
    //     over genuinely different bytes must be refused grouping.
    let collision_hint = ContentRevision::of_bytes(b"shared-hint-material");
    let collision_records = vec![
        synthetic_record("c/a.bin", Some((1, 1)), 8, Some(collision_hint.clone())),
        synthetic_record("c/b.bin", Some((1, 2)), 8, Some(collision_hint)),
    ];
    let collision_report = discover_exact_duplicates(&collision_records, |rel| {
        if rel.ends_with("a.bin") {
            Ok(b"AAAAAAAA".to_vec())
        } else {
            Ok(b"BBBBBBBB".to_vec())
        }
    });
    assert!(collision_report.complete);
    assert_eq!(collision_report.groups.len(), 1);
    let collision_group = &collision_report.groups[0];
    assert!(collision_group
        .members
        .iter()
        .all(|(_, d)| *d == DuplicateDisposition::SuspectedFingerprintCollision));
    assert_eq!(collision_group.reclaimable_min_bytes, 0);
    assert_eq!(collision_group.reclaimable_max_bytes, 0);

    // (c1) Post-scan drift: a candidate whose bytes changed length after the
    //      scan is unverified and never reclaimable.
    let drift_records = vec![
        synthetic_record("d/a.bin", Some((1, 3)), 5, None),
        synthetic_record("d/b.bin", Some((1, 4)), 5, None),
    ];
    let drift_report = discover_exact_duplicates(&drift_records, |rel| {
        if rel.ends_with("a.bin") {
            Ok(b"abcde".to_vec())
        } else {
            Ok(b"replaced-after-scan-with-longer-content".to_vec())
        }
    });
    assert!(!drift_report.complete, "drift forces an incomplete report");
    assert_eq!(drift_report.groups.len(), 0, "no group may survive drift");
    assert_eq!(drift_report.unverified_or_drifted.len(), 1);
    assert!(drift_report.unverified_or_drifted[0].contains("d/b.bin"));
    assert!(drift_report
        .unverified_or_drifted
        .iter()
        .all(|p| !p.starts_with("h/")));

    // (c2) Read error: the closure fails on a same-size candidate.
    let err_records = vec![
        synthetic_record("e/a.bin", Some((1, 5)), 5, None),
        synthetic_record("e/b.bin", Some((1, 6)), 5, None),
    ];
    let err_report = discover_exact_duplicates(&err_records, |rel| {
        if rel.ends_with("b.bin") {
            Err("permission denied after scan".to_string())
        } else {
            Ok(b"abcde".to_vec())
        }
    });
    assert!(!err_report.complete);
    assert!(err_report.groups.is_empty());
    assert_eq!(err_report.unverified_or_drifted.len(), 1);
    assert!(err_report.unverified_or_drifted[0].contains("e/b.bin"));

    // (c3) Unreadable marker record: never enters a group, always unverified.
    let mixed = vec![
        synthetic_record("m/a.bin", Some((1, 7)), 5, None),
        synthetic_record("m/b.bin", Some((1, 8)), 5, None),
        unreadable_record("m/bad.bin"),
    ];
    let mixed_report = discover_exact_duplicates(&mixed, |_| Ok(b"abcde".to_vec()));
    assert!(!mixed_report.complete);
    assert!(
        mixed_report
            .unverified_or_drifted
            .iter()
            .any(|p| p == "m/bad.bin"),
        "unreadable candidate must be surfaced, not hidden"
    );
    // Even when a valid group exists alongside, the unreadable path is never
    // listed as a member; every member belongs to the verified identical
    // content and none is the drifted/unreadable candidate.
    for group in &mixed_report.groups {
        for (path, _) in &group.members {
            assert_ne!(
                path, "m/bad.bin",
                "unreadable path must never join a duplicate group"
            );
            assert!(
                path == "m/a.bin" || path == "m/b.bin",
                "unexpected member {path} in mixed-scenario group"
            );
        }
    }
    // The two readable members are byte-identical here, so any emitted group
    // is a genuine duplicate pair; reclaimability of those members is allowed
    // because they were read and verified, unlike the unreadable path above.
    if let Some(group) = mixed_report.groups.first() {
        assert_eq!(group.members.len(), 2);
        let mut dispositions: Vec<&DuplicateDisposition> =
            group.members.iter().map(|(_, d)| d).collect();
        dispositions.sort_by_key(|d| format!("{d:?}"));
        assert_eq!(
            dispositions,
            vec![
                &DuplicateDisposition::ByteVerifiedDuplicateReclaimable,
                &DuplicateDisposition::LastRetainedOriginal,
            ]
        );
    }
}

/// Best-effort materialization of a dehydrated cloud-placeholder stub for
/// `path`. Returns `true` only when `diff_local::is_cloud_placeholder`
/// recognizes the resulting metadata; platforms without a configurable
/// placeholder flag skip the test.
#[cfg(feature = "directory")]
fn create_dehydrated_placeholder(path: &Path, logical_len: u64) -> bool {
    let _ = logical_len;
    #[cfg(unix)]
    {
        let file = fs::File::create(path).expect("create sparse stub");
        file.set_len(logical_len).expect("extend sparse stub");
        drop(file);
    }
    #[cfg(windows)]
    {
        fs::write(path, b"placeholder").expect("write stub fixture");
        let escaped = path.to_string_lossy().replace('\'', "''");
        let script = format!(
            "$ErrorActionPreference='Stop'; [System.IO.File]::SetAttributes('{escaped}', [System.IO.FileAttributes]::Offline)"
        );
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status();
    }
    fs::symlink_metadata(path)
        .map(|meta| diff_local::is_cloud_placeholder(&meta))
        .unwrap_or(false)
}

/// Consumer edge case: a dehydrated cloud-placeholder stub alongside two
/// identical normal files must be skipped cleanly. It must neither be opened
/// (chmod 0o000 guard on Unix) nor misclassified as a symlink loop, and the
/// normal duplicate pair must still verify completely.
#[cfg(feature = "directory")]
#[test]
fn cloud_placeholder_stub_is_skipped_without_symlink_loop_or_hydration() {
    let root = TempRoot::new("cloud-placeholder");
    let shared = b"identical payload for duplicate verification";
    root.write("a.bin", shared);
    root.write("b.bin", shared);
    let stub_path = root.path().join("cloud-stub.bin");
    if !create_dehydrated_placeholder(&stub_path, 64 * 1024) {
        eprintln!(
            "skipping cloud-placeholder consumer test: cannot materialize a dehydrated placeholder on this filesystem"
        );
        return;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Prove scan and duplicate verification never open the stub bytes.
        fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o000))
            .expect("remove read permission from stub");
    }

    let (records, complete) = scan_real_directory(root.path());
    assert!(
        complete,
        "skipping a cloud placeholder must not mark the scan incomplete"
    );
    assert!(
        !records.iter().any(|r| r.symlink_loop),
        "cloud-placeholder recall/reparse attributes must not be misreported as symlink_loop"
    );
    assert!(
        !records.iter().any(|r| r.rel_path == "cloud-stub.bin"),
        "dehydrated cloud placeholder must be skipped cleanly without hydration"
    );
    assert_eq!(records.len(), 2);
    let a = records
        .iter()
        .find(|r| r.rel_path == "a.bin")
        .expect("a.bin record");
    let b = records
        .iter()
        .find(|r| r.rel_path == "b.bin")
        .expect("b.bin record");
    assert_eq!(a.logical_bytes, shared.len() as u64);
    assert_eq!(b.logical_bytes, shared.len() as u64);
    assert!(!a.unreadable && !a.symlink_loop);
    assert!(!b.unreadable && !b.symlink_loop);

    let base = root.path().to_path_buf();
    let dup_report = discover_exact_duplicates(&records, |rel| {
        if rel == "cloud-stub.bin" {
            return Err("cloud-stub.bin must never be read".to_string());
        }
        fs::read(base.join(rel)).map_err(|err| format!("read failed: {err}"))
    });

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o644)).ok();
    }

    assert!(
        dup_report.complete,
        "a.bin and b.bin must verify cleanly: {:?}",
        dup_report.unverified_or_drifted
    );
    assert!(dup_report.unverified_or_drifted.is_empty());
    assert_eq!(dup_report.groups.len(), 1);
    let group = &dup_report.groups[0];
    assert_eq!(group.size_bytes, shared.len() as u64);
    let mut member_paths: Vec<&str> = group.members.iter().map(|(p, _)| p.as_str()).collect();
    member_paths.sort_unstable();
    assert_eq!(member_paths, vec!["a.bin", "b.bin"]);
}

/// Directory-feature-off contract: both consumer entry points exist and the
/// library cleanly reports that no directory scanning is compiled in.
#[cfg(not(feature = "directory"))]
#[test]
fn space_tree_and_duplicates_match_real_files() {
    assert!(
        !diff_local::directory_feature_enabled(),
        "the directory-gated consumer test must only compile with the feature off"
    );
}

/// Directory-feature-off contract: failure-path assertions hold trivially when
/// the directory layer is absent.
#[cfg(not(feature = "directory"))]
#[test]
fn hardlink_same_name_and_unreadable_never_promise_reclaim() {
    assert!(
        !diff_local::directory_feature_enabled(),
        "the directory-gated failure test must only compile with the feature off"
    );
}

#[cfg(all(feature = "directory", windows))]
mod p0_02_ntfs_tests {

    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use diff_local::identity::{
        resolve_contained_identities, CasePolicy, IdentityStatus, UnicodePolicy,
    };
    use diff_local::space_dups::{
        compute_space_tree, discover_exact_duplicates, scan_real_directory, DuplicateDisposition,
    };

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    /// Self-cleaning unique temporary directory for one test.
    struct TempRoot {
        path: PathBuf,
    }

    impl TempRoot {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let id = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "diff-local-p0-02-{label}-{}-{nonce}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp root");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// Run one `fsutil sparse` subcommand, reporting whether it succeeded.
    fn run_fsutil_sparse(subcommand: &str, path: &Path, extra: &[&str]) -> bool {
        let mut command = std::process::Command::new("fsutil");
        command.arg("sparse").arg(subcommand).arg(path);
        for arg in extra {
            command.arg(arg);
        }
        matches!(command.status(), Ok(status) if status.success())
    }

    /// Positive scenario: a file and its hardlink are distinct paths to one NTFS
    /// physical object. Identity resolution, space accounting, and duplicate
    /// discovery must all agree and promise zero reclaimable bytes.
    #[test]
    fn ntfs_hardlink_shares_identity_and_reclaims_nothing() {
        let root = TempRoot::new("hardlink");
        let payload = vec![b'H'; 8192];
        let original = root.path().join("original.bin");
        let alias = root.path().join("alias.bin");
        fs::write(&original, &payload).expect("write original");
        fs::hard_link(&original, &alias).expect("create hardlink");

        // --- Producer: scan_real_directory reports real NTFS identity. ---
        let (records, complete) = scan_real_directory(root.path());
        assert!(complete, "clean hardlink fixture must scan completely");
        assert_eq!(records.len(), 2, "both hardlink paths must be recorded");

        let original_rec = records
            .iter()
            .find(|rec| rec.rel_path == "original.bin")
            .expect("original record");
        let alias_rec = records
            .iter()
            .find(|rec| rec.rel_path == "alias.bin")
            .expect("alias record");

        let logical = payload.len() as u64;
        assert_eq!(original_rec.logical_bytes, logical);
        assert_eq!(alias_rec.logical_bytes, logical);

        let original_pid = original_rec
            .physical_id
            .expect("Windows scan must report a physical identity");
        let alias_pid = alias_rec
            .physical_id
            .expect("Windows scan must report a physical identity for the alias");
        assert_ne!(
            original_pid.volume_id, 0,
            "real NTFS volume serial number must be non-zero"
        );
        assert_eq!(
            original_pid, alias_pid,
            "hardlink paths must share volume_id and object_id"
        );
        assert_eq!(
            original_rec.allocated_bytes, alias_rec.allocated_bytes,
            "hardlink paths must report one allocation size"
        );

        // --- Space accounting: physical bytes counted exactly once. ---
        let tree = compute_space_tree(&records);
        assert!(tree.complete);
        assert_eq!(tree.total_logical_bytes, logical * 2);
        assert_eq!(
            tree.total_unique_physical_bytes, original_rec.allocated_bytes,
            "physical allocation must count once across hardlink aliases"
        );
        assert_eq!(
            tree.by_volume_physical.get(&original_pid.volume_id),
            Some(&original_rec.allocated_bytes)
        );
        let root_dir = tree
            .dirs
            .iter()
            .find(|dir| dir.dir_path == "<root>")
            .expect("root directory summary");
        assert_eq!(root_dir.logical_bytes, logical * 2);
        assert_eq!(root_dir.unique_physical_bytes, original_rec.allocated_bytes);
        assert_eq!(root_dir.hardlink_shared_bytes, original_rec.allocated_bytes);
        assert_eq!(root_dir.unknown_count, 0);
        assert!(root_dir.complete);

        // --- Duplicate discovery: verified bytes, but nothing is reclaimable. ---
        let dup_report = discover_exact_duplicates(&records, |rel| {
            fs::read(root.path().join(rel)).map_err(|err| format!("read failed: {err}"))
        });
        assert!(dup_report.complete);
        assert!(dup_report.unverified_or_drifted.is_empty());
        assert_eq!(dup_report.groups.len(), 1);
        let group = &dup_report.groups[0];
        assert_eq!(group.size_bytes, logical);
        assert_eq!(group.reclaimable_min_bytes, 0);
        assert_eq!(group.reclaimable_max_bytes, 0);

        let retained_count = group
            .members
            .iter()
            .filter(|(_, disposition)| *disposition == DuplicateDisposition::LastRetainedOriginal)
            .count();
        let alias_count = group
            .members
            .iter()
            .filter(|(_, disposition)| *disposition == DuplicateDisposition::HardlinkAliasNoReclaim)
            .count();
        let reclaimable_count = group
            .members
            .iter()
            .filter(|(_, disposition)| {
                *disposition == DuplicateDisposition::ByteVerifiedDuplicateReclaimable
            })
            .count();
        assert_eq!(retained_count, 1);
        assert_eq!(alias_count, 1);
        assert_eq!(reclaimable_count, 0);

        // --- Identity resolution: object_aliases groups both paths, 0 bytes read. ---
        let identity_report = resolve_contained_identities(
            root.path(),
            CasePolicy::Sensitive,
            UnicodePolicy::ExactCodepoints,
        )
        .expect("resolve identities");
        assert_eq!(identity_report.entries.len(), 2);
        assert!(identity_report
            .entries
            .iter()
            .all(|entry| entry.status == IdentityStatus::Resolved));
        assert!(
            identity_report
                .entries
                .iter()
                .all(|entry| entry.target_bytes_read == 0),
            "identity scan must never read file content bytes"
        );

        let key_original = identity_report
            .entries
            .iter()
            .find(|entry| entry.raw_rel == "original.bin")
            .expect("original identity entry")
            .object_key
            .clone();
        let key_alias = identity_report
            .entries
            .iter()
            .find(|entry| entry.raw_rel == "alias.bin")
            .expect("alias identity entry")
            .object_key
            .clone();
        assert!(
            key_original.is_some(),
            "Windows identity scan must expose an NTFS object key"
        );
        assert_eq!(
            key_original, key_alias,
            "hardlink paths must share the same identity object key"
        );
        assert_eq!(
            identity_report.object_aliases.len(),
            1,
            "the hardlink pair must be reported as one alias group"
        );
        let alias_group = &identity_report.object_aliases[0];
        assert_eq!(Some(alias_group.object_key.clone()), key_original);
        let mut paths = alias_group.raw_paths.clone();
        paths.sort();
        assert_eq!(
            paths,
            vec!["alias.bin".to_string(), "original.bin".to_string()]
        );
    }

    /// Failure/edge scenario on a real NTFS sparse file: logical length is one
    /// mebibyte while allocation is strictly smaller, and the sparse attribute is
    /// surfaced.
    #[test]
    fn ntfs_sparse_file_reports_sparse_flag_and_smaller_allocation() {
        const LOGICAL: u64 = 1_048_576;
        let root = TempRoot::new("sparse");
        let sparse_path = root.path().join("sparse.bin");
        fs::File::create(&sparse_path).expect("create sparse file");
        {
            let file = fs::OpenOptions::new()
                .write(true)
                .open(&sparse_path)
                .expect("open sparse file for resize");
            file.set_len(LOGICAL).expect("set logical length");
        }

        if !run_fsutil_sparse("setflag", &sparse_path, &[]) {
            eprintln!("skipping sparse test: fsutil sparse setflag failed on this filesystem");
            return;
        }
        if !run_fsutil_sparse("setrange", &sparse_path, &["0", "1048576"]) {
            eprintln!("skipping sparse test: fsutil sparse setrange failed on this filesystem");
            return;
        }

        let (records, complete) = scan_real_directory(root.path());
        assert!(complete, "clean sparse fixture must scan completely");
        assert_eq!(records.len(), 1);
        let rec = &records[0];
        assert_eq!(rec.rel_path, "sparse.bin");
        assert_eq!(rec.logical_bytes, LOGICAL);
        assert!(rec.is_sparse, "NTFS sparse attribute must be reported");
        assert!(
            rec.allocated_bytes < rec.logical_bytes,
            "sparse allocation {} must be below logical size {}",
            rec.allocated_bytes,
            rec.logical_bytes
        );
        let pid = rec
            .physical_id
            .expect("sparse file must still report a physical identity");
        assert_ne!(pid.volume_id, 0, "real NTFS volume serial must be non-zero");

        let tree = compute_space_tree(&records);
        assert!(tree.complete);
        assert_eq!(tree.total_logical_bytes, LOGICAL);
        assert_eq!(tree.total_unique_physical_bytes, rec.allocated_bytes);
        let root_dir = tree
            .dirs
            .iter()
            .find(|dir| dir.dir_path == "<root>")
            .expect("root directory summary");
        assert_eq!(root_dir.logical_bytes, LOGICAL);
        assert_eq!(root_dir.unique_physical_bytes, rec.allocated_bytes);
        assert_eq!(
            root_dir.sparse_logical_minus_allocated,
            LOGICAL - rec.allocated_bytes
        );
    }
}
