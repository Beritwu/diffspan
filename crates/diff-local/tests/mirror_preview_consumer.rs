//! Consumer verification for the read-only directional mirror preview.
//!
//! These tests exercise `plan_directional_mirror` against real on-disk trees
//! materialized under unique temp subdirectories: mode classification,
//! exclusion rules, left/right swap independence, blocking preflight risks,
//! and the guarantee that the preview never mutates either root.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use diff_core::ContentRevision;
use diff_local::mirror_preview::{
    plan_directional_mirror, ColdStubEntry, MirrorMode, MirrorPlanReport, MirrorRuleOptions,
    PlannedOpKind, PreflightRiskKind,
};

/// Monotonic counter so concurrent test runs never share a temp subdirectory.
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Create a unique, empty temp subdirectory pair for one scenario.
fn make_roots(label: &str) -> (PathBuf, PathBuf) {
    let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "diffspan-mirror-preview-{label}-{}-{seq}",
        std::process::id()
    ));
    let source = base.join("source");
    let dest = base.join("dest");
    fs::create_dir_all(&source).expect("create source root");
    fs::create_dir_all(&dest).expect("create dest root");
    (source, dest)
}

/// Write a file with its parent directories created, content taken verbatim.
fn write_file(root: &Path, rel_path: &str, content: &[u8]) {
    let path = root.join(rel_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent directories");
    }
    fs::write(&path, content).expect("write fixture file");
}

/// Build default rule options for a mode, with no capacity or manifest hints.
fn options(mode: MirrorMode) -> MirrorRuleOptions {
    MirrorRuleOptions {
        mode,
        exclude_prefixes: Vec::new(),
        include_extensions: Vec::new(),
        available_dest_bytes: None,
        expected_source_manifest: None,
        expected_dest_manifest: None,
    }
}

/// Snapshot `(relative path -> bytes, file count, total bytes)` for a root.
fn snapshot(root: &Path) -> (BTreeMap<String, Vec<u8>>, usize, u64) {
    let mut map = BTreeMap::new();
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("enumerate snapshot root") {
            let entry = entry.expect("read snapshot entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let bytes = fs::read(&path).expect("read snapshot bytes");
                total += bytes.len() as u64;
                let rel = path
                    .strip_prefix(root)
                    .expect("snapshot path under root")
                    .to_string_lossy()
                    .replace('\\', "/");
                map.insert(rel, bytes);
            }
        }
    }
    let count = map.len();
    (map, count, total)
}

/// Assert the preview report changed nothing on disk and claims zero writes.
fn assert_read_only(
    report: &MirrorPlanReport,
    before: &BTreeMap<String, Vec<u8>>,
    after: &BTreeMap<String, Vec<u8>>,
) {
    assert_eq!(report.writes_performed, 0, "preview must never write");
    assert_eq!(*before, *after, "preview must not touch any root bytes");
}

/// Find the planned op for one relative path, panicking when absent.
fn op_for<'a>(report: &'a MirrorPlanReport, rel_path: &str) -> &'a PlannedOpKind {
    &report
        .items
        .iter()
        .find(|item| item.rel_path == rel_path)
        .unwrap_or_else(|| panic!("no planned item for '{rel_path}'"))
        .op
}

/// Best-effort materialization of a dehydrated cloud-placeholder stub for
/// `path` using `FILE_ATTRIBUTE_OFFLINE` on Windows; returns `false` when the
/// platform cannot represent a placeholder stub.
fn create_cold_stub(path: &Path, logical_len: u64) -> bool {
    let _ = logical_len;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create stub parent");
    }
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

#[test]
fn consumer_records_cold_stub_without_hydrating_or_quarantining_dest_copy() {
    let (source, dest) = make_roots("cold-stub");
    let stub_path = source.join("cloud-stub.bin");
    if !create_cold_stub(&stub_path, 64 * 1024) {
        eprintln!(
            "skipping consumer cold-stub test: cannot materialize a dehydrated placeholder on this filesystem"
        );
        return;
    }
    let stub_size = fs::symlink_metadata(&stub_path)
        .expect("stat cold stub")
        .len();
    // Destination holds a real local copy at the same path; source also has a
    // normal file that must still plan as CopyNew.
    write_file(&dest, "cloud-stub.bin", b"destination-real-copy");
    write_file(&source, "plain.txt", b"plain");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Make any attempted byte read of the stub fail loudly.
        fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o000))
            .expect("remove read permission from stub");
    }

    let plan = plan_directional_mirror(&source, &dest, &options(MirrorMode::OneWayMirror))
        .expect("plan with cold stub");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o644)).ok();
    }

    assert_eq!(plan.writes_performed, 0, "preview must never write");
    assert_eq!(
        plan.cold_stubs,
        vec![ColdStubEntry {
            side: "source".to_string(),
            rel_path: "cloud-stub.bin".to_string(),
            size_bytes: stub_size,
        }]
    );
    let stub_item = plan
        .items
        .iter()
        .find(|item| item.rel_path == "cloud-stub.bin")
        .expect("cold-stub plan item");
    assert_eq!(stub_item.op, PlannedOpKind::BlockedByConflict);
    assert_ne!(
        stub_item.op,
        PlannedOpKind::QuarantineExtra,
        "destination copy shadowed by a source cold stub must never be quarantined"
    );
    assert_eq!(stub_item.bytes_needed, 0);
    assert_eq!(stub_item.net_delta_bytes, 0);
    assert_eq!(op_for(&plan, "plain.txt"), &PlannedOpKind::CopyNew);
    assert!(
        !plan
            .risks
            .iter()
            .any(|risk| risk.rel_path == "cloud-stub.bin"),
        "cold stub must not surface a blocking unreadable risk: {:?}",
        plan.risks
    );
    // The destination copy stayed untouched on disk.
    assert_eq!(
        fs::read(dest.join("cloud-stub.bin")).expect("read destination copy"),
        b"destination-real-copy"
    );
    let _ = fs::remove_dir_all(source.parent().expect("temp base"));
}

#[test]
fn consumer_plans_directional_mirror_exclusions_and_swapped_recompute() {
    // --- Fixture: a shared tree plus one extra file per side ---
    let (source, dest) = make_roots("modes");
    // Shared: identical on both sides.
    write_file(&source, "alpha.txt", b"shared-alpha");
    write_file(&dest, "alpha.txt", b"shared-alpha");
    // Shared but changed: source is newer and larger.
    write_file(&source, "beta.txt", b"source-beta-longer-payload");
    write_file(&dest, "beta.txt", b"dest-beta");
    // Shared but changed: dest is newer and larger (source-only overwrite).
    write_file(&source, "gamma.txt", b"g");
    write_file(&dest, "gamma.txt", b"destination-gamma-newer");
    // Source-only missing file.
    write_file(&source, "delta.txt", b"delta-bytes");
    // Dest-only extra file.
    write_file(&dest, "extra.txt", b"extra-bytes");
    // Excluded subtree present in both roots.
    write_file(&source, "cache/skip-me.txt", b"cached-source");
    write_file(&dest, "cache/keep-me.txt", b"cached-dest");

    let mut supplement = options(MirrorMode::SupplementMissingOnly);
    supplement.exclude_prefixes = vec!["cache".to_string()];
    let mut update = options(MirrorMode::UpdateExistingAndAdd);
    update.exclude_prefixes = vec!["cache".to_string()];
    let mut oneway = options(MirrorMode::OneWayMirror);
    oneway.exclude_prefixes = vec!["cache".to_string()];

    // --- SupplementMissingOnly: only `delta.txt` is copied ---
    let (before_source, before_dest) = (snapshot(&source), snapshot(&dest));
    let plan = plan_directional_mirror(&source, &dest, &supplement).expect("plan supplement");
    assert_eq!(plan.writes_performed, 0);
    assert_eq!(op_for(&plan, "delta.txt"), &PlannedOpKind::CopyNew);
    assert_eq!(op_for(&plan, "alpha.txt"), &PlannedOpKind::Keep);
    // Changed files stay untouched in missing-only mode.
    assert_eq!(op_for(&plan, "beta.txt"), &PlannedOpKind::Keep);
    assert_eq!(op_for(&plan, "gamma.txt"), &PlannedOpKind::Keep);
    // The dest-only extra is kept, never quarantined, in this mode.
    assert_eq!(op_for(&plan, "extra.txt"), &PlannedOpKind::Keep);
    // Excluded items are skipped, never planned for deletion.
    assert_eq!(
        op_for(&plan, "cache/skip-me.txt"),
        &PlannedOpKind::SkipExcluded
    );
    assert_eq!(
        op_for(&plan, "cache/keep-me.txt"),
        &PlannedOpKind::SkipExcluded
    );
    assert!(plan.safe_to_execute);
    assert_eq!(plan.peak_extra_bytes, b"delta-bytes".len() as u64);
    let (after_source, after_dest) = (snapshot(&source), snapshot(&dest));
    assert_read_only(&plan, &before_source.0, &after_source.0);
    assert_eq!(before_source.1, after_source.1);
    assert_eq!(before_source.2, after_source.2);
    assert_eq!(before_dest.1, after_dest.1);
    assert_eq!(before_dest.2, after_dest.2);

    // --- UpdateExistingAndAdd: changed files overwrite, extras kept ---
    let (before_source, before_dest) = (snapshot(&source), snapshot(&dest));
    let plan = plan_directional_mirror(&source, &dest, &update).expect("plan update");
    assert_eq!(op_for(&plan, "delta.txt"), &PlannedOpKind::CopyNew);
    assert_eq!(op_for(&plan, "beta.txt"), &PlannedOpKind::Overwrite);
    assert_eq!(op_for(&plan, "gamma.txt"), &PlannedOpKind::Overwrite);
    // The "dest is newer" item still overwrites under this mode (source wins).
    let gamma = plan
        .items
        .iter()
        .find(|item| item.rel_path == "gamma.txt")
        .expect("gamma item");
    assert!(
        gamma.net_delta_bytes < 0,
        "gamma overwrite must shrink dest"
    );
    // Dest-only extra is kept, not deleted.
    assert_eq!(op_for(&plan, "extra.txt"), &PlannedOpKind::Keep);
    // Excluded items stay skipped in both directions.
    assert_eq!(
        op_for(&plan, "cache/skip-me.txt"),
        &PlannedOpKind::SkipExcluded
    );
    assert_eq!(
        op_for(&plan, "cache/keep-me.txt"),
        &PlannedOpKind::SkipExcluded
    );
    assert!(plan.safe_to_execute);
    let (after_source, after_dest) = (snapshot(&source), snapshot(&dest));
    assert_read_only(&plan, &before_source.0, &after_source.0);
    assert_eq!(before_source.2, after_source.2);
    assert_eq!(before_dest.2, after_dest.2);

    // --- OneWayMirror: dest-only extra is quarantined, exclusions untouched ---
    let (before_source, before_dest) = (snapshot(&source), snapshot(&dest));
    let plan = plan_directional_mirror(&source, &dest, &oneway).expect("plan oneway");
    assert_eq!(op_for(&plan, "extra.txt"), &PlannedOpKind::QuarantineExtra);
    let extra = plan
        .items
        .iter()
        .find(|item| item.rel_path == "extra.txt")
        .expect("extra item");
    assert_eq!(extra.net_delta_bytes, -(b"extra-bytes".len() as i64));
    // Excluded dest item is NEVER planned for deletion, even in one-way mode.
    assert_eq!(
        op_for(&plan, "cache/keep-me.txt"),
        &PlannedOpKind::SkipExcluded
    );
    assert_eq!(
        op_for(&plan, "cache/skip-me.txt"),
        &PlannedOpKind::SkipExcluded
    );
    // Net delta = new copies + overwrites - quarantined extra.
    let expected_net = b"delta-bytes".len() as i64
        + (b"source-beta-longer-payload".len() as i64 - b"dest-beta".len() as i64)
        + (b"g".len() as i64 - b"destination-gamma-newer".len() as i64)
        - (b"extra-bytes".len() as i64);
    assert_eq!(plan.net_dest_delta_bytes, expected_net);
    let (after_source, after_dest) = (snapshot(&source), snapshot(&dest));
    assert_read_only(&plan, &before_source.0, &after_source.0);
    assert_eq!(before_source.2, after_source.2);
    assert_eq!(before_dest.2, after_dest.2);

    // --- Swap: opposing direction recomputes independently ---
    let (before_source, before_dest) = (snapshot(&source), snapshot(&dest));
    let mut swapped = options(MirrorMode::UpdateExistingAndAdd);
    swapped.exclude_prefixes = vec!["cache".to_string()];
    let reverse = plan_directional_mirror(&dest, &source, &swapped).expect("plan reverse");
    // From the dest's perspective, `extra.txt` is the missing file to copy.
    assert_eq!(op_for(&reverse, "extra.txt"), &PlannedOpKind::CopyNew);
    // `delta.txt` exists only on the swapped destination, so UpdateExistingAndAdd keeps it untouched.
    assert_eq!(op_for(&reverse, "delta.txt"), &PlannedOpKind::Keep);
    // Changed files flip direction: now dest versions are newer/larger.
    assert_eq!(op_for(&reverse, "gamma.txt"), &PlannedOpKind::Overwrite);
    let reverse_gamma = reverse
        .items
        .iter()
        .find(|item| item.rel_path == "gamma.txt")
        .expect("reverse gamma item");
    assert!(
        reverse_gamma.net_delta_bytes > 0,
        "reverse gamma overwrite must grow the (swapped) dest"
    );
    // Exclusions still protect both cache entries in the reversed direction.
    assert_eq!(
        op_for(&reverse, "cache/skip-me.txt"),
        &PlannedOpKind::SkipExcluded
    );
    assert_eq!(
        op_for(&reverse, "cache/keep-me.txt"),
        &PlannedOpKind::SkipExcluded
    );
    // No quarantines in UpdateExistingAndAdd, even for the reversed extra.
    assert!(!reverse
        .items
        .iter()
        .any(|item| item.op == PlannedOpKind::QuarantineExtra));
    let (after_source, after_dest) = (snapshot(&source), snapshot(&dest));
    assert_read_only(&reverse, &before_source.0, &after_source.0);
    assert_eq!(before_source.1, after_source.1);
    assert_eq!(before_dest.1, after_dest.1);
    assert_eq!(before_source.2, after_source.2);
    assert_eq!(before_dest.2, after_dest.2);
}

#[test]
fn capacity_shortfall_case_collision_move_ambiguity_and_concurrent_edit_block_preview() {
    // --- Capacity: 1 byte short blocks the whole preview ---
    {
        let (source, dest) = make_roots("capacity");
        write_file(&source, "payload.bin", b"0123456789"); // 10 bytes needed
        let opts = MirrorRuleOptions {
            mode: MirrorMode::UpdateExistingAndAdd,
            exclude_prefixes: Vec::new(),
            include_extensions: Vec::new(),
            available_dest_bytes: Some(9), // exactly 1 byte short
            expected_source_manifest: None,
            expected_dest_manifest: None,
        };
        let (before_source, before_dest) = (snapshot(&source), snapshot(&dest));
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan capacity");
        assert!(!plan.safe_to_execute);
        assert_eq!(plan.peak_extra_bytes, 10);
        let capacity = plan
            .risks
            .iter()
            .find(|risk| risk.kind == PreflightRiskKind::CapacityShortfall)
            .expect("capacity risk");
        assert!(capacity.blocking);
        assert!(plan
            .items
            .iter()
            .any(|item| item.op == PlannedOpKind::CopyNew));
        let (after_source, after_dest) = (snapshot(&source), snapshot(&dest));
        assert_read_only(&plan, &before_source.0, &after_source.0);
        assert_eq!(before_dest.1, after_dest.1);
        assert_eq!(before_dest.2, after_dest.2);
    }

    // --- Move ambiguity: two distinct source files, identical content ---
    {
        let (source, dest) = make_roots("ambiguity");
        write_file(&source, "copy-a.bin", b"identical-bytes");
        write_file(&source, "copy-b.bin", b"identical-bytes");
        let opts = options(MirrorMode::UpdateExistingAndAdd);
        let (before_source, before_dest) = (snapshot(&source), snapshot(&dest));
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan ambiguity");
        assert!(!plan.safe_to_execute);
        let ambiguity = plan
            .risks
            .iter()
            .find(|risk| risk.kind == PreflightRiskKind::MoveAmbiguity)
            .expect("move ambiguity risk");
        assert!(ambiguity.blocking);
        assert!(
            ambiguity.rel_path.contains("copy-a.bin") && ambiguity.rel_path.contains("copy-b.bin")
        );
        let (after_source, after_dest) = (snapshot(&source), snapshot(&dest));
        assert_read_only(&plan, &before_source.0, &after_source.0);
        assert_eq!(before_source.1, after_source.1);
        assert_eq!(before_dest.1, after_dest.1);
    }

    // --- Concurrent modification: stale expected manifest hashes ---
    {
        let (source, dest) = make_roots("concurrent");
        write_file(&source, "stable.txt", b"original-content");
        let file_rev = ContentRevision::of_bytes(b"original-content");
        let live_source = ContentRevision::of_bytes(
            format!("stable.txt:{}:{}", b"original-content".len(), file_rev.0).as_bytes(),
        );
        let stale = ContentRevision::of_bytes(b"different-content");
        assert_ne!(live_source, stale);
        let opts = MirrorRuleOptions {
            expected_source_manifest: Some(stale.clone()),
            ..options(MirrorMode::OneWayMirror)
        };
        let (before_source, before_dest) = (snapshot(&source), snapshot(&dest));
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan concurrent");
        assert!(!plan.safe_to_execute);
        let concurrent = plan
            .risks
            .iter()
            .find(|risk| risk.kind == PreflightRiskKind::ConcurrentModification)
            .expect("concurrent modification risk");
        assert!(concurrent.blocking);
        assert!(concurrent.detail.contains(&live_source.0));
        // A matching expectation must NOT raise the risk.
        let ok_opts = MirrorRuleOptions {
            expected_source_manifest: Some(live_source),
            ..options(MirrorMode::OneWayMirror)
        };
        let ok_plan = plan_directional_mirror(&source, &dest, &ok_opts).expect("plan matching");
        assert!(ok_plan.safe_to_execute);
        assert!(!ok_plan
            .risks
            .iter()
            .any(|risk| risk.kind == PreflightRiskKind::ConcurrentModification));
        let (after_source, after_dest) = (snapshot(&source), snapshot(&dest));
        assert_read_only(&plan, &before_source.0, &after_source.0);
        assert_eq!(before_source.1, after_source.1);
        assert_eq!(before_dest.1, after_dest.1);
    }

    // --- Missing subtree: absent destination root is a blocking risk ---
    {
        let (source, dest) = make_roots("missing");
        write_file(&source, "only-source.txt", b"source-only");
        fs::remove_dir_all(&dest).expect("remove dest root");
        let opts = options(MirrorMode::UpdateExistingAndAdd);
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan missing");
        assert!(!plan.safe_to_execute);
        let missing = plan
            .risks
            .iter()
            .find(|risk| risk.kind == PreflightRiskKind::MissingSubtree)
            .expect("missing subtree risk");
        assert!(missing.blocking);
        // The source side still plans normally alongside the risk.
        assert!(plan
            .items
            .iter()
            .any(|item| item.op == PlannedOpKind::CopyNew));
        assert_eq!(plan.writes_performed, 0);
        let (_, source_count, source_bytes) = snapshot(&source);
        assert_eq!(source_count, 1);
        assert_eq!(source_bytes, b"source-only".len() as u64);
    }

    // --- Case collision: cross-side case folding blocks unconditionally across OSes ---
    {
        let (source, dest) = make_roots("case");
        write_file(&source, "First.txt", b"first");
        write_file(&dest, "first.txt", b"second");
        let opts = options(MirrorMode::OneWayMirror);
        let (before_source, before_dest) = (snapshot(&source), snapshot(&dest));
        let plan = plan_directional_mirror(&source, &dest, &opts).expect("plan case collision");
        assert!(!plan.safe_to_execute);
        let collision = plan
            .risks
            .iter()
            .find(|risk| risk.kind == PreflightRiskKind::CaseCollision)
            .expect("cross-side case collision risk");
        assert!(collision.blocking);
        let (after_source, after_dest) = (snapshot(&source), snapshot(&dest));
        assert_read_only(&plan, &before_source.0, &after_source.0);
        assert_eq!(before_source.1, after_source.1);
        assert_eq!(before_dest.1, after_dest.1);
    }
}
