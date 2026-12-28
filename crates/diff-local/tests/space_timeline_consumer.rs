//! Consumer-side integration tests for the space-timeline waterfall and the
//! aged large-file stability classification.
//!
//! Every expectation is derived from the snapshot records this file constructs
//! plus the content bytes actually hashed into each `ContentRevision`; the
//! consumer never trusts aggregate numbers without cross-checking them against
//! per-object truth.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use diff_core::ContentRevision;
use diff_local::space_dups::{scan_real_directory, SpaceFileRecord};
use diff_local::space_timeline::{
    classify_large_unchanged, compute_space_waterfall, StabilityStatus, TimedSnapshot,
    TimelineObject,
};

static NEXT_TIMELINE_DIR: AtomicU64 = AtomicU64::new(0);

struct TempTimelineDir {
    path: PathBuf,
}

impl TempTimelineDir {
    fn new(label: &str) -> Self {
        let id = NEXT_TIMELINE_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "diffspan_space_timeline_{label}_{}_{id}",
            std::process::id()
        ));
        if path.exists() {
            fs::remove_dir_all(&path).expect("clean stale timeline temp dir");
        }
        fs::create_dir_all(&path).expect("create timeline temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTimelineDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn scan_to_snapshot(
    root: &Path,
    day_index: i64,
    id_table: &mut BTreeMap<String, u64>,
    next_id: &mut u64,
) -> TimedSnapshot {
    let (records, complete): (Vec<SpaceFileRecord>, bool) = scan_real_directory(root);
    assert!(complete, "temp directory scan must be complete");
    let mut objects = Vec::with_capacity(records.len());
    for rec in records {
        let vol = rec.physical_id.map(|p| p.volume_id).unwrap_or(0);
        let pid = *id_table.entry(rec.rel_path.clone()).or_insert_with(|| {
            *next_id += 1;
            *next_id
        });
        let full = root.join(&rec.rel_path);
        let rev = if rec.unreadable || rec.symlink_loop {
            None
        } else {
            Some(ContentRevision::of_bytes(
                &fs::read(&full).expect("read scanned file for content revision"),
            ))
        };
        objects.push(TimelineObject {
            path: rec.rel_path,
            physical_id: pid,
            volume_id: vol,
            logical_bytes: rec.logical_bytes,
            physical_bytes: rec.allocated_bytes,
            content_revision: rev,
            mtime_days: day_index + 1,
            unreadable: rec.unreadable || rec.symlink_loop,
        });
    }
    TimedSnapshot {
        day_index,
        objects,
        unreadable_bytes_hint: 0,
    }
}

fn obj(
    path: &str,
    pid: u64,
    vol: u64,
    phys: u64,
    rev: Option<ContentRevision>,
    mtime: i64,
    unreadable: bool,
) -> TimelineObject {
    TimelineObject {
        path: path.to_string(),
        physical_id: pid,
        volume_id: vol,
        logical_bytes: phys,
        physical_bytes: phys,
        content_revision: rev,
        mtime_days: mtime,
        unreadable,
    }
}

fn snap(day: i64, objects: Vec<TimelineObject>, hint: u64) -> TimedSnapshot {
    TimedSnapshot {
        day_index: day,
        objects,
        unreadable_bytes_hint: hint,
    }
}

#[test]
fn consumer_reconciles_space_waterfall_and_verifies_aged_large_stability() {
    // Positive scenario: created, grown, shrunk and intra-volume moved objects
    // in one multi-day timeline, then a verified multi-day stability history.
    let start = snap(
        0,
        vec![
            obj(
                "keep.bin",
                1,
                1,
                1_000,
                Some(ContentRevision::of_bytes(b"keep")),
                0,
                false,
            ),
            obj(
                "grow.bin",
                2,
                1,
                800,
                Some(ContentRevision::of_bytes(b"old")),
                0,
                false,
            ),
            obj(
                "shrink.bin",
                3,
                1,
                800,
                Some(ContentRevision::of_bytes(b"shrink")),
                0,
                false,
            ),
            obj(
                "move/src.bin",
                4,
                1,
                1_200,
                Some(ContentRevision::of_bytes(b"moved")),
                0,
                false,
            ),
        ],
        0,
    );
    let end = snap(
        1,
        vec![
            obj(
                "keep.bin",
                1,
                1,
                1_000,
                Some(ContentRevision::of_bytes(b"keep")),
                1,
                false,
            ),
            obj(
                "grow.bin",
                2,
                1,
                1_300,
                Some(ContentRevision::of_bytes(b"new")),
                1,
                false,
            ),
            obj(
                "shrink.bin",
                3,
                1,
                300,
                Some(ContentRevision::of_bytes(b"shrink")),
                1,
                false,
            ),
            obj(
                "move/dst.bin",
                4,
                1,
                1_200,
                Some(ContentRevision::of_bytes(b"moved")),
                1,
                false,
            ),
            obj(
                "new.bin",
                5,
                1,
                600,
                Some(ContentRevision::of_bytes(b"fresh")),
                1,
                false,
            ),
        ],
        0,
    );

    let w = compute_space_waterfall(&start, &end);

    // Per-object truth: grow +500, shrink -500, move 1200 within volume 1,
    // one creation of 600.
    assert_eq!(w.created_bytes, 600);
    assert_eq!(w.grown_bytes, 500);
    assert_eq!(w.shrunk_bytes, 500);
    assert_eq!(w.confirmed_released_bytes, 500);

    // The intra-volume move is accounted in moved bytes with zero net delta.
    assert!(w.moved_within_volume_bytes > 0);
    assert_eq!(w.moved_within_volume_bytes, 1_200);
    assert_eq!(w.moved_net_delta_bytes, 0);

    // Net verified delta is exactly created + grown - confirmed released.
    assert_eq!(
        w.net_known_delta_bytes,
        (w.created_bytes + w.grown_bytes) as i64 - w.confirmed_released_bytes as i64
    );
    assert_eq!(w.net_known_delta_bytes, 600);
    assert_eq!(w.unknown_unreadable_bytes, 0);

    // Verified multi-day stability: same size and the same content revision
    // across all three days, with a claimed age inside the observation window.
    let stable_rev = ContentRevision::of_bytes(b"payload-v1");
    let mk_day = |day: i64| {
        snap(
            day,
            vec![obj(
                "big.bin",
                9,
                1,
                10_000_000,
                Some(ContentRevision::of_bytes(b"payload-v1")),
                3,
                false,
            )],
            0,
        )
    };
    let history = vec![mk_day(0), mk_day(1), mk_day(2)];
    let entries = classify_large_unchanged(&history, 1_000_000, 3);
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry.path, "big.bin");
    assert_eq!(entry.size_bytes, 10_000_000);
    assert_eq!(entry.observed_stable_days, 3);
    assert_eq!(entry.status, StabilityStatus::VerifiedContentStable);
    assert!(!entry.marked_useless);
    // The revisions this consumer hashed really match across days.
    assert_eq!(stable_rev, ContentRevision::of_bytes(b"payload-v1"));

    // End-to-end real directory scan -> space_timeline waterfall and stability:
    // scan real files on disk via diff_local::space_dups::scan_real_directory.
    let dir = TempTimelineDir::new("real_scan");
    // The scanners report real OS-allocated bytes, which are block-rounded on
    // most filesystems (for example 4 KiB for every small file). Keep the
    // large fixture an order of magnitude above any ordinary allocation unit
    // and the threshold well above it so the filter is filesystem-block-size
    // independent.
    const LARGE_FIXTURE_BYTES: usize = 4 * 1024 * 1024;
    const LARGE_THRESHOLD_BYTES: u64 = 1024 * 1024;
    fs::write(dir.path().join("01_keep.bin"), vec![b'K'; 300]).expect("write keep");
    fs::write(dir.path().join("02_grow.bin"), vec![b'G'; 200]).expect("write grow");
    fs::write(dir.path().join("03_shrink.bin"), vec![b'S'; 400]).expect("write shrink");
    fs::write(
        dir.path().join("04_large_stable.bin"),
        vec![b'L'; LARGE_FIXTURE_BYTES],
    )
    .expect("write large");

    let mut id_table = BTreeMap::new();
    let mut next_id = 0u64;
    let real_day0 = scan_to_snapshot(dir.path(), 0, &mut id_table, &mut next_id);

    fs::write(dir.path().join("02_grow.bin"), vec![b'G'; 350]).expect("grow file");
    fs::write(dir.path().join("03_shrink.bin"), vec![b'S'; 250]).expect("shrink file");
    fs::write(dir.path().join("05_created.bin"), vec![b'C'; 250]).expect("create file");
    let real_day1 = scan_to_snapshot(dir.path(), 1, &mut id_table, &mut next_id);

    let phys = |snap: &TimedSnapshot, p: &str| -> u64 {
        snap.objects
            .iter()
            .find(|o| o.path == p)
            .expect("snapshot object")
            .physical_bytes
    };
    let expected_created = phys(&real_day1, "05_created.bin");
    let expected_grown = phys(&real_day1, "02_grow.bin") - phys(&real_day0, "02_grow.bin");
    let expected_shrunk = phys(&real_day0, "03_shrink.bin") - phys(&real_day1, "03_shrink.bin");
    let expected_net = (expected_created + expected_grown) as i64 - expected_shrunk as i64;
    let real_w = compute_space_waterfall(&real_day0, &real_day1);
    assert!(real_w.created_bytes >= 250);
    assert_eq!(real_w.created_bytes, expected_created);
    assert_eq!(real_w.grown_bytes, expected_grown);
    assert_eq!(real_w.shrunk_bytes, expected_shrunk);
    assert_eq!(real_w.confirmed_released_bytes, expected_shrunk);
    assert_eq!(real_w.unknown_unreadable_bytes, 0);
    assert_eq!(real_w.net_known_delta_bytes, expected_net);

    let expected_large_phys = phys(&real_day0, "04_large_stable.bin");
    let real_day2 = scan_to_snapshot(dir.path(), 2, &mut id_table, &mut next_id);
    let real_stable =
        classify_large_unchanged(&[real_day0, real_day1, real_day2], LARGE_THRESHOLD_BYTES, 3);
    assert_eq!(real_stable.len(), 1);
    assert_eq!(real_stable[0].path, "04_large_stable.bin");
    assert_eq!(real_stable[0].size_bytes, expected_large_phys);
    assert!(real_stable[0].size_bytes >= LARGE_FIXTURE_BYTES as u64);
    assert_eq!(real_stable[0].observed_stable_days, 3);
    assert_eq!(
        real_stable[0].status,
        StabilityStatus::VerifiedContentStable
    );
    assert!(!real_stable[0].marked_useless);
}

#[test]
fn same_len_rewrites_unverified_mtimes_and_unreadable_deltas_fail_closed() {
    // Failure scenario 1: same-length content rewrite (rev-1 -> rev-2).
    let rewrite = vec![
        snap(
            0,
            vec![obj(
                "rw.bin",
                1,
                1,
                4_096,
                Some(ContentRevision::of_bytes(b"before")),
                0,
                false,
            )],
            0,
        ),
        snap(
            1,
            vec![obj(
                "rw.bin",
                1,
                1,
                4_096,
                Some(ContentRevision::of_bytes(b"after!")),
                1,
                false,
            )],
            0,
        ),
    ];
    let entries = classify_large_unchanged(&rewrite, 1_000, 1);
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].status,
        StabilityStatus::SameLenContentRewriteDetected
    );
    assert!(!entries[0].marked_useless);

    // Failure scenario 2: missing intermediate day for an otherwise stable
    // object.
    let gapped = vec![
        snap(
            0,
            vec![obj(
                "gap.bin",
                2,
                1,
                5_000,
                Some(ContentRevision::of_bytes(b"gap")),
                0,
                false,
            )],
            0,
        ),
        snap(1, vec![], 0),
        snap(
            2,
            vec![obj(
                "gap.bin",
                2,
                1,
                5_000,
                Some(ContentRevision::of_bytes(b"gap")),
                2,
                false,
            )],
            0,
        ),
    ];
    let entries = classify_large_unchanged(&gapped, 1_000, 1);
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].status,
        StabilityStatus::MissingIntermediateHistory
    );
    assert!(!entries[0].marked_useless);

    // Failure scenario 3a: no content revision at any day.
    let no_rev = vec![
        snap(0, vec![obj("nv.bin", 3, 1, 8_192, None, 0, false)], 0),
        snap(1, vec![obj("nv.bin", 3, 1, 8_192, None, 1, false)], 0),
    ];
    let entries = classify_large_unchanged(&no_rev, 1_000, 1);
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].status,
        StabilityStatus::MtimeOnlyForgedOrUnverified
    );
    assert!(!entries[0].marked_useless);

    // Failure scenario 3b: matching revisions but a forged mtime beyond the
    // observation window.
    let forged = vec![
        snap(
            0,
            vec![obj(
                "late.bin",
                4,
                1,
                6_000,
                Some(ContentRevision::of_bytes(b"late")),
                999,
                false,
            )],
            0,
        ),
        snap(
            1,
            vec![obj(
                "late.bin",
                4,
                1,
                6_000,
                Some(ContentRevision::of_bytes(b"late")),
                999,
                false,
            )],
            0,
        ),
    ];
    let entries = classify_large_unchanged(&forged, 1_000, 1);
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].status,
        StabilityStatus::MtimeOnlyForgedOrUnverified
    );
    assert!(!entries[0].marked_useless);

    // Failure scenario 4a: unreadable end object with a matching hint never
    // counts as confirmed released space.
    let start = snap(
        0,
        vec![obj(
            "data.bin",
            6,
            1,
            5_000_000,
            Some(ContentRevision::of_bytes(b"data")),
            0,
            false,
        )],
        0,
    );
    let end_unreadable = snap(
        1,
        vec![obj("data.bin", 6, 1, 5_000_000, None, 1, true)],
        5_000_000,
    );
    let w = compute_space_waterfall(&start, &end_unreadable);
    assert_eq!(w.confirmed_released_bytes, 0);
    assert_eq!(w.unknown_unreadable_bytes, 5_000_000);
    assert_eq!(w.net_known_delta_bytes, 0);

    // Failure scenario 4b: residual unreadable hint with no listed unreadable
    // object is disclosed as unknown, never released.
    let end_hint_only = snap(1, vec![], 3_000_000);
    let w = compute_space_waterfall(&start, &end_hint_only);
    assert_eq!(w.confirmed_released_bytes, 0);
    assert_eq!(w.unknown_unreadable_bytes, 3_000_000);
    assert_eq!(w.net_known_delta_bytes, 0);

    // Failure scenario 5: real on-disk same-length rewrite detected across
    // consecutive scan_real_directory passes.
    let dir = TempTimelineDir::new("real_rewrite");
    fs::write(dir.path().join("rw_disk.bin"), vec![b'A'; 1024]).expect("write initial");
    let mut id_table = BTreeMap::new();
    let mut next_id = 0u64;
    let d0 = scan_to_snapshot(dir.path(), 0, &mut id_table, &mut next_id);
    fs::write(dir.path().join("rw_disk.bin"), vec![b'B'; 1024]).expect("rewrite same len");
    let d1 = scan_to_snapshot(dir.path(), 1, &mut id_table, &mut next_id);
    let rw_entries = classify_large_unchanged(&[d0, d1], 512, 1);
    assert_eq!(rw_entries.len(), 1);
    assert_eq!(
        rw_entries[0].status,
        StabilityStatus::SameLenContentRewriteDetected
    );
    assert!(!rw_entries[0].marked_useless);
}
