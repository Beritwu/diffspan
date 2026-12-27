//! Consumer verification for the watch-ledger dirty set, the real-filesystem
//! tree reconciler, and the interleaved enablement benchmark.
//!
//! These tests exercise the consumer boundary of `index_watch`: a 200-pair
//! corpus materialized as real files under two temp roots, a committed clean
//! index, watcher events (coalesced duplicates, a paired rename, an atomic
//! replace, and a dropped/overflowed event), ledger persistence and reload,
//! and an independent uncached full compare as ground truth. The reconciled
//! outcome must match the ground truth item-for-item, and every degraded
//! path (corrupt ledger, same-length overwrite with a dropped event, queue
//! overflow) must trigger the expanded full walk and never claim a false
//! `Identical`.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::ContentRevision;
use diff_local::index_store::{
    commit_entries_txn, open_or_recover_store, IndexEntry, IndexStoreState, StoreRecoveryMode,
};
use diff_local::index_watch::{
    evaluate_index_enablement, reconcile_trees, render_decision_markdown,
    run_interleaved_reconcile_bench, uncached_full_compare, DirtyLedger, IndexModeDecision,
    PairCompareStatus, ReconciledPairDiff, WatchEvent, DEFAULT_ROOT_LABEL, PARSER_VERSION,
};

const FILE_COUNT: usize = 200;
const PAYLOAD_BYTES: usize = 64;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// One materialized corpus: two tree roots, a store dir, and the ledger dir.
struct Fixture {
    root: PathBuf,
    left_root: PathBuf,
    right_root: PathBuf,
    store_dir: PathBuf,
    ledger_dir: PathBuf,
    /// Left-side `(rel_path, bytes)` in index order.
    left: Vec<(String, Vec<u8>)>,
    /// Right-side `(rel_path, bytes)`; identical to `left` until mutated.
    right: Vec<(String, Vec<u8>)>,
}

impl Fixture {
    /// Materialize 200 identical left/right file pairs under fresh temp roots.
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let id = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "diffspan-index-watch-{label}-{}-{nonce}-{id}",
            std::process::id()
        ));
        let left_root = root.join("left");
        let right_root = root.join("right");
        let store_dir = root.join("store");
        let ledger_dir = root.join("ledger");
        fs::create_dir_all(&left_root).unwrap();
        fs::create_dir_all(&right_root).unwrap();
        fs::create_dir_all(&store_dir).unwrap();
        fs::create_dir_all(&ledger_dir).unwrap();
        for d in 0..8 {
            fs::create_dir_all(left_root.join(format!("dir{d}"))).unwrap();
            fs::create_dir_all(right_root.join(format!("dir{d}"))).unwrap();
        }

        let mut left = Vec::with_capacity(FILE_COUNT);
        let mut right = Vec::with_capacity(FILE_COUNT);
        for i in 0..FILE_COUNT {
            let rel = format!("dir{}/file_{i:03}.txt", i % 8);
            let bytes = deterministic_bytes(i);
            fs::write(left_root.join(&rel), &bytes).unwrap();
            fs::write(right_root.join(&rel), &bytes).unwrap();
            left.push((rel.clone(), bytes.clone()));
            right.push((rel, bytes));
        }
        Self {
            root,
            left_root,
            right_root,
            store_dir,
            ledger_dir,
            left,
            right,
        }
    }

    /// Commit a clean initial index over the materialized corpus.
    fn commit_clean_index(&self) -> IndexStoreState {
        let (mut state, mode) = open_or_recover_store(&self.store_dir, DEFAULT_ROOT_LABEL);
        assert_eq!(mode, StoreRecoveryMode::NormalLoaded);
        let updates: Vec<IndexEntry> = self
            .left
            .iter()
            .map(|(rel, bytes)| entry_for(rel, bytes, &self.left_root))
            .collect();
        commit_entries_txn(&self.store_dir, &mut state, updates, false)
            .expect("clean initial commit");
        assert!(state.verified_complete);
        state
    }

    /// Reopen the store exactly as a cold restart would.
    fn reopen_store(&self) -> IndexStoreState {
        let (state, mode) = open_or_recover_store(&self.store_dir, DEFAULT_ROOT_LABEL);
        assert!(
            matches!(
                mode,
                StoreRecoveryMode::NormalLoaded | StoreRecoveryMode::RolledBackUncommittedTxn
            ),
            "store must reopen cleanly, got {mode:?}"
        );
        state
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Deterministic per-file payload so the corpus is reproducible.
fn deterministic_bytes(index: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PAYLOAD_BYTES);
    for j in 0..PAYLOAD_BYTES {
        bytes.push(((index as u32).wrapping_mul(31).wrapping_add(j as u32) % 251) as u8);
    }
    bytes
}

/// Build one index entry from the left-side bytes on disk.
fn entry_for(rel: &str, bytes: &[u8], root: &Path) -> IndexEntry {
    let content_revision = ContentRevision::of_bytes(bytes);
    let modified_nanos = fs::metadata(root.join(rel))
        .ok()
        .and_then(|md| md.modified().ok())
        .map(|t| {
            t.duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                .min(u64::MAX.into()) as u64
        });
    IndexEntry {
        rel_path: rel.to_owned(),
        content_revision: content_revision.clone(),
        parser_version: PARSER_VERSION.to_owned(),
        parsed_digest: content_revision,
        stamp_len: bytes.len() as u64,
        modified_nanos,
    }
}

/// Status map from a reconciled/ground-truth list, for item-for-item compare.
fn status_map(entries: &[ReconciledPairDiff]) -> Vec<(String, PairCompareStatus)> {
    entries
        .iter()
        .map(|e| (e.rel_path.clone(), e.status))
        .collect()
}

#[test]
fn consumer_reconciles_missed_events_renames_and_rescan_matches_uncached() {
    let mut fixture = Fixture::new("consumer");
    let mut state = fixture.commit_clean_index();

    // --- Mutate two files ---------------------------------------------------
    // File 1: same-length atomic replace (overwrite in place).
    let rel_replace = fixture.left[7].0.clone();
    let original = fixture.left[7].1.clone();
    let mut replaced = original.clone();
    replaced[0] = replaced[0].wrapping_add(1);
    fs::write(fixture.left_root.join(&rel_replace), &replaced).unwrap();
    fixture.right[7].1 = replaced.clone();

    // File 2: paired rename on the left side (old path removed, a new path
    // added with edited bytes), recorded as a watcher PairedRename event.
    // The rename target does not exist on the right side, so the ground
    // truth surfaces it as LeftOnly alongside the modified overwrite.
    let rel_old = fixture.left[42].0.clone();
    let rel_new = format!("dir{}/file_{:03}_renamed.txt", 42 % 8, 42);
    let old_bytes = fixture.left[42].1.clone();
    let mut edited = old_bytes.clone();
    edited[1] = edited[1].wrapping_add(1);
    fs::remove_file(fixture.left_root.join(&rel_old)).unwrap();
    fs::write(fixture.left_root.join(&rel_new), &edited).unwrap();
    fixture.right[42].0 = rel_new.clone();
    fixture.right[42].1 = edited.clone();

    // --- Watcher events: coalesce duplicates, drop one ----------------------
    let mut ledger = DirtyLedger::new(0);
    ledger.record_event(WatchEvent::AtomicReplace {
        rel_path: rel_replace.clone(),
    });
    // Duplicate events on the same path coalesce into one dirty entry.
    ledger.record_event(WatchEvent::Modify {
        rel_path: rel_replace.replace('/', "\\"),
    });
    ledger.record_event(WatchEvent::PairedRename {
        from: rel_old.clone(),
        to: rel_new.clone(),
    });
    assert_eq!(ledger.dirty_paths.len(), 3, "coalesced dirty set");
    assert_eq!(ledger.coalesced_events, 3);
    assert!(!ledger.need_rescan);

    // Persist the ledger and reload it to prove durability across a restart.
    ledger.save_to_dir(&fixture.ledger_dir).unwrap();
    let (mut reloaded, recovered) = DirtyLedger::load_from_dir(&fixture.ledger_dir);
    assert!(recovered, "clean ledger must reload");
    assert_eq!(reloaded, ledger);

    // --- Reconcile with restart detected (missed events on restart) ---------
    let outcome = reconcile_trees(
        &fixture.left_root,
        &fixture.right_root,
        &fixture.store_dir,
        &mut state,
        &mut reloaded,
        true,
        "rule-v1",
    )
    .expect("reconcile after restart");
    assert!(outcome.expanded_full_rescan, "restart forces expanded walk");

    // --- Ground truth: independent uncached full compare ---------------------
    let truth = uncached_full_compare(&fixture.left_root, &fixture.right_root).unwrap();
    assert_eq!(
        truth.len(),
        FILE_COUNT + 1,
        "198 unchanged + atomic replace + new rename target + old rename source"
    );
    assert_eq!(
        status_map(&outcome.entries),
        status_map(&truth),
        "reconciled outcome must match ground truth item-for-item"
    );

    // The two mutated items are accurately surfaced, never false Identical:
    // the overwrite is Modified, the rename target is LeftOnly because the
    // right side never had it.
    let changed: Vec<&ReconciledPairDiff> = outcome
        .entries
        .iter()
        .filter(|e| e.status != PairCompareStatus::Identical)
        .collect();
    assert_eq!(
        changed.len(),
        3,
        "the overwrite, the rename target, and the vanished rename source"
    );
    let replace_entry = changed
        .iter()
        .find(|e| e.rel_path == rel_replace)
        .expect("atomic replace surfaced");
    assert_eq!(replace_entry.status, PairCompareStatus::Modified);
    let rename_target = changed
        .iter()
        .find(|e| e.rel_path == rel_new)
        .expect("rename target surfaced");
    assert_eq!(
        rename_target.status,
        PairCompareStatus::LeftOnly,
        "rename target exists only on the left side"
    );
    // The old rename source vanished from the left side: the ground truth
    // must surface it as RightOnly, never as a false Identical.
    let stale_source = changed
        .iter()
        .find(|e| e.rel_path == rel_old)
        .expect("vanished rename source surfaced");
    assert_eq!(
        stale_source.status,
        PairCompareStatus::RightOnly,
        "vanished rename source must be RightOnly, never Identical"
    );

    // --- Incremental pass reuses the committed index -------------------------
    let mut warm_state = fixture.reopen_store();
    let mut warm_ledger = DirtyLedger::new(1);
    warm_ledger.record_event(WatchEvent::Modify {
        rel_path: rel_replace.clone(),
    });
    let warm = reconcile_trees(
        &fixture.left_root,
        &fixture.right_root,
        &fixture.store_dir,
        &mut warm_state,
        &mut warm_ledger,
        false,
        "rule-v1",
    )
    .expect("warm incremental reconcile");
    assert!(!warm.expanded_full_rescan, "warm pass stays incremental");
    assert_eq!(
        status_map(&warm.entries),
        status_map(&truth),
        "incremental pass must still match ground truth"
    );
    assert!(
        warm.reused_cached_paths > 0,
        "warm pass reuses cached verdicts"
    );
    assert_eq!(warm.rechecked_paths, 1, "only the dirty path is rechecked");

    // --- Benchmark, evaluation, and markdown rendering -----------------------
    let bench_dir = fixture.root.join("bench-store");
    fs::create_dir_all(&bench_dir).unwrap();
    let samples = run_interleaved_reconcile_bench(
        &fixture.left_root,
        &fixture.right_root,
        &bench_dir,
        3,
        "rule-v1",
    )
    .expect("interleaved benchmark");
    assert!(!samples.is_empty(), "benchmark must produce samples");
    for sample in &samples {
        assert!(sample.baseline_median_ms >= 0.0);
        assert!(sample.candidate_median_ms >= 0.0);
        assert!(sample.baseline_p95_ms >= sample.baseline_median_ms - 1e-9);
        assert!(sample.candidate_p95_ms >= sample.candidate_median_ms - 1e-9);
        assert!(sample.bytes_read_baseline > 0, "baseline reads real bytes");
    }
    assert!(
        samples.iter().any(|s| s.cold),
        "benchmark must include a cold sample"
    );
    assert!(
        samples.iter().any(|s| !s.cold),
        "benchmark must include a warm sample"
    );

    let resolution = evaluate_index_enablement(&samples);
    assert!(
        !resolution.rationale.is_empty(),
        "decision must carry a rationale"
    );
    assert!(
        matches!(
            resolution.decision,
            IndexModeDecision::Enable
                | IndexModeDecision::OnDemandOnly
                | IndexModeDecision::Disable
        ),
        "decision must be one of the three modes"
    );
    assert!(resolution.cold_speedup_ratio > 0.0);
    assert!(resolution.warm_speedup_ratio > 0.0);

    let markdown = render_decision_markdown(&resolution, &samples);
    assert!(!markdown.is_empty());
    assert!(markdown.contains("decision"));
    assert!(markdown.contains(&resolution.rationale));
}

#[test]
fn overflow_restart_and_corrupt_journal_trigger_expanded_reconcile_without_false_same() {
    let fixture = Fixture::new("overflow");
    let mut state = fixture.commit_clean_index();

    // --- Corrupt watch ledger forces a degraded reload -----------------------
    fs::write(fixture.ledger_dir.join("watch.ledger"), b"not-a-ledger").unwrap();
    let (corrupt_ledger, recovered) = DirtyLedger::load_from_dir(&fixture.ledger_dir);
    assert!(!recovered, "corrupt ledger is a degraded recovery");
    assert!(corrupt_ledger.need_rescan, "corrupt journal forces rescan");

    // --- Same-length overwrite with a dropped event + restart ----------------
    let rel = fixture.left[3].0.clone();
    fs::write(fixture.left_root.join(&rel), b"BBBB").unwrap();
    let mut ledger = DirtyLedger::new(0);
    // The watcher never saw the overwrite: simulate the dropped notification.
    ledger.inject_drop();
    assert!(ledger.need_rescan);
    assert_eq!(ledger.dropped_events, 1);

    let outcome = reconcile_trees(
        &fixture.left_root,
        &fixture.right_root,
        &fixture.store_dir,
        &mut state,
        &mut ledger,
        true,
        "rule-v1",
    )
    .expect("reconcile after overflow restart");
    assert!(
        outcome.expanded_full_rescan,
        "dropped event + restart must trigger the expanded walk"
    );
    let entry = outcome
        .entries
        .iter()
        .find(|e| e.rel_path == rel)
        .expect("overwritten file present");
    assert_eq!(
        entry.status,
        PairCompareStatus::Modified,
        "same-length overwrite must never be a false Identical"
    );
    assert_ne!(
        entry.left_rev, entry.right_rev,
        "changed bytes must produce distinct revisions"
    );

    // --- Queue overflow forces the expanded walk even without a restart -----
    let mut state2 = fixture.reopen_store();
    let mut overflow_ledger = DirtyLedger::new(1);
    overflow_ledger.record_event(WatchEvent::QueueOverflow {
        reason: "watcher queue exceeded capacity".to_owned(),
    });
    assert!(overflow_ledger.need_rescan);
    assert_eq!(overflow_ledger.dropped_events, 1);

    let outcome2 = reconcile_trees(
        &fixture.left_root,
        &fixture.right_root,
        &fixture.store_dir,
        &mut state2,
        &mut overflow_ledger,
        false,
        "rule-v1",
    )
    .expect("reconcile after overflow");
    assert!(
        outcome2.expanded_full_rescan,
        "queue overflow must force the expanded walk"
    );
    let entry2 = outcome2
        .entries
        .iter()
        .find(|e| e.rel_path == rel)
        .expect("overwritten file present");
    assert_eq!(
        entry2.status,
        PairCompareStatus::Modified,
        "overflow rescan must still surface the real change"
    );
}
