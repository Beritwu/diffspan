//! Consumer tests for the directory watch monitor: durable subscriptions,
//! atomic editor writes, pause/resume gaps, and gap-aware catch-up rescans
//! that never turn missing knowledge into false deletes.
//!
//! Pure `std` + `serde_json` only; no external test crates. Each test uses a
//! unique subdirectory of the OS temp directory (created with a nanosecond
//! timestamp) and removes it at the end.

#![cfg(feature = "directory")]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::ContentRevision;
use diff_local::watch_monitor::{
    MonitorEventKind, ObservedChangeKind, RawWatchEvent, WatchState, WatchSubscription,
};

/// Create a unique, empty scratch directory under the OS temp dir.
fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("diff-local-watch-{label}-{nanos}"));
    fs::create_dir_all(&path).expect("create scratch directory");
    path
}

/// Write bytes to a root-relative file inside `root`, creating parents.
fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent directory");
    }
    fs::write(&path, bytes).expect("write file");
}

/// Read a root-relative file from `root`.
fn read_file(root: &Path, rel: &str) -> Vec<u8> {
    fs::read(root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR))).expect("read file")
}

/// Build a raw watch event.
fn event(seq: u64, rel: &str, kind: MonitorEventKind) -> RawWatchEvent {
    RawWatchEvent {
        seq,
        rel_path: rel.to_string(),
        kind,
        from_path: None,
    }
}

/// The subscription must persist its durable state, fold duplicate,
/// out-of-order, batch-rename and atomic-temp-replace events into verified
/// changes that match live disk bytes, ignore excluded prefixes completely,
/// record pause/resume gap markers, and cleanly reject intake after release.
#[test]
fn consumer_persists_subscription_folds_atomic_events_and_respects_pause_stop() {
    let root = unique_temp_dir("pause-stop");
    let state_dir = root.join("state");
    let watch_root = root.join("watched");
    fs::create_dir_all(&watch_root).expect("create watched root");
    write_file(&watch_root, "kept.txt", b"original");
    write_file(&watch_root, "original-batch.txt", b"pre-rename bytes");
    write_file(&watch_root, "ignored/noise.txt", b"noise");

    let mut subscription =
        WatchSubscription::new("pause-stop-sub", &watch_root, vec!["ignored".to_string()])
            .expect("create subscription");
    // The baseline walk seeds knowledge but must not include the excluded dir.
    assert!(
        !subscription
            .known_revisions()
            .contains_key("ignored/noise.txt"),
        "excluded file must not enter baseline knowledge"
    );

    // --- Excluded prefix produces zero events. ---
    let outcome = subscription
        .ingest_raw_events(vec![event(
            1,
            "ignored/noise.txt",
            MonitorEventKind::Modify,
        )])
        .expect("intake on active subscription");
    assert!(
        outcome.changes.is_empty(),
        "excluded subdirectory emitted {} changes, expected 0",
        outcome.changes.len()
    );
    assert_eq!(outcome.coalesced_count, 1, "excluded event is coalesced");
    assert!(!outcome
        .checkpoint
        .known_revisions
        .contains_key("ignored/noise.txt"));

    // --- Duplicate, out-of-order, batch rename and atomic temp replace. ---
    write_file(&watch_root, "renamed.txt", b"moved content");
    write_file(&watch_root, "atomic.txt", b"atomic v1");
    write_file(&watch_root, "created.txt", b"fresh bytes");
    let batch = vec![
        // Deliberately out of order.
        event(4, "atomic.txt", MonitorEventKind::AtomicTempReplace),
        event(2, "renamed.txt", MonitorEventKind::Modify),
        // Duplicate of seq 2: coalesced, must not run twice.
        event(2, "renamed.txt", MonitorEventKind::Modify),
        // Stale duplicate of an older sequence number.
        event(1, "renamed.txt", MonitorEventKind::Modify),
        // Batch rename whose source file is removed from knowledge.
        event(
            3,
            "renamed.txt",
            MonitorEventKind::BatchRename {
                from: "original-batch.txt".to_string(),
            },
        ),
        event(5, "created.txt", MonitorEventKind::Create),
    ];
    let outcome = subscription
        .ingest_raw_events(batch)
        .expect("intake on active subscription");
    assert_eq!(
        outcome.changes.len(),
        4,
        "one change per unique sequence number 2..=5"
    );
    assert_eq!(
        outcome.coalesced_count, 2,
        "duplicate seq 2 and stale seq 1 coalesced"
    );
    assert!(!outcome.gap_detected, "sequences 2..=5 are contiguous");
    assert_eq!(outcome.checkpoint.last_seq, 5);

    // Changes come back in sequence order despite shuffled input.
    let seqs: Vec<&str> = outcome
        .changes
        .iter()
        .map(|c| c.rel_path.as_str())
        .collect();
    assert_eq!(
        seqs,
        vec!["renamed.txt", "renamed.txt", "atomic.txt", "created.txt"]
    );

    let rename = &outcome.changes[1]; // seq 3
    assert_eq!(
        rename.kind,
        ObservedChangeKind::MovedFrom {
            from: "original-batch.txt".to_string()
        },
        "batch rename reports its source path"
    );
    // The revision is verified against live disk bytes, not trusted from the
    // event payload.
    let live = ContentRevision::of_bytes(&read_file(&watch_root, "renamed.txt"));
    assert_eq!(rename.revision.as_ref(), Some(&live));
    assert!(rename.readable);

    let atomic = &outcome.changes[2]; // seq 4
    assert_eq!(atomic.rel_path, "atomic.txt");
    assert_eq!(atomic.kind, ObservedChangeKind::Updated);
    let atomic_live = ContentRevision::of_bytes(&read_file(&watch_root, "atomic.txt"));
    assert_eq!(
        atomic.revision.as_ref(),
        Some(&atomic_live),
        "atomic editor write verified against live bytes"
    );

    // Final revisions in knowledge match live disk bytes for every file.
    for rel in ["renamed.txt", "atomic.txt", "created.txt", "kept.txt"] {
        let expected = ContentRevision::of_bytes(&read_file(&watch_root, rel));
        assert_eq!(
            subscription.known_revisions().get(rel),
            Some(&expected),
            "known revision for {rel} diverges from live bytes"
        );
    }
    assert!(
        !subscription
            .known_revisions()
            .contains_key("original-batch.txt"),
        "rename source must leave knowledge"
    );
    assert!(
        !subscription
            .known_revisions()
            .contains_key("ignored/noise.txt"),
        "excluded file must never enter knowledge"
    );

    // --- Pause rejects intake; resume records an explicit gap marker. ---
    subscription.pause();
    assert_eq!(subscription.state(), WatchState::Paused);
    let paused_err =
        subscription.ingest_raw_events(vec![event(6, "kept.txt", MonitorEventKind::Modify)]);
    assert!(paused_err.is_err(), "intake while paused must be rejected");
    subscription.resume("events during pause may be missing");
    assert_eq!(subscription.state(), WatchState::Active);
    assert!(
        subscription
            .gap_markers()
            .contains(&"events during pause may be missing".to_string()),
        "resume must record the explicit gap note"
    );

    // --- Persistence round trip. ---
    subscription
        .save_checkpoint(&state_dir)
        .expect("save checkpoint");
    let reloaded = WatchSubscription::load_checkpoint("pause-stop-sub", &state_dir, &watch_root)
        .expect("reload checkpoint");
    assert_eq!(reloaded.state(), WatchState::Active);
    assert_eq!(reloaded.last_seq(), 5);
    assert_eq!(reloaded.known_revisions(), subscription.known_revisions());
    assert_eq!(
        reloaded.gap_markers(),
        &["events during pause may be missing".to_string()]
    );

    // --- Stop and release rejects further intake cleanly. ---
    let mut reloaded = reloaded;
    reloaded.stop_and_release();
    assert!(reloaded.handle_released());
    assert_eq!(reloaded.state(), WatchState::Stopped);
    let stopped_err =
        reloaded.ingest_raw_events(vec![event(7, "kept.txt", MonitorEventKind::Modify)]);
    assert!(
        stopped_err.is_err(),
        "intake after release must be rejected"
    );
    let rescan_err = reloaded.catchup_rescan("post-stop rescan");
    assert!(rescan_err.is_err(), "rescan after release must be rejected");

    let _ = fs::remove_dir_all(&root);
}

/// Restarting from a persisted checkpoint while files changed offline must
/// surface every change on the next catch-up rescan, and an unreadable
/// directory must yield `UnknownGap` for its tracked files instead of false
/// `Removed` verdicts.
#[test]
fn missed_events_restart_and_unreadable_dirs_reconcile_without_false_deletes() {
    let root = unique_temp_dir("restart-unreadable");
    let state_dir = root.join("state");
    let watch_root = root.join("watched");
    fs::create_dir_all(&watch_root).expect("create watched root");
    write_file(&watch_root, "alpha.txt", b"alpha v1");
    write_file(&watch_root, "beta.txt", b"beta v1");
    write_file(&watch_root, "gamma.txt", b"gamma v1");
    write_file(&watch_root, "delta.txt", b"delta v1");
    write_file(&watch_root, "vault/sealed.txt", b"sealed v1");

    // --- Clean checkpoint with full knowledge. ---
    let subscription = WatchSubscription::new("restart-sub", &watch_root, Vec::new())
        .expect("create subscription");
    assert_eq!(subscription.known_revisions().len(), 5);
    subscription
        .save_checkpoint(&state_dir)
        .expect("save clean checkpoint");

    // --- Two files mutate on disk while only ONE raw event is observed. ---
    write_file(&watch_root, "alpha.txt", b"alpha v2 offline");
    write_file(&watch_root, "beta.txt", b"beta v2 offline");
    let mut subscription =
        WatchSubscription::load_checkpoint("restart-sub", &state_dir, &watch_root)
            .expect("reload after restart");
    let observed = subscription
        .ingest_raw_events(vec![event(1, "alpha.txt", MonitorEventKind::Modify)])
        .expect("intake single observed event");
    assert_eq!(observed.changes.len(), 1);
    assert_eq!(observed.changes[0].rel_path, "alpha.txt");

    // --- Catch-up rescan surfaces BOTH offline mutations. ---
    let outcome = subscription
        .catchup_rescan("events dropped between checkpoints")
        .expect("catch-up rescan");
    assert!(outcome.rescan_performed);
    assert!(outcome.gap_detected);
    // The subscription-wide gap for the missed window is recorded.
    let subscription_gap = outcome
        .changes
        .iter()
        .find(|c| c.rel_path.is_empty())
        .expect("subscription-wide gap verdict present");
    assert!(matches!(
        subscription_gap.kind,
        ObservedChangeKind::UnknownGap { .. }
    ));
    let mut updated: Vec<&str> = observed
        .changes
        .iter()
        .chain(outcome.changes.iter())
        .filter_map(|c| match &c.kind {
            ObservedChangeKind::Updated => Some(c.rel_path.as_str()),
            _ => None,
        })
        .collect();
    updated.sort_unstable();
    updated.dedup();
    assert!(
        updated.contains(&"alpha.txt") && updated.contains(&"beta.txt"),
        "observed event + catch-up rescan must surface both offline mutations, got {updated:?}"
    );
    for rel in ["alpha.txt", "beta.txt"] {
        let live = ContentRevision::of_bytes(&read_file(&watch_root, rel));
        assert_eq!(
            subscription.known_revisions().get(rel),
            Some(&live),
            "rescan knowledge for {rel} must match live bytes"
        );
    }
    // No fabricated intermediate revision: only current knowledge exists.
    assert_eq!(subscription.known_revisions().len(), 5);
    assert!(
        subscription
            .gap_markers()
            .contains(&"events dropped between checkpoints".to_string()),
        "rescan reason must be an explicit gap marker"
    );

    // --- Unreadable subtree: tracked files there must NOT be false deletes.
    // `vault` becomes unreadable (simulated); delete `vault/sealed.txt` on
    // disk. A naive reconciler would report Removed for the now-missing file;
    // the monitor must report UnknownGap for the whole unreadable subtree.
    fs::remove_file(watch_root.join("vault/sealed.txt")).expect("remove tracked file");
    let outcome = subscription
        .catchup_rescan_with_unreadable("permission probe", &["vault"])
        .expect("rescan with simulated unreadable dir");
    let sealed = outcome
        .changes
        .iter()
        .find(|c| c.rel_path == "vault/sealed.txt")
        .expect("verdict for tracked file under unreadable subtree");
    match &sealed.kind {
        ObservedChangeKind::UnknownGap { reason } => {
            assert!(
                reason.contains("vault"),
                "gap reason should name the unreadable directory, got {reason}"
            );
        }
        other => panic!(
            "tracked file under an unreadable subtree must be UnknownGap, never a delete verdict; got {other:?}"
        ),
    }
    // The unreadable subtree itself is announced as a gap.
    let gap_dirs: Vec<&str> = outcome
        .changes
        .iter()
        .filter_map(|c| match &c.kind {
            ObservedChangeKind::UnknownGap { .. } => Some(c.rel_path.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        gap_dirs.contains(&"vault"),
        "unreadable directory announced as a gap: {gap_dirs:?}"
    );
    // A genuinely deleted file in a readable directory is still Removed.
    fs::remove_file(watch_root.join("delta.txt")).expect("remove readable file");
    let outcome = subscription
        .catchup_rescan_with_unreadable("verify real removal", &["vault"])
        .expect("rescan keeping vault unreadable");
    let removed: Vec<&str> = outcome
        .changes
        .iter()
        .filter_map(|c| match &c.kind {
            ObservedChangeKind::Removed => Some(c.rel_path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        removed,
        vec!["delta.txt"],
        "only the readable-directory deletion is a Removed verdict"
    );
    assert!(
        !removed.contains(&"vault/sealed.txt"),
        "unreadable subtree must never produce Removed verdicts"
    );
    assert!(
        subscription
            .known_revisions()
            .contains_key("vault/sealed.txt"),
        "knowledge under an unreadable subtree must be preserved, not pruned"
    );

    let _ = fs::remove_dir_all(&root);
}
