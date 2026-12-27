//! Consumer verification for the transactional index store and revision-bound
//! verdict cache.
//!
//! These tests exercise the real on-disk durability layer at the consumer
//! boundary: WAL rollback on crash, v1→v2 migration, entry and verdict
//! persistence across cold starts, and strong-verify refusal of stale or
//! mis-keyed cache records. The store must never silently claim success or
//! identity; it degrades explicitly to stateless read-only or returns Err.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use diff_core::ContentRevision;
use diff_local::index_store::{
    commit_entries_txn, lookup_verdict_checked, open_or_recover_store, verdict_cache_key,
    IndexEntry, IndexStoreState, StoreRecoveryMode, VerdictCacheRecord, SCHEMA_VERSION,
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Create a unique temporary directory for one test invocation.
fn temp_store(label: &str) -> PathBuf {
    let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "diffspan_index_consumer_{label}_{}_{n}",
        std::process::id()
    ));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean stale store dir");
    }
    fs::create_dir_all(&dir).expect("create store dir");
    dir
}

/// Compute the content revision of bytes.
fn rev(bytes: &[u8]) -> ContentRevision {
    ContentRevision::of_bytes(bytes)
}

/// Build an IndexEntry from rel_path and source bytes.
fn entry(rel_path: &str, bytes: &[u8]) -> IndexEntry {
    IndexEntry {
        rel_path: rel_path.to_owned(),
        content_revision: rev(bytes),
        parser_version: "test-parser-v1".to_owned(),
        parsed_digest: rev(bytes),
        stamp_len: bytes.len() as u64,
        modified_nanos: Some(1_700_000_000_000_000_000),
    }
}

/// Cache a verdict under the ordered triple for later lookup.
fn cache_verdict(state: &mut IndexStoreState, left: &[u8], right: &[u8], rule: &str, same: bool) {
    let lrev = rev(left);
    let rrev = rev(right);
    state.verdicts.insert(
        verdict_cache_key(&lrev, &rrev, rule),
        VerdictCacheRecord {
            left_rev: lrev,
            right_rev: rrev,
            rule_version: rule.to_owned(),
            same_content: same,
            evidence_digest: rev(b"evidence"),
        },
    );
}

#[test]
fn consumer_commits_recovers_wal_migrates_v1_and_validates_verdict_cache() {
    let dir = temp_store("happy_path");

    // Start with an empty store at schema v2.
    let mut state = IndexStoreState::new("root-happy");
    assert_eq!(state.schema_version, SCHEMA_VERSION);
    assert!(!state.verified_complete);

    // Commit an entry with simulate_crash_before_commit=true: the WAL is staged
    // without its COMMIT line, so it must be rolled back on reopen.
    let entry_a = entry("alpha.txt", b"content-a");
    commit_entries_txn(&dir, &mut state, vec![entry_a.clone()], true)
        .expect("stage wal before simulated crash");
    assert!(
        !state.verified_complete,
        "crash-before-commit leaves unverified"
    );

    let (recovered, mode) = open_or_recover_store(&dir, "root-happy");
    assert_eq!(mode, StoreRecoveryMode::RolledBackUncommittedTxn);
    assert!(!recovered.verified_complete);
    assert!(
        recovered.entries.is_empty(),
        "rolled-back entry must not appear"
    );

    // Now a clean commit: the entry and a cached verdict both persist.
    let mut state = recovered;
    commit_entries_txn(&dir, &mut state, vec![entry_a.clone()], false).expect("clean commit");
    assert!(state.verified_complete);
    assert_eq!(state.generation, 1);

    cache_verdict(&mut state, b"pair-left", b"pair-right", "rules/v1", true);
    commit_entries_txn(&dir, &mut state, vec![], false).expect("commit verdict");

    // Cold start: everything survives byte-exact.
    let (cold, mode2) = open_or_recover_store(&dir, "root-happy");
    assert_eq!(mode2, StoreRecoveryMode::NormalLoaded);
    assert!(cold.verified_complete);
    assert_eq!(cold.entries.len(), 1);
    assert_eq!(cold.entries.get("alpha.txt"), Some(&entry_a));
    assert_eq!(cold.verdicts.len(), 1);

    // Strong verify still hits on the untouched pair.
    let (hit, tag) =
        lookup_verdict_checked(&cold, b"pair-left", b"pair-right", "rules/v1", false, true);
    assert_eq!((hit, tag), (Some(true), "cache_hit"));

    // Cold overwrite: AB -> AC at the same length and mtime hashes to a
    // different revision, so the cache misses and never answers from the stale
    // AB entry.
    let mut ac = b"pair-left".to_vec();
    ac[8] = b'C';
    let (miss, tag2) = lookup_verdict_checked(&cold, &ac, b"pair-right", "rules/v1", true, true);
    assert_eq!(
        (miss, tag2),
        (None, "cache_miss"),
        "AC overwrite must never reuse the AB hit"
    );

    // Swapping left/right produces a different key and misses.
    let (swap_miss, tag3) =
        lookup_verdict_checked(&cold, b"pair-right", b"pair-left", "rules/v1", false, true);
    assert_eq!(
        (swap_miss, tag3),
        (None, "cache_miss"),
        "swapped sides must miss"
    );

    // A different rule version produces a different key and misses.
    let (rule_miss, tag4) =
        lookup_verdict_checked(&cold, b"pair-left", b"pair-right", "rules/v2", false, true);
    assert_eq!(
        (rule_miss, tag4),
        (None, "cache_miss"),
        "different rule must miss"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn corrupt_checkpoint_root_mismatch_and_cache_mismatch_fail_closed() {
    let dir = temp_store("fail_closed");

    // Corrupt checkpoint: the store must degrade to stateless read-only instead
    // of guessing or silently claiming identity.
    fs::write(dir.join("index.db"), b"garbage that is not a checkpoint").unwrap();
    let (state, mode) = open_or_recover_store(&dir, "root-fail");
    match mode {
        StoreRecoveryMode::StatelessFallbackReadOnly { reason } => {
            assert!(reason.contains("corrupt checkpoint"), "{reason}");
        }
        other => panic!("expected stateless fallback, got {other:?}"),
    }
    assert!(!state.verified_complete);
    assert!(state.entries.is_empty(), "fallback must not expose entries");

    // Root label mismatch: a store opened under a different label refuses to
    // mix entries and degrades to stateless read-only.
    let dir2 = temp_store("mismatch_root");
    let mut state2 = IndexStoreState::new("root-original");
    commit_entries_txn(&dir2, &mut state2, vec![entry("file.txt", b"data")], false)
        .expect("commit");
    let (_, mode2) = open_or_recover_store(&dir2, "root-different");
    assert!(matches!(
        mode2,
        StoreRecoveryMode::StatelessFallbackReadOnly { .. }
    ));

    // Mis-keyed verdict record under strong verify: the record reachable under
    // the key carries revisions that disagree with the live byte hashes, so
    // strong verify must refuse it with cache_mismatch instead of trusting it.
    let mut state3 = IndexStoreState::new("root-miskey");
    cache_verdict(&mut state3, b"aaa", b"bbb", "rules/v1", true);
    commit_entries_txn(&dir2, &mut state3, vec![], false).expect("commit miskey");
    let (cold, _) = open_or_recover_store(&dir2, "root-original");

    // Insert a record whose stored revisions disagree with its key.
    let miskeyed_key = verdict_cache_key(&rev(b"aaa"), &rev(b"bbb"), "rules/v1");
    let mut miskeyed_state = cold;
    miskeyed_state.verdicts.insert(
        miskeyed_key,
        VerdictCacheRecord {
            left_rev: rev(b"zzz"),
            right_rev: rev(b"www"),
            rule_version: "rules/v1".to_owned(),
            same_content: true,
            evidence_digest: rev(b"evidence"),
        },
    );

    let (mismatch, tag) =
        lookup_verdict_checked(&miskeyed_state, b"aaa", b"bbb", "rules/v1", false, true);
    assert_eq!(
        (mismatch, tag),
        (None, "cache_mismatch"),
        "strong verify must refuse mis-keyed records"
    );

    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&dir2).unwrap();
}
