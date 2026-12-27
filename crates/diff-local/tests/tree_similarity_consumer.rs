//! Consumer-side integration tests for recursive duplicate-tree confirmation
//! and explainable fragment similarity.
//!
//! The positive path writes a real nested directory layout, captures the
//! bytes actually on disk through `scan_real_directory`, and asserts that the
//! consumer contract holds: one confirmed group, nested roots collapsed with
//! each surplus byte counted exactly once, and similarity evidence that never
//! grants deletion authority. The failure path asserts that unreadable gaps,
//! diverging links and non-text fragments are refused instead of grouped,
//! scored or auto-selected.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_local::space_dups::{scan_real_directory, SpaceFileRecord};
use diff_local::tree_similarity::{
    confirm_duplicate_trees, explain_fragment_similarity, DuplicateTreeGroup, SimilarityMatch,
    TreeCandidate, TreeFileItem, TreeMatchStatus,
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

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
            "diff-local-tree-sim-{label}-{}-{nonce}-{id}",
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

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Builds one [`TreeCandidate`] for `rel_root` from the bytes the producer
/// actually scanned on disk; every captured record becomes a file item, and a
/// record that failed to scan becomes an unreadable gap item so the consumer
/// sees exactly what the producer saw.
fn candidate_from_scan(label: &str, root: &Path, records: &[SpaceFileRecord]) -> TreeCandidate {
    let items: Vec<TreeFileItem> = records
        .iter()
        .map(|record| TreeFileItem {
            rel_path: record.rel_path.clone(),
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            hidden: false,
            unreadable: record.unreadable || record.symlink_loop,
            bytes: record
                .bytes
                .clone()
                .or_else(|| fs::read(root.join(&record.rel_path)).ok()),
        })
        .collect();
    let total_logical_bytes: u64 = items
        .iter()
        .filter_map(|item| item.bytes.as_ref())
        .map(|bytes| bytes.len() as u64)
        .sum();
    TreeCandidate {
        root_path: label.to_string(),
        total_logical_bytes,
        items,
    }
}

fn status_of(statuses: &[(String, TreeMatchStatus, String)], root: &str) -> TreeMatchStatus {
    statuses
        .iter()
        .find(|(name, _, _)| name == root)
        .unwrap_or_else(|| panic!("status row for {root} present"))
        .1
}

fn note_of<'a>(statuses: &'a [(String, TreeMatchStatus, String)], root: &str) -> &'a str {
    statuses
        .iter()
        .find(|(name, _, _)| name == root)
        .unwrap_or_else(|| panic!("status row for {root} present"))
        .2
        .as_str()
}

fn file_item(rel: &str, bytes: &[u8], unreadable: bool) -> TreeFileItem {
    TreeFileItem {
        rel_path: rel.to_string(),
        is_dir: false,
        is_symlink: false,
        symlink_target: None,
        hidden: false,
        unreadable,
        bytes: Some(bytes.to_vec()),
    }
}

fn symlink_item(rel: &str, target: &str) -> TreeFileItem {
    TreeFileItem {
        rel_path: rel.to_string(),
        is_dir: false,
        is_symlink: true,
        symlink_target: Some(target.to_string()),
        hidden: false,
        unreadable: false,
        bytes: None,
    }
}

/// Positive consumer path: real duplicate roots on disk, one nested copy and
/// one unique peer collapse into a single confirmed group whose reclaimable
/// bytes count every surplus byte exactly once, and similarity scoring
/// explains byte-equal, formatting-only and partially overlapping fragments
/// without ever selecting anything for deletion.
#[test]
fn consumer_confirms_duplicate_trees_collapses_nesting_and_scores_similarity() {
    // --- Real duplicate roots + a nested copy + a unique peer on disk. ---
    let root = TempRoot::new("confirm-nesting");
    let twin_a = b"alpha content\nsecond line\n";
    let twin_b = b"tail bytes here\n";

    // `/root/a` and `/root/b` hold identical complete content; `/root/b/nested`
    // is a byte-identical third copy; `/root/other` is the unique peer whose
    // own content is one byte-distinct file per layout position.
    root.write("a/notes.txt", twin_a);
    root.write("a/extra.txt", twin_b);
    root.write("b/notes.txt", twin_a);
    root.write("b/extra.txt", twin_b);
    root.write("b/nested/notes.txt", twin_a);
    root.write("b/nested/extra.txt", twin_b);
    root.write("other/unique-alpha.txt", twin_a);
    root.write("other/unique-beta.txt", twin_b);

    // Capture the bytes actually on disk through the producer, per root. The
    // nested copy is scanned from its own directory so its file set is exactly
    // the twin's files at top level.
    let (records_a, complete_a) = scan_real_directory(&root.path().join("a"));
    let (records_b, complete_b) = scan_real_directory(&root.path().join("b"));
    let (records_nested, complete_nested) = scan_real_directory(&root.path().join("b/nested"));
    let (records_other, complete_other) = scan_real_directory(&root.path().join("other"));
    assert!(
        complete_a && complete_b && complete_nested && complete_other,
        "clean trees must scan completely"
    );
    assert_eq!(records_a.len(), 2);
    assert_eq!(
        records_b.len(),
        4,
        "root b includes the nested copy's files"
    );
    assert_eq!(records_nested.len(), 2);
    assert_eq!(records_other.len(), 2);

    let records_b_own: Vec<_> = records_b
        .iter()
        .filter(|rec| !rec.rel_path.starts_with("nested/"))
        .cloned()
        .collect();
    let twin_a_candidate = candidate_from_scan("/root/a", &root.path().join("a"), &records_a);
    let twin_b_candidate = candidate_from_scan("/root/b", &root.path().join("b"), &records_b_own);
    let nested_candidate = candidate_from_scan(
        "/root/b/nested",
        &root.path().join("b/nested"),
        &records_nested,
    );
    let other_candidate =
        candidate_from_scan("/root/other", &root.path().join("other"), &records_other);

    // Independent per-file truth straight from disk, not from the scan.
    let read = |rel: &str| fs::read(root.path().join(rel)).unwrap();
    let nested_surplus: u64 = ["notes.txt", "extra.txt"]
        .iter()
        .map(|name| read(&format!("b/nested/{name}")).len() as u64)
        .sum();
    let peer_surplus: u64 = ["notes.txt", "extra.txt"]
        .iter()
        .map(|name| read(&format!("b/{name}")).len() as u64)
        .sum();

    // The nested candidate must be the byte-identical twin minus the nested
    // level: guard the fixture before asserting engine behaviour.
    assert_eq!(
        nested_candidate.items.len(),
        2,
        "guard: the nested scan slice carries exactly the twin files"
    );

    let (groups, statuses) = confirm_duplicate_trees(&[
        twin_a_candidate,
        twin_b_candidate,
        nested_candidate,
        other_candidate,
    ]);

    // --- Grouping: exactly one confirmed group with nesting collapsed. ---
    assert_eq!(groups.len(), 1, "exactly one duplicate group forms");
    let group: &DuplicateTreeGroup = &groups[0];
    assert_eq!(
        group.collapsed_nested_roots,
        vec!["/root/b/nested".to_string()],
        "the nested copy is collapsed into its parent, never listed twice"
    );
    assert!(
        group.confirmed_roots.contains(&"/root/a".to_string()),
        "root a is confirmed"
    );
    assert!(
        group.confirmed_roots.contains(&"/root/b".to_string()),
        "root b is confirmed"
    );
    assert_eq!(
        group.confirmed_roots.first().map(String::as_str),
        Some("/root/a"),
        "the lexicographically first root is retained"
    );
    assert_eq!(
        group.reclaimable_bytes,
        nested_surplus + peer_surplus,
        "each surplus byte is counted strictly once: nested copy + unique peer"
    );
    assert_ne!(nested_surplus, 0, "guard: fixture surplus must be non-zero");
    assert_ne!(
        peer_surplus, 0,
        "guard: fixture peer surplus must be non-zero"
    );
    assert!(
        group.warnings.is_empty(),
        "no anomaly is expected for a clean fixture, got {:?}",
        group.warnings
    );

    // --- Status rows: one per candidate, in input order, with the unique peer
    // reported as a unique tree. ---
    assert_eq!(
        statuses.len(),
        4,
        "every input candidate receives exactly one status row"
    );
    assert_eq!(
        statuses
            .iter()
            .map(|(root, _, _)| root.as_str())
            .collect::<Vec<_>>(),
        vec!["/root/a", "/root/b", "/root/b/nested", "/root/other"],
        "status rows follow input order"
    );
    for confirmed in ["/root/a", "/root/b", "/root/b/nested"] {
        assert_eq!(
            status_of(&statuses, confirmed),
            TreeMatchStatus::ConfirmedIdenticalTree,
            "{confirmed} joined the confirmed group"
        );
        assert!(
            !note_of(&statuses, confirmed).is_empty(),
            "{confirmed} carries an explanation"
        );
    }
    assert_eq!(
        status_of(&statuses, "/root/other"),
        TreeMatchStatus::UniqueTree,
        "the byte-distinct peer never groups"
    );

    // --- Similarity: byte-equal fragments score full marks, say so, and never
    // set auto-delete authority. ---
    let equal = explain_fragment_similarity("left", twin_a, "right", twin_a, 1000);
    assert_eq!(equal.score_per_mille, 1000);
    assert!(equal.shared_reason.contains("byte-equal"));
    assert!(!equal.unsupported_format);
    assert!(!equal.auto_delete_selected, "never auto-deletes");
    assert_eq!(equal.unique_left_hint, "none");
    assert_eq!(equal.unique_right_hint, "none");

    // --- Similarity: formatting-only whitespace edits score full marks and
    // still never select for deletion. ---
    let formatting = explain_fragment_similarity(
        "left",
        b"alpha   beta\n  gamma delta\n",
        "right",
        b"alpha beta\ngamma delta\n",
        500,
    );
    assert_eq!(formatting.score_per_mille, 1000);
    assert!(!formatting.unsupported_format);
    assert!(formatting.shared_reason.contains("formatting-only"));
    assert!(!formatting.auto_delete_selected);

    // --- Similarity: partially overlapping fragments explain shared lines and
    // both unique sides without granting deletion authority. ---
    let overlap = explain_fragment_similarity(
        "left",
        b"shared header line\nleft payload one\nleft payload two\n",
        "right",
        b"shared header line\nright payload one\nright payload two\n",
        900,
    );
    assert!(
        overlap.score_per_mille < 1000,
        "partial overlap must not score full marks, got {}",
        overlap.score_per_mille
    );
    assert!(overlap.score_per_mille > 0);
    assert!(!overlap.unsupported_format);
    assert!(!overlap.auto_delete_selected);
    assert!(
        overlap.shared_reason.contains("shared"),
        "shared material is explained: {}",
        overlap.shared_reason
    );
    assert!(overlap.unique_left_hint.contains("left payload one"));
    assert!(overlap.unique_right_hint.contains("right payload one"));
}

/// Failure consumer path: an unreadable gap on one twin excludes the pair from
/// grouping, a symlink-diverging readable peer reports a structural difference
/// instead of grouping, and binary or invalid-UTF-8 fragments are refused a
/// text verdict without ever selecting anything for deletion.
#[test]
fn unreadable_gaps_binary_and_diverging_links_never_group_or_autodelete() {
    let shared = b"alpha content\nsecond line\n";
    let tail = b"tail bytes here\n";

    // --- (a) A twin carrying an unreadable gap never groups, even though its
    // readable twin is a byte-for-byte match. ---
    let clean_items = vec![
        file_item("notes.txt", shared, false),
        file_item("extra.txt", tail, false),
    ];
    let mut gapped_items = vec![
        file_item("notes.txt", shared, false),
        file_item("extra.txt", tail, true),
    ];
    // The gap item's content could not be fully captured; simulate the
    // producer marking it unreadable with partially captured bytes.
    gapped_items[1].bytes = Some(b"tail par".to_vec());
    let (gap_groups, gap_statuses) = confirm_duplicate_trees(&[
        TreeCandidate {
            root_path: "/vol/clean".to_string(),
            total_logical_bytes: 0,
            items: clean_items,
        },
        TreeCandidate {
            root_path: "/vol/gapped".to_string(),
            total_logical_bytes: 0,
            items: gapped_items,
        },
    ]);
    assert!(
        gap_groups.is_empty(),
        "an unreadable gap blocks confirmation even with an identical-looking twin"
    );
    assert_eq!(
        status_of(&gap_statuses, "/vol/gapped"),
        TreeMatchStatus::PartialGapExcludedFromDup
    );
    assert_eq!(
        status_of(&gap_statuses, "/vol/clean"),
        TreeMatchStatus::UniqueTree,
        "the clean twin stays unique once its gap-holding counterpart is excluded"
    );
    assert!(gap_statuses.iter().all(|(_, _, note)| !note.is_empty()));

    // --- (b) A readable peer whose symlink target diverges is a structural
    // difference, never a group, for both sides. ---
    let plain_items = vec![
        file_item("notes.txt", shared, false),
        file_item("extra.txt", tail, false),
    ];
    let symlinked_items = vec![
        file_item("notes.txt", shared, false),
        file_item("extra.txt", tail, false),
        symlink_item("link.txt", "/target-b"),
    ];
    // Guard: the diverging peer must keep every shared entry path so the
    // divergence is exercised, not an unrelated extra file.
    assert_eq!(symlinked_items.len(), 3);
    let (link_groups, link_statuses) = confirm_duplicate_trees(&[
        TreeCandidate {
            root_path: "/vol/plain".to_string(),
            total_logical_bytes: 0,
            items: plain_items,
        },
        TreeCandidate {
            root_path: "/vol/symlinked".to_string(),
            total_logical_bytes: 0,
            items: symlinked_items,
        },
    ]);
    assert!(link_groups.is_empty(), "diverging digests never group");
    for diverging in ["/vol/plain", "/vol/symlinked"] {
        assert_eq!(
            status_of(&link_statuses, diverging),
            TreeMatchStatus::DifferentStructureOrLinks,
            "{diverging} shares entry paths with a diverging peer"
        );
    }

    // --- (c) Binary (NUL-bearing) and invalid-UTF-8 fragments are refused a
    // text verdict: unsupported, zero score, never auto-selected. ---
    let binary: &[u8] = b"payload\x00inside";
    let invalid: &[u8] = &[0x61, 0x62, 0xc3, 0x28]; // truncated 2-byte sequence

    let binary_pair: SimilarityMatch =
        explain_fragment_similarity("left", binary, "right", shared, 0);
    assert!(
        binary_pair.unsupported_format,
        "NUL-bearing bytes get no text verdict"
    );
    assert_eq!(binary_pair.score_per_mille, 0);
    assert!(!binary_pair.auto_delete_selected);
    assert_eq!(binary_pair.left_id, "left");
    assert_eq!(binary_pair.right_id, "right");

    let binary_self: SimilarityMatch =
        explain_fragment_similarity("left", binary, "right", binary, 1000);
    assert!(
        binary_self.unsupported_format,
        "even byte-identical binary stays unsupported"
    );
    assert_eq!(binary_self.score_per_mille, 0);
    assert!(!binary_self.auto_delete_selected);

    let invalid_pair: SimilarityMatch =
        explain_fragment_similarity("left", invalid, "right", shared, 0);
    assert!(
        invalid_pair.unsupported_format,
        "invalid UTF-8 gets no text verdict and must not panic"
    );
    assert_eq!(invalid_pair.score_per_mille, 0);
    assert!(!invalid_pair.auto_delete_selected);

    let invalid_self: SimilarityMatch =
        explain_fragment_similarity("left", invalid, "right", invalid, 1000);
    assert!(invalid_self.unsupported_format);
    assert_eq!(invalid_self.score_per_mille, 0);
    assert!(!invalid_self.auto_delete_selected);
}
