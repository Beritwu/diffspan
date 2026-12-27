#![forbid(unsafe_code)]
//! Deterministic corpus sizing and minimal incremental recomputation scope planner.
//!
//! This module provides two cooperating halves:
//!
//! * A **deterministic synthetic corpus generator** that, from a [`CorpusSpec`]
//!   (file count, change density, seed, payload size), produces an exact ground
//!   truth of which files change between a left and right revision.
//!   [`generate_corpus_manifest_truth`] computes the exact change set and
//!   aggregate digests in `O(N)` time without materializing any payloads, so it
//!   scales to metadata-only benchmarks at `N = 100_000`.
//!   [`generate_corpus_truth`] / [`generate_corpus_bytes`] additionally
//!   materialize the deterministic payloads and are intended for smaller sets
//!   (e.g. `N = 1_000`).
//! * A **minimal recomputation scope planner**: given the full path tree and a
//!   set of change event hints, [`plan_minimal_scope`] derives the smallest
//!   honest recomputation scope. When hints are incomplete it explicitly
//!   refuses to claim the whole tree is clean and records every uncovered path;
//!   only `full_scan_fallback = true` covers the entire tree.
//!   [`execute_scoped_compare`] runs an actual byte comparison restricted to
//!   the planned scope and reports exact phase metrics.
//!
//! Determinism contract: the same [`CorpusSpec`] always yields the same change
//! set, the same payloads, and the same aggregate digests, independent of
//! platform or run order.

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

// --- Internal deterministic primitives -------------------------------------

/// SplitMix64 finalizer: a fast, deterministic, well-mixed 64-bit transform.
fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Fixed-width hex encoding of a digest lane.
fn digest_hex(lane: u64) -> String {
    format!("{lane:016x}")
}

/// Wrap a 64-bit lane as the shared `diff_core::ContentRevision` type.
fn revision(lane: u64) -> ContentRevision {
    ContentRevision::of_bytes(digest_hex(lane).as_bytes())
}

/// Canonical corpus-relative path for slot `index` under `seed`.
fn rel_path(seed: u64, index: usize) -> String {
    format!("s{seed:016x}-f{index:08}.dat")
}

/// Per-file content revisions for one corpus slot: `(left, right)`.
///
/// Unchanged files share one digest; changed files get two distinct digests
/// derived from the same base mixing chain.
fn file_digests(seed: u64, index: u64, changed: bool) -> (u64, u64) {
    let base = mix64(seed ^ index.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    if !changed {
        (base, base)
    } else {
        (
            mix64(base ^ 0xD6E8_FEB8_6659_FD93),
            mix64(base.wrapping_add(0x9247_4B1C_6FE7_B3CB)),
        )
    }
}

/// Deterministic payload bytes for one corpus slot.
fn payload(seed: u64, index: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state = mix64(seed ^ index.wrapping_mul(0xC2B2_AE3D_27D4_EB4F));
    for b in out.iter_mut() {
        state = mix64(state);
        *b = (state >> 33) as u8;
    }
    out
}

/// Apply a deterministic mutation guaranteed to change the payload bytes.
fn mutate(bytes: &mut [u8], seed: u64, index: u64) {
    if bytes.is_empty() {
        return;
    }
    let mut state = mix64(seed ^ index.wrapping_mul(0xD6E8_FEB8_6659_FD93));
    let flips = (bytes.len() / 64).clamp(1, 16);
    for _ in 0..flips {
        state = mix64(state);
        bytes[(state % bytes.len() as u64) as usize] ^= 0xA5;
    }
    // Always flip byte 0 by an odd mask so the copy is guaranteed different.
    bytes[0] ^= 0x01;
}

/// Exact per-mille weight of a density variant.
fn permille(density: ChangeDensity) -> u32 {
    match density {
        ChangeDensity::ZeroPercent => 0,
        ChangeDensity::ZeroPointOnePercent => 1,
        ChangeDensity::OnePercent => 10,
        ChangeDensity::TenPercent => 100,
    }
}

/// Deterministically select the exact changed index set from `(seed, density)`
/// via a partial Fisher–Yates draw: exactly `n * permille / 1000` indices.
fn changed_indices(spec: &CorpusSpec) -> Vec<usize> {
    let n = spec.file_count;
    let k = n.saturating_mul(permille(spec.density) as usize) / 1000;
    if k == 0 || n == 0 {
        return Vec::new();
    }
    let mut pool: Vec<usize> = (0..n).collect();
    let mut pick = spec.seed ^ 0xA076_5E6D_3F21_9C15;
    for j in 0..k {
        pick = mix64(pick);
        let r = (pick % (n - j) as u64) as usize;
        pool.swap(j, j + r);
    }
    let mut picked = pool[..k].to_vec();
    picked.sort_unstable();
    picked
}

// --- Public types -----------------------------------------------------------

/// Fraction of corpus files that change between the left and right revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeDensity {
    /// No file changes between revisions.
    ZeroPercent,
    /// One file in a thousand changes.
    ZeroPointOnePercent,
    /// One file in a hundred changes.
    OnePercent,
    /// One file in ten changes.
    TenPercent,
}

/// Sizing specification for a deterministic synthetic corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusSpec {
    /// Total number of corpus files.
    pub file_count: usize,
    /// Fraction of files that differ between the left and right revisions.
    pub density: ChangeDensity,
    /// Deterministic seed controlling change selection and payload bytes.
    pub seed: u64,
    /// Payload size in bytes per file (used by byte materialization only).
    pub payload_bytes: usize,
}

/// One materialized synthetic corpus file with its per-file content revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticEntry {
    /// Corpus-relative path of the file.
    pub rel_path: String,
    /// Deterministic payload bytes.
    pub bytes: Vec<u8>,
    /// Per-file content revision digest.
    pub revision: ContentRevision,
}

/// Ground-truth verdict for one corpus path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TruthPair {
    /// Corpus-relative path.
    pub rel_path: String,
    /// Whether this file actually differs between the left and right revisions.
    pub expected_changed: bool,
}

/// Corpus-level metadata: the spec, exact change count, and aggregate digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusMetadata {
    /// The specification the corpus was generated from.
    pub spec: CorpusSpec,
    /// Exact number of changed files.
    pub changed_count: usize,
    /// Aggregate revision digest over all left-side files.
    pub left_digest: ContentRevision,
    /// Aggregate revision digest over all right-side files.
    pub right_digest: ContentRevision,
}

/// Measured work performed by one recomputation phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopePhaseMetrics {
    /// Number of tree paths enumerated during planning.
    pub scanned_paths: usize,
    /// Number of paths confirmed to be impacted (changed).
    pub impacted_paths: usize,
    /// Number of content objects actually read and hashed.
    pub objects_read: usize,
    /// Total payload bytes read on both sides during the phase.
    pub bytes_read: u64,
    /// Whether at least one content difference was observed.
    pub first_diff_seen: bool,
}

/// Why a recomputation scope is only partial rather than tree-wide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartialScopeReason {
    /// Change event hints did not cover the whole tree, so uncovered paths
    /// cannot be declared clean.
    IncompleteHintEvents {
        /// Number of event hints supplied by the caller.
        hinted: usize,
        /// Number of tree paths left unverified by the hints.
        unverified_paths: usize,
    },
}

/// A minimal honest recomputation scope derived from hints and the full tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecomputationScope {
    /// Paths known to need recomputation (hint-driven unless full fallback).
    pub dirty_paths: Vec<String>,
    /// Paths not covered by any hint; never claimed clean in partial mode.
    pub unverified_paths: Vec<String>,
    /// Paths this pass is allowed to read and compare.
    pub covered_only: Vec<String>,
    /// Whether the pass may claim the entire tree is clean.
    pub claims_full_tree_clean: bool,
    /// Set when the scope is partial, recording the honest reason.
    pub partial_reason: Option<PartialScopeReason>,
    /// Work measured for this phase.
    pub metrics: ScopePhaseMetrics,
}

// --- Public API -------------------------------------------------------------

/// Generate the exact ground truth for a deterministic corpus without
/// materializing payloads.
///
/// Runs in `O(N)` time and retains only the truth list, so it scales to
/// metadata-only benchmarks (`N = 100_000`) without allocating
/// `N * payload_bytes` buffers. The exact changed index set is selected
/// deterministically from `(seed, density)`, and the aggregate digests fold
/// per-file revisions in path order.
pub fn generate_corpus_manifest_truth(spec: &CorpusSpec) -> (CorpusMetadata, Vec<TruthPair>) {
    let changed = changed_indices(spec);
    let set: HashSet<usize> = changed.iter().copied().collect();
    let mut truth = Vec::with_capacity(spec.file_count);
    let (mut lf, mut rf) = (0x243F_6A88_85A3_08D3u64, 0x243F_6A88_85A3_08D3u64);
    for i in 0..spec.file_count {
        let ch = set.contains(&i);
        let (lh, rh) = file_digests(spec.seed, i as u64, ch);
        lf = mix64(lf ^ lh);
        rf = mix64(rf ^ rh);
        truth.push(TruthPair {
            rel_path: rel_path(spec.seed, i),
            expected_changed: ch,
        });
    }
    let metadata = CorpusMetadata {
        spec: spec.clone(),
        changed_count: changed.len(),
        left_digest: revision(lf),
        right_digest: revision(rf),
    };
    (metadata, truth)
}

/// Generate a deterministic corpus with materialized payloads.
///
/// Intended for smaller sets (e.g. `N = 1_000`) because it allocates two
/// payload buffers per file. Left and right sides share identical bytes for
/// unchanged files; changed files get a deterministic mutation on the right
/// side that is guaranteed to differ byte-wise from the left copy.
///
/// Returns `(metadata, left_files, right_files, truth_pairs)`, all in corpus
/// index order.
/// Materialized corpus tuple returned by [`generate_corpus_bytes`].
pub type MaterializedCorpus = (
    CorpusMetadata,
    Vec<(String, Vec<u8>)>,
    Vec<(String, Vec<u8>)>,
    Vec<TruthPair>,
);

/// Generate a deterministic corpus with materialized payload byte buffers.
pub fn generate_corpus_bytes(spec: &CorpusSpec) -> MaterializedCorpus {
    let changed = changed_indices(spec);
    let set: HashSet<usize> = changed.iter().copied().collect();
    let mut left = Vec::with_capacity(spec.file_count);
    let mut right = Vec::with_capacity(spec.file_count);
    let mut truth = Vec::with_capacity(spec.file_count);
    let (mut lf, mut rf) = (0x243F_6A88_85A3_08D3u64, 0x243F_6A88_85A3_08D3u64);
    for i in 0..spec.file_count {
        let ch = set.contains(&i);
        let path = rel_path(spec.seed, i);
        let lb = payload(spec.seed, i as u64, spec.payload_bytes);
        let mut rb = lb.clone();
        if ch {
            mutate(&mut rb, spec.seed, i as u64);
        }
        let (lh, rh) = file_digests(spec.seed, i as u64, ch);
        lf = mix64(lf ^ lh);
        rf = mix64(rf ^ rh);
        truth.push(TruthPair {
            rel_path: path.clone(),
            expected_changed: ch,
        });
        left.push((path.clone(), lb));
        right.push((path, rb));
    }
    let metadata = CorpusMetadata {
        spec: spec.clone(),
        changed_count: changed.len(),
        left_digest: revision(lf),
        right_digest: revision(rf),
    };
    (metadata, left, right, truth)
}

/// Generate a deterministic corpus with materialized payloads.
///
/// Alias of [`generate_corpus_bytes`] kept for symmetry with
/// [`generate_corpus_manifest_truth`]; intended for smaller sets where the
/// payload memory cost is acceptable.
pub fn generate_corpus_truth(spec: &CorpusSpec) -> MaterializedCorpus {
    generate_corpus_bytes(spec)
}

/// Plan the minimal honest recomputation scope for the given tree and hints.
///
/// Without `full_scan_fallback`, only `event_hints ∩ all_paths` become
/// `dirty_paths` / `covered_only`; every remaining path goes to
/// `unverified_paths`, `claims_full_tree_clean` is `false`, and the scope
/// records [`PartialScopeReason::IncompleteHintEvents`]. With
/// `full_scan_fallback`, the whole tree is covered, `unverified_paths` is
/// empty, and `claims_full_tree_clean` is `true`.
pub fn plan_minimal_scope(
    all_paths: &[String],
    event_hints: &[String],
    full_scan_fallback: bool,
) -> RecomputationScope {
    let metrics = ScopePhaseMetrics {
        scanned_paths: all_paths.len(),
        impacted_paths: 0,
        objects_read: 0,
        bytes_read: 0,
        first_diff_seen: false,
    };
    if full_scan_fallback {
        return RecomputationScope {
            dirty_paths: Vec::new(),
            unverified_paths: Vec::new(),
            covered_only: all_paths.to_vec(),
            claims_full_tree_clean: true,
            partial_reason: None,
            metrics,
        };
    }
    let known: HashSet<&String> = all_paths.iter().collect();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut dirty: Vec<String> = Vec::new();
    for hint in event_hints {
        if known.contains(hint) && seen.insert(hint.as_str()) {
            dirty.push(hint.clone());
        }
    }
    dirty.sort();
    let unverified: Vec<String> = all_paths
        .iter()
        .filter(|p| !seen.contains(p.as_str()))
        .cloned()
        .collect();
    RecomputationScope {
        partial_reason: Some(PartialScopeReason::IncompleteHintEvents {
            hinted: event_hints.len(),
            unverified_paths: unverified.len(),
        }),
        claims_full_tree_clean: false,
        covered_only: dirty.clone(),
        dirty_paths: dirty,
        unverified_paths: unverified,
        metrics,
    }
}

/// Run a byte comparison restricted to the planned scope and report the exact
/// phase metrics.
///
/// Only paths in `scope.covered_only` are read from both sides and compared;
/// with `full_scan_fallback = true` the whole tree is covered, so every change
/// is found (including ones no hint mentioned). Returns the changed paths in
/// scan order together with the executed [`RecomputationScope`].
pub fn execute_scoped_compare(
    left: &[(String, Vec<u8>)],
    right: &[(String, Vec<u8>)],
    event_hints: &[String],
    full_scan_fallback: bool,
) -> (Vec<String>, RecomputationScope) {
    let left_map: HashMap<&str, &Vec<u8>> = left.iter().map(|(p, b)| (p.as_str(), b)).collect();
    let right_map: HashMap<&str, &Vec<u8>> = right.iter().map(|(p, b)| (p.as_str(), b)).collect();
    let mut all_paths: Vec<String> = left.iter().map(|(p, _)| p.clone()).collect();
    for (p, _) in right {
        if !left_map.contains_key(p.as_str()) {
            all_paths.push(p.clone());
        }
    }
    let mut scope = plan_minimal_scope(&all_paths, event_hints, full_scan_fallback);
    let mut changed_found: Vec<String> = Vec::new();
    let mut objects = 0usize;
    let mut bytes = 0u64;
    for path in &scope.covered_only {
        let key = path.as_str();
        match (left_map.get(key), right_map.get(key)) {
            (Some(lb), Some(rb)) => {
                objects += 1;
                bytes += lb.len() as u64 + rb.len() as u64;
                if lb != rb {
                    scope.metrics.first_diff_seen = true;
                    changed_found.push(path.clone());
                }
            }
            // Present only on the right: an added file is a difference.
            (None, Some(rb)) => {
                objects += 1;
                bytes += rb.len() as u64;
                scope.metrics.first_diff_seen = true;
                changed_found.push(path.clone());
            }
            // Present only on the left: a deleted file is a difference.
            (Some(lb), None) => {
                objects += 1;
                bytes += lb.len() as u64;
                scope.metrics.first_diff_seen = true;
                changed_found.push(path.clone());
            }
            (None, None) => {}
        }
    }
    scope.metrics.impacted_paths = changed_found.len();
    scope.metrics.objects_read = objects;
    scope.metrics.bytes_read = bytes;
    (changed_found, scope)
}

// --- Tests ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(n: usize, density: ChangeDensity, seed: u64, payload_bytes: usize) -> CorpusSpec {
        CorpusSpec {
            file_count: n,
            density,
            seed,
            payload_bytes,
        }
    }

    fn expected_count(n: usize, density: ChangeDensity) -> usize {
        n * permille(density) as usize / 1000
    }

    #[test]
    fn manifest_truth_counts_and_determinism_across_sizes_and_densities() {
        for &n in &[1_000usize, 10_000, 100_000] {
            for density in [
                ChangeDensity::ZeroPercent,
                ChangeDensity::ZeroPointOnePercent,
                ChangeDensity::OnePercent,
                ChangeDensity::TenPercent,
            ] {
                let s = spec(n, density, 0xDEAD_BEEF, 0);
                let (m1, t1) = generate_corpus_manifest_truth(&s);
                let (m2, t2) = generate_corpus_manifest_truth(&s);
                assert_eq!(m1, m2, "metadata not deterministic for n={n}");
                assert_eq!(t1, t2, "truth not deterministic for n={n}");
                let expect = expected_count(n, density);
                assert_eq!(m1.changed_count, expect, "wrong count for n={n}");
                assert_eq!(
                    m1.changed_count,
                    t1.iter().filter(|p| p.expected_changed).count()
                );
                assert_eq!(t1.len(), n);
                let unique: HashSet<&str> = t1.iter().map(|p| p.rel_path.as_str()).collect();
                assert_eq!(unique.len(), n, "duplicate paths for n={n}");
                if density == ChangeDensity::ZeroPercent {
                    assert_eq!(
                        m1.left_digest, m1.right_digest,
                        "clean tree must fold equal"
                    );
                } else {
                    assert_ne!(
                        m1.left_digest, m1.right_digest,
                        "dirty tree must fold unequal"
                    );
                }
            }
        }
    }

    #[test]
    fn byte_corpus_matches_manifest_truth_and_mutates_changed_files() {
        let s = spec(200, ChangeDensity::TenPercent, 42, 64);
        let (m, left, right, truth) = generate_corpus_bytes(&s);
        let (m_manifest, manifest_truth) = generate_corpus_manifest_truth(&s);
        assert_eq!(m.spec, m_manifest.spec);
        assert_eq!(m.changed_count, m_manifest.changed_count);
        assert_eq!(m.left_digest, m_manifest.left_digest);
        assert_eq!(m.right_digest, m_manifest.right_digest);
        assert_eq!(truth, manifest_truth);
        for (i, (lp, lb)) in left.iter().enumerate() {
            let (rp, rb) = &right[i];
            assert_eq!(lp, rp);
            assert_eq!(lb.len(), s.payload_bytes);
            if truth[i].expected_changed {
                assert_ne!(lb, rb, "changed file {i} has identical bytes");
            } else {
                assert_eq!(lb, rb, "unchanged file {i} differs");
            }
        }
    }

    type SideFiles = Vec<(String, Vec<u8>)>;

    fn fixture(n: usize, modified: &[usize]) -> (SideFiles, SideFiles) {
        let mut left = Vec::new();
        let mut right = Vec::new();
        for i in 0..n {
            let path = format!("file_{i:03}.dat");
            let base = payload(7, i as u64, 32);
            let mut rb = base.clone();
            if modified.contains(&i) {
                mutate(&mut rb, 7, i as u64);
            }
            left.push((path.clone(), base));
            right.push((path, rb));
        }
        (left, right)
    }

    #[test]
    fn scoped_pass_finds_hinted_change_and_admits_partial_coverage() {
        let (left, right) = fixture(200, &[50, 150]);
        let hints = vec!["file_050.dat".to_string()];

        let (found, scope) = execute_scoped_compare(&left, &right, &hints, false);
        assert_eq!(found, vec!["file_050.dat".to_string()]);
        assert_eq!(scope.dirty_paths, vec!["file_050.dat".to_string()]);
        assert_eq!(scope.covered_only, scope.dirty_paths);
        assert_eq!(scope.unverified_paths.len(), 199);
        assert!(!scope.claims_full_tree_clean);
        assert_eq!(
            scope.partial_reason,
            Some(PartialScopeReason::IncompleteHintEvents {
                hinted: 1,
                unverified_paths: 199,
            })
        );
        assert_eq!(scope.metrics.objects_read, 1);
        assert_eq!(scope.metrics.impacted_paths, 1);
        assert_eq!(scope.metrics.bytes_read, 64);
        assert!(scope.metrics.first_diff_seen);
        // The missed change (file_150) must sit in unverified, never claimed clean.
        assert!(scope.unverified_paths.iter().any(|p| p == "file_150.dat"));

        let (found_full, scope_full) = execute_scoped_compare(&left, &right, &hints, true);
        assert_eq!(found_full.len(), 2);
        assert!(found_full.contains(&"file_050.dat".to_string()));
        assert!(found_full.contains(&"file_150.dat".to_string()));
        assert!(scope_full.unverified_paths.is_empty());
        assert!(scope_full.claims_full_tree_clean);
        assert_eq!(scope_full.partial_reason, None);
        assert_eq!(scope_full.metrics.objects_read, 200);
        assert_eq!(scope_full.metrics.impacted_paths, 2);
        assert_eq!(scope_full.metrics.scanned_paths, 200);
        assert_eq!(scope_full.metrics.bytes_read, 200 * 2 * 32);
    }

    #[test]
    fn scoped_pass_with_clean_hints_finds_nothing_and_stays_partial() {
        let (left, right) = fixture(64, &[]);
        let hints = vec!["file_001.dat".to_string()];
        let (found, scope) = execute_scoped_compare(&left, &right, &hints, false);
        assert!(found.is_empty());
        assert!(!scope.claims_full_tree_clean);
        assert_eq!(scope.unverified_paths.len(), 63);
        assert_eq!(scope.metrics.impacted_paths, 0);
        assert!(!scope.metrics.first_diff_seen);
        let (found_full, _) = execute_scoped_compare(&left, &right, &hints, true);
        assert!(found_full.is_empty());
    }

    #[test]
    fn hints_outside_tree_are_ignored_and_deduplicated() {
        let paths: Vec<String> = (0..10).map(|i| format!("p{i}")).collect();
        let hints = vec!["p3".to_string(), "p3".to_string(), "ghost".to_string()];
        let scope = plan_minimal_scope(&paths, &hints, false);
        assert_eq!(scope.dirty_paths, vec!["p3".to_string()]);
        assert_eq!(scope.unverified_paths.len(), 9);
    }

    #[test]
    fn changed_indices_are_exact_subset_across_seeds() {
        let s = spec(1_000, ChangeDensity::OnePercent, 99, 0);
        let a = changed_indices(&s);
        let b = changed_indices(&s);
        assert_eq!(a, b);
        assert_eq!(a.len(), expected_count(1_000, ChangeDensity::OnePercent));
        let unique: HashSet<usize> = a.iter().copied().collect();
        assert_eq!(unique.len(), a.len());
        assert!(a.iter().all(|&i| i < 1_000));
    }

    #[test]
    fn scoped_pass_detects_added_and_deleted_paths() {
        let same = b"same-bytes".to_vec();
        let deleted = b"left-only".to_vec();
        let added = b"right-only".to_vec();
        let left = vec![
            ("same.dat".to_string(), same.clone()),
            ("deleted.dat".to_string(), deleted.clone()),
        ];
        let right = vec![
            ("same.dat".to_string(), same.clone()),
            ("added.dat".to_string(), added.clone()),
        ];
        let hints = vec!["deleted.dat".to_string(), "added.dat".to_string()];

        let (found, scope) = execute_scoped_compare(&left, &right, &hints, false);
        let expected_dirty = vec!["added.dat".to_string(), "deleted.dat".to_string()];
        assert_eq!(scope.dirty_paths, expected_dirty);
        assert_eq!(found, expected_dirty);
        assert!(scope.metrics.first_diff_seen);
        assert_eq!(scope.metrics.impacted_paths, 2);
        assert_eq!(scope.metrics.objects_read, 2);
        assert_eq!(
            scope.metrics.bytes_read,
            added.len() as u64 + deleted.len() as u64
        );
        assert_eq!(scope.unverified_paths, vec!["same.dat".to_string()]);

        // Full scan fallback must also surface both presence differences while
        // counting the identical pair once.
        let (found_full, scope_full) = execute_scoped_compare(&left, &right, &[], true);
        assert!(found_full.contains(&"added.dat".to_string()));
        assert!(found_full.contains(&"deleted.dat".to_string()));
        assert!(!found_full.contains(&"same.dat".to_string()));
        assert!(scope_full.metrics.first_diff_seen);
        assert_eq!(scope_full.metrics.impacted_paths, 2);
        assert_eq!(scope_full.metrics.objects_read, 3);
        assert_eq!(
            scope_full.metrics.bytes_read,
            (same.len() * 2 + deleted.len() + added.len()) as u64
        );
        assert!(scope_full.unverified_paths.is_empty());
        assert!(scope_full.claims_full_tree_clean);
    }
}
