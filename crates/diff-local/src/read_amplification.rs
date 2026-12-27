//! Per-phase byte read amplification metrics and revision-constrained digest reuse.
#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Actual per-phase byte counters recorded while reading a corpus.
///
/// Every field counts bytes physically read by the corresponding pipeline
/// phase; no value is ever estimated from wall-clock time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseByteCounters {
    /// Bytes read while scanning the file manifest and directory entries.
    pub scan_bytes: u64,
    /// Bytes read while pre-hashing files before pairing.
    pub prehash_bytes: u64,
    /// Bytes read while pairing changed files for comparison.
    pub pair_bytes: u64,
    /// Bytes read while post-verifying computed results against inputs.
    pub post_verify_bytes: u64,
    /// Bytes read while serving paged output to consumers.
    pub page_bytes: u64,
    /// Logical bytes the output tree actually requires (denominator baseline).
    pub logical_tree_bytes: u64,
}

/// Read amplification as exact integer milli-units of the logical baseline.
///
/// `DefinedMilli(v)` means `total_read * 1000 / logical_tree_bytes`, computed
/// with integer arithmetic so no floating-point inaccuracy can creep in.
/// A zero-byte logical tree makes the ratio meaningless, so the explicit
/// [`AmplificationRatio::ZeroDenominatorNotApplicable`] variant is returned
/// instead of dividing by zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AmplificationRatio {
    /// Amplification expressed as `(total_read * 1000) / logical_tree_bytes`.
    DefinedMilli(u64),
    /// The logical tree has zero bytes, so the ratio does not apply.
    ZeroDenominatorNotApplicable,
}

/// Aggregate read-cost report for one corpus evaluation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadCostReport {
    /// Number of files in the evaluated corpus.
    pub file_count: usize,
    /// Change density in basis points (10_000 bps == 100% of files changed).
    pub change_density_bps: u32,
    /// Whether the run benefited from a warm digest cache.
    pub warm_cache: bool,
    /// Actual per-phase byte counters for the run.
    pub counters: PhaseByteCounters,
    /// Total bytes actually read: scan + prehash + pair + post-verify + page.
    pub total_bytes_read: u64,
    /// Read amplification relative to the logical tree byte baseline.
    pub amplification: AmplificationRatio,
    /// Always `true`: bytes are measured directly, never inferred from time.
    pub measured_bytes_not_wall_clock: bool,
}

/// Cached metadata for one file, used to decide whether a stored digest may
/// be reused without re-reading the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedFileMeta {
    /// Repository-relative path of the cached file.
    pub rel_path: String,
    /// Cached size in bytes.
    pub size_bytes: u64,
    /// Cached modification timestamp as `(seconds, nanos)` since the unix epoch.
    pub modified_unix_nanos: Option<(i64, u32)>,
    /// Content revision bound to the cached digest.
    pub content_revision: ContentRevision,
    /// Whether this cache entry is known to be expired and untrustworthy.
    pub stale: bool,
}

/// Verification strength policy for digest-reuse decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerifyPolicy {
    /// Trust cached metadata stamps only; never read file bytes.
    QuickMetadataOnly,
    /// Reuse stored digests only while metadata stamps and revisions are clean.
    DigestReuseIfClean,
    /// Always re-read both sides and compare bytes directly.
    StrongReVerify,
}

/// Outcome of a drift-safe reuse evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReuseOutcome {
    /// Equality was established on trustworthy evidence.
    VerifiedEqual,
    /// The two sides were proven different.
    VerifiedDifferent,
    /// Equality could not be established; a re-verification pass is required.
    /// The payload explains why reuse was refused.
    UnknownRequiresReverify {
        /// Human-readable reason reuse was refused.
        reason: String,
    },
}

/// Report of one cache-versus-strong verification decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftCheckReport {
    /// The reuse decision taken for this file pair.
    pub outcome: ReuseOutcome,
    /// Edits that direct re-reading caught but reuse would have missed
    /// (`1` when a difference was proven, `0` otherwise).
    pub missed_edits_under_strong: usize,
    /// Paths whose equality could not be verified under the chosen policy.
    pub unverified_paths: Vec<String>,
    /// Bytes physically read to reach the decision (zero for metadata-only paths).
    pub read_bytes: u64,
}

/// Builds a [`ReadCostReport`] from measured per-phase counters.
///
/// The total is the sum of scan, prehash, pair, post-verify and page bytes;
/// `logical_tree_bytes` is the ratio denominator only. When it is zero the
/// amplification is [`AmplificationRatio::ZeroDenominatorNotApplicable`]
/// rather than a division by zero. I/O is never estimated from wall clock:
/// [`ReadCostReport::measured_bytes_not_wall_clock`] is always `true`.
pub fn compute_read_cost(
    file_count: usize,
    change_density_bps: u32,
    warm_cache: bool,
    counters: PhaseByteCounters,
) -> ReadCostReport {
    let total_bytes_read = counters
        .scan_bytes
        .saturating_add(counters.prehash_bytes)
        .saturating_add(counters.pair_bytes)
        .saturating_add(counters.post_verify_bytes)
        .saturating_add(counters.page_bytes);
    let amplification = match total_bytes_read
        .saturating_mul(1000)
        .checked_div(counters.logical_tree_bytes)
    {
        Some(ratio) => AmplificationRatio::DefinedMilli(ratio),
        None => AmplificationRatio::ZeroDenominatorNotApplicable,
    };
    ReadCostReport {
        file_count,
        change_density_bps,
        warm_cache,
        counters,
        total_bytes_read,
        amplification,
        measured_bytes_not_wall_clock: true,
    }
}

/// Simulates or measures real-byte read cost for a corpus of file sizes.
///
/// The byte model is deterministic and counts actual bytes, never time:
///
/// - `scan_bytes` reads every file once (`sum(sizes)`).
/// - `prehash_bytes` reads every file when cold, but only the changed files
///   when `warm_cache` is set (unchanged files reuse cached digests).
/// - `pair_bytes` and `post_verify_bytes` each read the changed files once.
/// - `page_bytes` reads at most `page_limit` bytes per file.
/// - `logical_tree_bytes` is the changed-file byte total (the denominator).
///
/// Out-of-range indices in `changed_indices` are ignored. The change density
/// is derived as `changed_count * 10_000 / file_count` basis points.
pub fn simulate_or_measure_corpus_read_cost(
    sizes: &[u64],
    changed_indices: &[usize],
    warm_cache: bool,
    page_limit: usize,
) -> ReadCostReport {
    let mut changed_mask = vec![false; sizes.len()];
    let mut changed_count = 0usize;
    for &idx in changed_indices {
        if idx < sizes.len() && !changed_mask[idx] {
            changed_mask[idx] = true;
            changed_count += 1;
        }
    }

    let mut scan_bytes = 0u64;
    let mut all_bytes = 0u64;
    let mut changed_bytes = 0u64;
    let mut page_bytes = 0u64;
    for (i, &size) in sizes.iter().enumerate() {
        scan_bytes = scan_bytes.saturating_add(size);
        all_bytes = all_bytes.saturating_add(size);
        page_bytes = page_bytes.saturating_add(size.min(page_limit as u64));
        if changed_mask[i] {
            changed_bytes = changed_bytes.saturating_add(size);
        }
    }

    let prehash_bytes = if warm_cache { changed_bytes } else { all_bytes };
    let counters = PhaseByteCounters {
        scan_bytes,
        prehash_bytes,
        pair_bytes: changed_bytes,
        post_verify_bytes: changed_bytes,
        page_bytes,
        logical_tree_bytes: changed_bytes,
    };
    let change_density_bps = if sizes.is_empty() {
        0
    } else {
        ((changed_count as u64) * 10_000 / sizes.len() as u64) as u32
    };
    compute_read_cost(sizes.len(), change_density_bps, warm_cache, counters)
}

/// Decides whether cached digests may be reused for one file pair, or whether
/// the bytes must be re-read, under drift-safe rules.
///
/// Safety invariants enforced here:
///
/// - A `permission_gap` ALWAYS yields
///   [`ReuseOutcome::UnknownRequiresReverify`] with reason `"permission gap"`;
///   equality can never be claimed across a permission gap.
/// - Mid-walk drift or any `stale` cache entry forces
///   [`ReuseOutcome::UnknownRequiresReverify`] under
///   [`VerifyPolicy::QuickMetadataOnly`] and [`VerifyPolicy::DigestReuseIfClean`];
///   expired caches and drifted walks are never trusted.
/// - Under [`VerifyPolicy::QuickMetadataOnly`], an observed same-size/same-mtime
///   stamp (`same_stamp_observed`) refuses [`ReuseOutcome::VerifiedEqual`], so a
///   same-size same-mtime overwrite (`AB` vs `AC`) can never silently pass.
/// - Under [`VerifyPolicy::DigestReuseIfClean`], equal sizes with differing
///   metadata stamps reuse the cached digest when both content revisions are
///   equal, and prove [`ReuseOutcome::VerifiedDifferent`] only when the cached
///   content revisions themselves differ. A timestamp-only change (`touch`)
///   with an unchanged content revision never yields `VerifiedDifferent`.
/// - Under [`VerifyPolicy::QuickMetadataOnly`], changed metadata stamps never
///   prove equality or inequality on their own: [`ReuseOutcome::VerifiedEqual`]
///   is only allowed when the metadata stamp matches and cached revisions
///   agree, while a changed stamp yields
///   [`ReuseOutcome::UnknownRequiresReverify`].
/// - [`VerifyPolicy::StrongReVerify`] reads both sides directly
///   (`read_bytes = left.len() + right.len()`) and catches same-size overwrites
///   as [`ReuseOutcome::VerifiedDifferent`].
#[allow(clippy::too_many_arguments)]
pub fn evaluate_cache_vs_strong(
    left: &[u8],
    right: &[u8],
    rel_path: &str,
    cached_left: Option<&CachedFileMeta>,
    cached_right: Option<&CachedFileMeta>,
    same_stamp_observed: bool,
    mid_walk_drifted: bool,
    permission_gap: bool,
    policy: VerifyPolicy,
) -> DriftCheckReport {
    if permission_gap {
        return unknown_reverify(rel_path, "permission gap");
    }

    match &policy {
        VerifyPolicy::StrongReVerify => {
            let read_bytes = (left.len() as u64).saturating_add(right.len() as u64);
            if left == right {
                DriftCheckReport {
                    outcome: ReuseOutcome::VerifiedEqual,
                    missed_edits_under_strong: 0,
                    unverified_paths: Vec::new(),
                    read_bytes,
                }
            } else {
                DriftCheckReport {
                    outcome: ReuseOutcome::VerifiedDifferent,
                    missed_edits_under_strong: 1,
                    unverified_paths: Vec::new(),
                    read_bytes,
                }
            }
        }
        VerifyPolicy::QuickMetadataOnly | VerifyPolicy::DigestReuseIfClean => {
            if mid_walk_drifted {
                return unknown_reverify(rel_path, "mid-walk drift observed");
            }
            let stale =
                cached_left.is_some_and(|m| m.stale) || cached_right.is_some_and(|m| m.stale);
            if stale {
                return unknown_reverify(rel_path, "stale cache entry");
            }
            if same_stamp_observed {
                return unknown_reverify(rel_path, "same size/mtime stamp observed");
            }
            match (cached_left, cached_right) {
                (Some(a), Some(b)) => {
                    if a.size_bytes != b.size_bytes {
                        // Different byte lengths prove the contents cannot be
                        // identical, regardless of timestamps.
                        DriftCheckReport {
                            outcome: ReuseOutcome::VerifiedDifferent,
                            missed_edits_under_strong: 0,
                            unverified_paths: Vec::new(),
                            read_bytes: 0,
                        }
                    } else if a.modified_unix_nanos == b.modified_unix_nanos {
                        if a.content_revision == b.content_revision {
                            DriftCheckReport {
                                outcome: ReuseOutcome::VerifiedEqual,
                                missed_edits_under_strong: 0,
                                unverified_paths: Vec::new(),
                                read_bytes: 0,
                            }
                        } else {
                            // Contradictory cached metadata (same stamp, different
                            // content revision) cannot prove equality or difference.
                            unknown_reverify(rel_path, "cached content revisions disagree")
                        }
                    } else if a.content_revision == b.content_revision {
                        // The metadata timestamp changed (for example a `touch`
                        // of an unchanged file), but the cached content revision
                        // is identical. Never report `VerifiedDifferent` from
                        // the timestamp change alone; only a clean digest-reuse
                        // policy may reuse the matching revision.
                        if matches!(&policy, VerifyPolicy::DigestReuseIfClean) {
                            DriftCheckReport {
                                outcome: ReuseOutcome::VerifiedEqual,
                                missed_edits_under_strong: 0,
                                unverified_paths: Vec::new(),
                                read_bytes: 0,
                            }
                        } else {
                            unknown_reverify(
                                rel_path,
                                "modification timestamp changed; re-verification required",
                            )
                        }
                    } else if matches!(&policy, VerifyPolicy::DigestReuseIfClean) {
                        // Equal sizes, changed timestamps and differing cached
                        // content revisions prove the bytes differ.
                        DriftCheckReport {
                            outcome: ReuseOutcome::VerifiedDifferent,
                            missed_edits_under_strong: 0,
                            unverified_paths: Vec::new(),
                            read_bytes: 0,
                        }
                    } else {
                        // Quick metadata-only never trusts cached revisions as
                        // proof of difference; require a real re-verification.
                        unknown_reverify(
                            rel_path,
                            "modification timestamp changed; cached digests disagree; re-verification required",
                        )
                    }
                }
                _ => unknown_reverify(rel_path, "cache miss"),
            }
        }
    }
}

/// Builds an [`ReuseOutcome::UnknownRequiresReverify`] report that lists
/// `rel_path` as unverified and records zero bytes read.
fn unknown_reverify(rel_path: &str, reason: &str) -> DriftCheckReport {
    DriftCheckReport {
        outcome: ReuseOutcome::UnknownRequiresReverify {
            reason: reason.to_string(),
        },
        missed_edits_under_strong: 0,
        unverified_paths: vec![rel_path.to_string()],
        read_bytes: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diff_core::ContentRevision;

    fn meta(
        rel_path: &str,
        size_bytes: u64,
        mtime: Option<(i64, u32)>,
        stale: bool,
    ) -> CachedFileMeta {
        CachedFileMeta {
            rel_path: rel_path.to_string(),
            size_bytes,
            modified_unix_nanos: mtime,
            content_revision: ContentRevision::of_bytes(&[]),
            stale,
        }
    }

    fn corpus(size: u64, bps: u32) -> (Vec<u64>, Vec<usize>) {
        let sizes = vec![size; 10_000];
        let changed = (10_000usize * (bps as usize)) / 10_000;
        (sizes, (0..changed).collect())
    }

    #[test]
    fn corpus_byte_accounting_cold_and_warm_all_densities() {
        for &size in &[1_000u64, 10_000, 100_000] {
            for &bps in &[0u32, 10, 100, 1000] {
                let (sizes, changed) = corpus(size, bps);
                for &warm in &[false, true] {
                    let r = simulate_or_measure_corpus_read_cost(&sizes, &changed, warm, 4096);
                    let n = sizes.len() as u64;
                    let c = changed.len() as u64;
                    let scan = n * size;
                    let prehash = if warm { c * size } else { n * size };
                    let pair = c * size;
                    let post = c * size;
                    let page = n * size.min(4096);
                    assert_eq!(
                        r.counters,
                        PhaseByteCounters {
                            scan_bytes: scan,
                            prehash_bytes: prehash,
                            pair_bytes: pair,
                            post_verify_bytes: post,
                            page_bytes: page,
                            logical_tree_bytes: pair,
                        }
                    );
                    assert_eq!(r.total_bytes_read, scan + prehash + pair + post + page);
                    assert_eq!(r.file_count, 10_000);
                    assert_eq!(r.change_density_bps, bps);
                    assert_eq!(r.warm_cache, warm);
                    assert!(r.measured_bytes_not_wall_clock);
                    let logical = c * size;
                    let expected =
                        match r.total_bytes_read.saturating_mul(1000).checked_div(logical) {
                            Some(v) => AmplificationRatio::DefinedMilli(v),
                            None => AmplificationRatio::ZeroDenominatorNotApplicable,
                        };
                    assert_eq!(r.amplification, expected);
                }
            }
        }
    }

    #[test]
    fn zero_byte_tree_denominator_is_not_applicable() {
        let counters = PhaseByteCounters {
            scan_bytes: 10,
            prehash_bytes: 0,
            pair_bytes: 0,
            post_verify_bytes: 0,
            page_bytes: 0,
            logical_tree_bytes: 0,
        };
        let r = compute_read_cost(1, 0, false, counters);
        assert_eq!(r.total_bytes_read, 10);
        assert_eq!(
            r.amplification,
            AmplificationRatio::ZeroDenominatorNotApplicable
        );

        let counters = PhaseByteCounters {
            scan_bytes: 600,
            prehash_bytes: 200,
            pair_bytes: 100,
            post_verify_bytes: 50,
            page_bytes: 50,
            logical_tree_bytes: 200,
        };
        let r = compute_read_cost(2, 500, true, counters);
        assert_eq!(r.total_bytes_read, 1000);
        assert_eq!(r.amplification, AmplificationRatio::DefinedMilli(5000));
    }

    #[test]
    fn strong_reverify_catches_same_size_mtime_overwrite() {
        let stamp = Some((1_700_000_000_000_000_000i64, 0u32));
        let left_meta = meta("a/x.txt", 2, stamp, false);
        let right_meta = meta("a/y.txt", 2, stamp, false);

        let strong = evaluate_cache_vs_strong(
            b"AB",
            b"AC",
            "a/x.txt",
            Some(&left_meta),
            Some(&right_meta),
            true,
            false,
            false,
            VerifyPolicy::StrongReVerify,
        );
        assert_eq!(strong.outcome, ReuseOutcome::VerifiedDifferent);
        assert_eq!(strong.read_bytes, 4);
        assert_eq!(strong.missed_edits_under_strong, 1);
        assert!(strong.unverified_paths.is_empty());

        // Quick metadata-only must refuse equality on an identical stamp.
        let quick = evaluate_cache_vs_strong(
            b"AB",
            b"AC",
            "a/x.txt",
            Some(&left_meta),
            Some(&right_meta),
            true,
            false,
            false,
            VerifyPolicy::QuickMetadataOnly,
        );
        assert_ne!(quick.outcome, ReuseOutcome::VerifiedEqual);
        assert!(matches!(
            quick.outcome,
            ReuseOutcome::UnknownRequiresReverify { .. }
        ));
        assert_eq!(quick.read_bytes, 0);
    }

    #[test]
    fn mid_walk_drift_forces_unknown_under_reuse_policies() {
        let stamp = Some((1_700_000_000_000_000_000i64, 0u32));
        let left_meta = meta("a/x.txt", 2, stamp, false);
        let right_meta = meta("a/y.txt", 2, stamp, false);
        for policy in [
            VerifyPolicy::QuickMetadataOnly,
            VerifyPolicy::DigestReuseIfClean,
        ] {
            let report = evaluate_cache_vs_strong(
                b"AB",
                b"AB",
                "a/x.txt",
                Some(&left_meta),
                Some(&right_meta),
                false,
                true,
                false,
                policy,
            );
            assert_eq!(
                report.outcome,
                ReuseOutcome::UnknownRequiresReverify {
                    reason: "mid-walk drift observed".to_string()
                }
            );
            assert_eq!(report.read_bytes, 0);
        }
        let strong = evaluate_cache_vs_strong(
            b"AB",
            b"AB",
            "a/x.txt",
            Some(&left_meta),
            Some(&right_meta),
            false,
            true,
            false,
            VerifyPolicy::StrongReVerify,
        );
        assert_eq!(strong.outcome, ReuseOutcome::VerifiedEqual);
        assert_eq!(strong.read_bytes, 4);
    }

    #[test]
    fn permission_gap_never_claims_equality() {
        let stamp = Some((1_700_000_000_000_000_000i64, 0u32));
        let left_meta = meta("a/x.txt", 2, stamp, false);
        let right_meta = meta("a/y.txt", 2, stamp, false);
        for policy in [
            VerifyPolicy::QuickMetadataOnly,
            VerifyPolicy::DigestReuseIfClean,
            VerifyPolicy::StrongReVerify,
        ] {
            let report = evaluate_cache_vs_strong(
                b"AB",
                b"AB",
                "a/x.txt",
                Some(&left_meta),
                Some(&right_meta),
                false,
                false,
                true,
                policy,
            );
            assert_eq!(
                report.outcome,
                ReuseOutcome::UnknownRequiresReverify {
                    reason: "permission gap".to_string()
                }
            );
            assert_eq!(report.read_bytes, 0);
            assert_eq!(report.unverified_paths, vec!["a/x.txt".to_string()]);
        }
    }

    #[test]
    fn stale_cache_triggers_unknown_requires_reverify() {
        let stamp = Some((1_700_000_000_000_000_000i64, 0u32));
        let stale_left = meta("a/x.txt", 2, stamp, true);
        let right_meta = meta("a/y.txt", 2, stamp, false);
        for policy in [
            VerifyPolicy::QuickMetadataOnly,
            VerifyPolicy::DigestReuseIfClean,
        ] {
            let report = evaluate_cache_vs_strong(
                b"AB",
                b"AC",
                "a/x.txt",
                Some(&stale_left),
                Some(&right_meta),
                false,
                false,
                false,
                policy,
            );
            assert_eq!(
                report.outcome,
                ReuseOutcome::UnknownRequiresReverify {
                    reason: "stale cache entry".to_string()
                }
            );
        }
        let strong = evaluate_cache_vs_strong(
            b"AB",
            b"AC",
            "a/x.txt",
            Some(&stale_left),
            Some(&right_meta),
            false,
            false,
            false,
            VerifyPolicy::StrongReVerify,
        );
        assert_eq!(strong.outcome, ReuseOutcome::VerifiedDifferent);
        assert_eq!(strong.read_bytes, 4);
    }

    #[test]
    fn clean_cache_metadata_paths() {
        let stamp = Some((1_700_000_000_000_000_000i64, 0u32));
        let left_meta = meta("a/x.txt", 4, stamp, false);
        let same_right = meta("a/y.txt", 4, stamp, false);
        let diff_right = meta("a/y.txt", 5, stamp, false);

        let equal = evaluate_cache_vs_strong(
            b"ABCD",
            b"ABCD",
            "a/x.txt",
            Some(&left_meta),
            Some(&same_right),
            false,
            false,
            false,
            VerifyPolicy::DigestReuseIfClean,
        );
        assert_eq!(equal.outcome, ReuseOutcome::VerifiedEqual);

        let different = evaluate_cache_vs_strong(
            b"ABCD",
            b"ABCD",
            "a/x.txt",
            Some(&left_meta),
            Some(&diff_right),
            false,
            false,
            false,
            VerifyPolicy::DigestReuseIfClean,
        );
        assert_eq!(different.outcome, ReuseOutcome::VerifiedDifferent);

        let miss = evaluate_cache_vs_strong(
            b"ABCD",
            b"ABCD",
            "a/x.txt",
            None,
            Some(&same_right),
            false,
            false,
            false,
            VerifyPolicy::QuickMetadataOnly,
        );
        assert_eq!(
            miss.outcome,
            ReuseOutcome::UnknownRequiresReverify {
                reason: "cache miss".to_string()
            }
        );
    }

    #[test]
    fn mtime_only_change_never_reports_verified_different() {
        let old_stamp = Some((1_700_000_000_000_000_000i64, 0u32));
        let touched_stamp = Some((1_700_000_500_000_000_000i64, 0u32));
        let revision = ContentRevision::of_bytes(b"unchanged-bytes");
        let left = CachedFileMeta {
            rel_path: "a/x.txt".to_string(),
            size_bytes: 15,
            modified_unix_nanos: old_stamp,
            content_revision: revision.clone(),
            stale: false,
        };
        // Same size and identical content revision, but `touch` changed mtime.
        let touched = CachedFileMeta {
            rel_path: "a/y.txt".to_string(),
            size_bytes: 15,
            modified_unix_nanos: touched_stamp,
            content_revision: revision,
            stale: false,
        };

        for policy in [
            VerifyPolicy::QuickMetadataOnly,
            VerifyPolicy::DigestReuseIfClean,
        ] {
            let report = evaluate_cache_vs_strong(
                b"unchanged-bytes",
                b"unchanged-bytes",
                "a/x.txt",
                Some(&left),
                Some(&touched),
                false,
                false,
                false,
                policy,
            );
            assert_ne!(
                report.outcome,
                ReuseOutcome::VerifiedDifferent,
                "an mtime-only change must never prove content different"
            );
            assert_eq!(report.read_bytes, 0);
        }

        let reused = evaluate_cache_vs_strong(
            b"unchanged-bytes",
            b"unchanged-bytes",
            "a/x.txt",
            Some(&left),
            Some(&touched),
            false,
            false,
            false,
            VerifyPolicy::DigestReuseIfClean,
        );
        assert_eq!(reused.outcome, ReuseOutcome::VerifiedEqual);

        let quick = evaluate_cache_vs_strong(
            b"unchanged-bytes",
            b"unchanged-bytes",
            "a/x.txt",
            Some(&left),
            Some(&touched),
            false,
            false,
            false,
            VerifyPolicy::QuickMetadataOnly,
        );
        assert!(matches!(
            quick.outcome,
            ReuseOutcome::UnknownRequiresReverify { .. }
        ));

        // Differing cached revisions at equal size are genuine evidence of
        // difference for digest reuse, while quick metadata-only still asks
        // for re-verification rather than trusting mtime alone.
        let changed = CachedFileMeta {
            rel_path: "a/y.txt".to_string(),
            size_bytes: 15,
            modified_unix_nanos: touched_stamp,
            content_revision: ContentRevision::of_bytes(b"changed-bytes!!"),
            stale: false,
        };
        let digest_diff = evaluate_cache_vs_strong(
            b"unchanged-bytes",
            b"changed-bytes!!",
            "a/x.txt",
            Some(&left),
            Some(&changed),
            false,
            false,
            false,
            VerifyPolicy::DigestReuseIfClean,
        );
        assert_eq!(digest_diff.outcome, ReuseOutcome::VerifiedDifferent);

        let quick_diff = evaluate_cache_vs_strong(
            b"unchanged-bytes",
            b"changed-bytes!!",
            "a/x.txt",
            Some(&left),
            Some(&changed),
            false,
            false,
            false,
            VerifyPolicy::QuickMetadataOnly,
        );
        assert_ne!(quick_diff.outcome, ReuseOutcome::VerifiedEqual);
        assert_ne!(quick_diff.outcome, ReuseOutcome::VerifiedDifferent);
    }

    #[test]
    fn out_of_range_changed_indices_are_ignored() {
        let sizes = vec![1_000u64, 2_000, 3_000];
        let r = simulate_or_measure_corpus_read_cost(&sizes, &[0, 5, 1], false, 4096);
        assert_eq!(r.file_count, 3);
        assert_eq!(r.change_density_bps, 6666);
        assert_eq!(r.counters.pair_bytes, 3_000);
        assert_eq!(r.counters.scan_bytes, 6_000);
    }
}
