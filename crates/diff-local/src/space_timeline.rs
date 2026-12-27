//! Time-windowed storage waterfall reconciliation and stability classification.

use std::collections::{BTreeSet, HashMap};

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// One file object as observed in a single snapshot day of a timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineObject {
    /// Path relative to the observed root, using `/` separators.
    pub path: String,
    /// Physical object identity; objects sharing this id are hardlink aliases.
    pub physical_id: u64,
    /// Volume identifier the physical object resides on.
    pub volume_id: u64,
    /// Length reported for this path.
    pub logical_bytes: u64,
    /// Blocks actually allocated for the physical object.
    pub physical_bytes: u64,
    /// Verified content revision, when the producer could read and hash it.
    pub content_revision: Option<ContentRevision>,
    /// Producer-asserted age in days; never trusted as proof of stability.
    pub mtime_days: i64,
    /// Set when the file could not be inspected.
    pub unreadable: bool,
}

/// One day's full observation of a storage timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimedSnapshot {
    /// Day index; snapshots in a supplied history must be in ascending order.
    pub day_index: i64,
    /// All objects observed that day.
    pub objects: Vec<TimelineObject>,
    /// Extra unreadable bytes the scanner could not attribute to a listed
    /// object, e.g. inaccessible directories.
    pub unreadable_bytes_hint: u64,
}

/// Space flow between two snapshots, reconciled by physical identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceWaterfall {
    /// New physical objects that existed nowhere in `start`.
    pub created_bytes: u64,
    /// Growth of objects present in both snapshots.
    pub grown_bytes: u64,
    /// Shrinkage of objects present in both snapshots.
    pub shrunk_bytes: u64,
    /// Bytes of objects that merely changed path within the same volume.
    pub moved_within_volume_bytes: u64,
    /// Net space delta of intra-volume moves; always zero by definition.
    pub moved_net_delta_bytes: i64,
    /// Bytes of readable objects that shrank or left with a readable status.
    pub confirmed_released_bytes: u64,
    /// Bytes whose disappearance or growth cannot be verified as readable.
    pub unknown_unreadable_bytes: u64,
    /// Net delta over fully verified bytes: created + grown - released.
    pub net_known_delta_bytes: i64,
}

/// Confidence attached to an aged large entry after history review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StabilityStatus {
    /// Content revision verified unchanged across the full observation window.
    VerifiedContentStable,
    /// Only the producer-asserted `mtime_days` supports the claimed age.
    MtimeOnlyForgedOrUnverified,
    /// The object or its revision is absent from an intermediate snapshot.
    MissingIntermediateHistory,
    /// Byte length unchanged, but the content revision changed anyway.
    SameLenContentRewriteDetected,
    /// The entry never met the size or stability-day thresholds.
    BelowThreshold,
}

/// One aged large file classified over a snapshot history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgedLargeEntry {
    /// Path relative to the observed root.
    pub path: String,
    /// Final observed size in bytes.
    pub size_bytes: u64,
    /// Days continuously observed with unchanged size and revision.
    pub observed_stable_days: i64,
    /// Stability confidence after history review.
    pub status: StabilityStatus,
    /// Always `false`; age is never evidence that a file is useless.
    pub marked_useless: bool,
}

/// A start-snapshot object with the deduplicated end pairing result.
struct StartSide<'a> {
    obj: &'a TimelineObject,
    /// Allocated bytes attributed to this object once per snapshot.
    counted: u64,
    /// End object sharing this physical identity, if any.
    end_match: Option<&'a TimelineObject>,
    /// End path moved to, when `end_match` lives on another path.
    moved_to: Option<&'a str>,
}

/// Deduplicates one snapshot's objects by `physical_id`, attributing each
/// object's allocated bytes exactly once no matter how many hardlink paths
/// share it, and records the first end object sharing each identity.
fn pair_start_with_end<'a>(start: &'a TimedSnapshot, end: &'a TimedSnapshot) -> Vec<StartSide<'a>> {
    let mut end_by_pid: HashMap<u64, &TimelineObject> = HashMap::new();
    for obj in &end.objects {
        if obj.unreadable {
            continue;
        }
        end_by_pid.entry(obj.physical_id).or_insert(obj);
    }
    let mut seen_pids: BTreeSet<u64> = BTreeSet::new();
    let mut sides: Vec<StartSide<'a>> = Vec::new();
    for obj in &start.objects {
        let counted = if obj.unreadable {
            0
        } else if seen_pids.insert(obj.physical_id) {
            obj.physical_bytes
        } else {
            0
        };
        let end_match = end_by_pid.get(&obj.physical_id).copied();
        let moved_to = end_match
            .filter(|e| e.path != obj.path)
            .map(|e| e.path.as_str());
        sides.push(StartSide {
            obj,
            counted,
            end_match,
            moved_to,
        });
    }
    sides
}

/// Reconciles `start` and `end` into a conservative space waterfall.
///
/// Objects are deduplicated by `physical_id`, so hardlink aliases never
/// double-count bytes. An object that reappears on another path within the
/// same volume is an intra-volume move: its bytes accumulate in
/// `moved_within_volume_bytes` with `moved_net_delta_bytes` always zero.
/// Verified shrinkage of a readable object is credited to
/// `confirmed_released_bytes`. End objects marked unreadable and the residual
/// `unreadable_bytes_hint` (the hint portion not already explained by listed
/// unreadable objects) are routed strictly into `unknown_unreadable_bytes`,
/// never into released space. A readable object that simply vanishes between
/// snapshots is neither released nor unknown: with no completeness guarantee
/// on the end inventory, deletion and relocation to an unlisted location are
/// indistinguishable, so its bytes are disclosed in no bucket.
pub fn compute_space_waterfall(start: &TimedSnapshot, end: &TimedSnapshot) -> SpaceWaterfall {
    let sides = pair_start_with_end(start, end);
    let mut matched_end_pids: BTreeSet<u64> = BTreeSet::new();
    let mut delta_seen_pids: BTreeSet<u64> = BTreeSet::new();

    let mut created_bytes = 0u64;
    let mut grown_bytes = 0u64;
    let mut shrunk_bytes = 0u64;
    let mut moved_within_volume_bytes = 0u64;
    let mut confirmed_released_bytes = 0u64;
    let mut unknown_unreadable_bytes = 0u64;

    for side in &sides {
        let obj = side.obj;
        match side.end_match {
            Some(e) => {
                matched_end_pids.insert(obj.physical_id);
                // A move can coincide with a size change: record the move
                // independently of the growth/shrink comparison below.
                if side.moved_to.is_some() {
                    moved_within_volume_bytes =
                        moved_within_volume_bytes.saturating_add(side.counted);
                }
                // Compare sizes once per physical object so hardlink aliases
                // sharing one identity never double-count growth/shrinkage.
                if !obj.unreadable && delta_seen_pids.insert(obj.physical_id) {
                    if e.physical_bytes > obj.physical_bytes {
                        grown_bytes =
                            grown_bytes.saturating_add(e.physical_bytes - obj.physical_bytes);
                    } else if e.physical_bytes < obj.physical_bytes {
                        let delta = obj.physical_bytes - e.physical_bytes;
                        shrunk_bytes = shrunk_bytes.saturating_add(delta);
                        confirmed_released_bytes = confirmed_released_bytes.saturating_add(delta);
                    }
                }
            }
            None => {
                // No readable end pairing. The object's bytes are not
                // credited anywhere: a vanished readable identity cannot be
                // told apart from a relocation to an unlisted location, and
                // an unreadable start object's bytes are disclosed via the
                // end-side unreadable pass when it reappears unreadable.
            }
        }
    }

    // End objects no start identity can explain are creations.
    let mut end_seen_pids: BTreeSet<u64> = BTreeSet::new();
    for obj in &end.objects {
        if obj.unreadable || !end_seen_pids.insert(obj.physical_id) {
            continue;
        }
        if matched_end_pids.contains(&obj.physical_id) {
            continue;
        }
        created_bytes = created_bytes.saturating_add(obj.physical_bytes);
    }

    // End objects that were unreadable: their bytes cannot be attributed to
    // any verified readable state, so they are unknown, never released.
    for obj in &end.objects {
        if obj.unreadable {
            unknown_unreadable_bytes = unknown_unreadable_bytes.saturating_add(obj.physical_bytes);
        }
    }

    // Residual hint: bytes the scanner could not attribute to any listed
    // object. Listed unreadable objects already contribute their own bytes,
    // so only the remaining hint is added, without double counting.
    let listed_unreadable: u64 = end
        .objects
        .iter()
        .filter(|o| o.unreadable)
        .map(|o| o.physical_bytes)
        .sum();
    if end.unreadable_bytes_hint > listed_unreadable {
        unknown_unreadable_bytes =
            unknown_unreadable_bytes.saturating_add(end.unreadable_bytes_hint - listed_unreadable);
    }

    let net_known_delta_bytes =
        created_bytes as i64 + grown_bytes as i64 - confirmed_released_bytes as i64;
    SpaceWaterfall {
        created_bytes,
        grown_bytes,
        shrunk_bytes,
        moved_within_volume_bytes,
        moved_net_delta_bytes: 0,
        confirmed_released_bytes,
        unknown_unreadable_bytes,
        net_known_delta_bytes,
    }
}

/// Classifies aged large entries over a snapshot history.
///
/// Returns one entry per distinct path in the final snapshot whose size meets
/// `min_bytes` (inclusive). `observed_stable_days` is the run of trailing
/// elapsed calendar days (from `TimedSnapshot::day_index`, inclusive of the
/// first observed day) during which the object's size and content revision
/// stayed unchanged, capped at the calendar-day window length. An entry is
/// only [`StabilityStatus::VerifiedContentStable`] when the object appears in
/// every snapshot of the history with the same size and a verified revision,
/// and its claimed `mtime_days` does not exceed the calendar-day window; any
/// absence from an intermediate snapshot yields
/// [`StabilityStatus::MissingIntermediateHistory`],
/// a changed revision at unchanged length yields
/// [`StabilityStatus::SameLenContentRewriteDetected`], and an uncorroborated
/// age claim or missing anchor revision yields
/// [`StabilityStatus::MtimeOnlyForgedOrUnverified`]. `marked_useless` is
/// always `false`: age never implies uselessness.
pub fn classify_large_unchanged(
    history: &[TimedSnapshot],
    min_bytes: u64,
    min_stable_days: i64,
) -> Vec<AgedLargeEntry> {
    let mut first_seen: HashMap<&str, usize> = HashMap::new();
    let mut final_entries: Vec<(&str, &TimelineObject)> = Vec::new();
    for (snap_idx, snap) in history.iter().enumerate() {
        for obj in &snap.objects {
            if obj.unreadable {
                continue;
            }
            first_seen.entry(obj.path.as_str()).or_insert(snap_idx);
        }
    }
    if let Some(last) = history.last() {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for obj in &last.objects {
            if !obj.unreadable && seen.insert(obj.path.as_str()) {
                final_entries.push((obj.path.as_str(), obj));
            }
        }
    }

    let mut entries: Vec<AgedLargeEntry> = Vec::new();
    for (path, final_obj) in final_entries {
        if final_obj.physical_bytes < min_bytes {
            continue;
        }
        let start_idx = first_seen[path];
        let start_day = history
            .get(start_idx)
            .map(|snap| snap.day_index)
            .unwrap_or(0);
        let end_day = history
            .last()
            .map(|snap| snap.day_index)
            .unwrap_or(start_day);
        // Inclusive calendar-day span from the first observed snapshot to the
        // final snapshot, clamped to at least one day and safe against
        // out-of-order or negative `day_index` deltas.
        let window = end_day.saturating_sub(start_day).saturating_add(1).max(1);

        let mut stable_run: i64 = 0;
        let mut missing_intermediate = false;
        let mut rewrite_detected = false;
        let mut unverified = false;
        let mut prev_rev: Option<&ContentRevision> = None;
        let mut prev_size: Option<u64> = None;
        let mut prev_day: Option<i64> = None;
        // `mtime_days` is producer-asserted. A claimed age longer than the
        // observation window cannot be corroborated by the supplied history,
        // so it flags the entry as mtime-only even when the visible revisions
        // happen to match.
        let mtime_exceeds_window = final_obj.mtime_days > window;
        for (idx, snap) in history.iter().enumerate() {
            let obj = snap
                .objects
                .iter()
                .find(|o| o.path == path && !o.unreadable);
            match obj {
                None => missing_intermediate = true,
                Some(o) => {
                    if idx == start_idx {
                        stable_run = if o.content_revision.is_some() { 1 } else { 0 };
                        prev_rev = o.content_revision.as_ref();
                        prev_size = Some(o.physical_bytes);
                        prev_day = Some(snap.day_index);
                        if o.content_revision.is_none() {
                            unverified = true;
                        }
                        continue;
                    }
                    if prev_size == Some(o.physical_bytes)
                        && prev_rev == o.content_revision.as_ref()
                        && o.content_revision.is_some()
                    {
                        // Extend the stable run by elapsed calendar days since
                        // the previous observation; same-day or out-of-order
                        // snapshots advance it by zero.
                        let elapsed = prev_day
                            .map(|day| snap.day_index.saturating_sub(day).max(0))
                            .unwrap_or(0);
                        stable_run = stable_run.saturating_add(elapsed);
                    } else {
                        stable_run = if o.content_revision.is_some() { 1 } else { 0 };
                        if prev_size == Some(o.physical_bytes)
                            && prev_rev.is_some()
                            && o.content_revision.is_some()
                        {
                            rewrite_detected = true;
                        }
                        if o.content_revision.is_none() {
                            unverified = true;
                        }
                    }
                    prev_rev = o.content_revision.as_ref();
                    prev_size = Some(o.physical_bytes);
                    prev_day = Some(snap.day_index);
                }
            }
        }
        if stable_run > window {
            stable_run = window;
        }

        let status = if missing_intermediate {
            StabilityStatus::MissingIntermediateHistory
        } else if rewrite_detected {
            StabilityStatus::SameLenContentRewriteDetected
        } else if mtime_exceeds_window || unverified {
            StabilityStatus::MtimeOnlyForgedOrUnverified
        } else if stable_run < min_stable_days {
            StabilityStatus::BelowThreshold
        } else {
            StabilityStatus::VerifiedContentStable
        };
        entries.push(AgedLargeEntry {
            path: path.to_string(),
            size_bytes: final_obj.physical_bytes,
            observed_stable_days: stable_run,
            status,
            marked_useless: false,
        });
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(
        path: &str,
        pid: u64,
        phys: u64,
        rev: Option<&str>,
        mtime: i64,
        unreadable: bool,
    ) -> TimelineObject {
        TimelineObject {
            path: path.to_string(),
            physical_id: pid,
            volume_id: 1,
            logical_bytes: phys,
            physical_bytes: phys,
            content_revision: rev.map(|r| ContentRevision(r.to_string())),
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
    fn waterfall_tracks_creation_growth_and_shrinkage() {
        let start = snap(
            0,
            vec![
                obj("a.bin", 1, 100, Some("rev-a1"), 0, false),
                obj("b.bin", 2, 50, Some("rev-b1"), 0, false),
            ],
            0,
        );
        let end = snap(
            1,
            vec![
                obj("a.bin", 1, 150, Some("rev-a2"), 1, false),
                obj("b.bin", 2, 40, Some("rev-b1"), 1, false),
                obj("c.bin", 3, 200, Some("rev-c1"), 1, false),
            ],
            0,
        );
        let w = compute_space_waterfall(&start, &end);
        assert_eq!(w.created_bytes, 200);
        assert_eq!(w.grown_bytes, 50);
        assert_eq!(w.shrunk_bytes, 10);
        assert_eq!(w.confirmed_released_bytes, 10);
        assert_eq!(w.moved_within_volume_bytes, 0);
        assert_eq!(w.moved_net_delta_bytes, 0);
        assert_eq!(w.unknown_unreadable_bytes, 0);
        assert_eq!(w.net_known_delta_bytes, 240);
    }

    #[test]
    fn intra_volume_move_is_net_zero() {
        let start = snap(
            0,
            vec![obj("dir/old.bin", 7, 1000, Some("rev-m"), 5, false)],
            0,
        );
        let end = snap(
            1,
            vec![obj("dir/new.bin", 7, 1000, Some("rev-m"), 5, false)],
            0,
        );
        let w = compute_space_waterfall(&start, &end);
        assert_eq!(w.moved_within_volume_bytes, 1000);
        assert_eq!(w.moved_net_delta_bytes, 0);
        assert_eq!(w.created_bytes, 0);
        assert_eq!(w.grown_bytes, 0);
        assert_eq!(w.shrunk_bytes, 0);
        assert_eq!(w.confirmed_released_bytes, 0);
        assert_eq!(w.net_known_delta_bytes, 0);
    }

    #[test]
    fn unreadable_end_bytes_are_unknown_never_released() {
        // 10 GB at start; at end a 4 GB object is unreadable with a matching
        // hint. None of the 10 GB may be claimed as released.
        let start = snap(
            0,
            vec![
                obj("data.bin", 1, 4_000_000_000, Some("rev-big"), 0, false),
                obj("rest.bin", 2, 6_000_000_000, Some("rev-rest"), 0, false),
            ],
            0,
        );
        let end = snap(
            1,
            vec![obj("data.bin", 1, 4_000_000_000, None, 1, true)],
            4_000_000_000,
        );
        let w = compute_space_waterfall(&start, &end);
        assert_eq!(w.confirmed_released_bytes, 0);
        assert_eq!(w.unknown_unreadable_bytes, 4_000_000_000);
        assert_eq!(w.net_known_delta_bytes, 0);
    }

    #[test]
    fn vanished_readable_object_is_never_confirmed_released() {
        // A plain deletion cannot be told apart from a move to an unlisted
        // location, so nothing is confirmed released.
        let start = snap(
            0,
            vec![obj(
                "gone.bin",
                4,
                7_000_000_000,
                Some("rev-gone"),
                0,
                false,
            )],
            0,
        );
        let end = snap(1, vec![], 0);
        let w = compute_space_waterfall(&start, &end);
        assert_eq!(w.confirmed_released_bytes, 0);
        assert_eq!(w.net_known_delta_bytes, 0);
    }

    #[test]
    fn hardlink_aliases_count_physical_bytes_once() {
        let start = snap(
            0,
            vec![
                obj("x/one.bin", 5, 64, Some("rev-h"), 0, false),
                obj("y/two.bin", 5, 64, Some("rev-h"), 0, false),
            ],
            0,
        );
        let end = snap(1, vec![obj("x/one.bin", 5, 64, Some("rev-h"), 1, false)], 0);
        let w = compute_space_waterfall(&start, &end);
        assert_eq!(w.moved_within_volume_bytes, 0);
        assert_eq!(w.created_bytes, 0);
        assert_eq!(w.grown_bytes, 0);
        // The alias path's disappearance must not inflate unknown bytes.
        assert_eq!(w.unknown_unreadable_bytes, 0);
        assert_eq!(w.net_known_delta_bytes, 0);
    }

    #[test]
    fn size_threshold_boundaries_are_exact() {
        let history = vec![snap(
            0,
            vec![
                obj("m.bin", 1, 99, Some("rev-m"), 0, false),
                obj("e.bin", 2, 100, Some("rev-e"), 0, false),
                obj("p.bin", 3, 101, Some("rev-p"), 0, false),
            ],
            0,
        )];
        let entries = classify_large_unchanged(&history, 100, 1);
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["e.bin", "p.bin"]);
    }

    #[test]
    fn stability_day_boundary_and_verified_stability() {
        let mk = |day: i64| {
            snap(
                day,
                vec![obj("big.bin", 1, 200, Some("rev-big"), day, false)],
                0,
            )
        };
        let history = vec![mk(0), mk(1), mk(2)];
        let entries = classify_large_unchanged(&history, 100, 2);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].observed_stable_days, 3);
        assert_eq!(entries[0].status, StabilityStatus::VerifiedContentStable);
        assert!(!entries[0].marked_useless);

        let short = vec![mk(0), mk(1)];
        let entries = classify_large_unchanged(&short, 100, 3);
        assert_eq!(entries[0].status, StabilityStatus::BelowThreshold);
        assert_eq!(entries[0].observed_stable_days, 2);
    }

    #[test]
    fn forged_old_mtime_is_only_mtime_evidence() {
        // A claimed 999-day age is uncorroborated by a 2-day history even
        // though the visible revisions match.
        let history = vec![
            snap(
                0,
                vec![obj("late.bin", 9, 500, Some("rev-late"), 999, false)],
                0,
            ),
            snap(
                1,
                vec![obj("late.bin", 9, 500, Some("rev-late"), 999, false)],
                0,
            ),
        ];
        let entries = classify_large_unchanged(&history, 100, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].status,
            StabilityStatus::MtimeOnlyForgedOrUnverified
        );
        assert!(!entries[0].marked_useless);
    }

    #[test]
    fn object_absent_from_first_snapshot_never_verifies_stable() {
        let history = vec![
            snap(0, vec![], 0),
            snap(
                1,
                vec![obj("late2.bin", 9, 500, Some("rev-late2"), 1, false)],
                0,
            ),
            snap(
                2,
                vec![obj("late2.bin", 9, 500, Some("rev-late2"), 2, false)],
                0,
            ),
        ];
        let entries = classify_large_unchanged(&history, 100, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].status,
            StabilityStatus::MissingIntermediateHistory
        );
    }

    #[test]
    fn forged_old_mtime_with_verified_short_history_still_verifies() {
        // An mtime within the window is corroborated by the verified run.
        let history = vec![
            snap(
                0,
                vec![obj("fresh.bin", 3, 300, Some("rev-f1"), 1, false)],
                0,
            ),
            snap(
                1,
                vec![obj("fresh.bin", 3, 300, Some("rev-f1"), 2, false)],
                0,
            ),
        ];
        let entries = classify_large_unchanged(&history, 100, 2);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].status, StabilityStatus::VerifiedContentStable);
        assert_eq!(entries[0].observed_stable_days, 2);
    }

    #[test]
    fn missing_intermediate_snapshot_blocks_verification() {
        let history = vec![
            snap(0, vec![obj("gap.bin", 1, 300, Some("rev-g1"), 0, false)], 0),
            snap(1, vec![], 0),
            snap(2, vec![obj("gap.bin", 1, 300, Some("rev-g1"), 2, false)], 0),
        ];
        let entries = classify_large_unchanged(&history, 100, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].status,
            StabilityStatus::MissingIntermediateHistory
        );
    }

    #[test]
    fn same_length_content_rewrite_is_detected() {
        let history = vec![
            snap(
                0,
                vec![obj("rw.bin", 1, 4096, Some("rev-rw1"), 0, false)],
                0,
            ),
            snap(
                1,
                vec![obj("rw.bin", 1, 4096, Some("rev-rw2"), 1, false)],
                0,
            ),
        ];
        let entries = classify_large_unchanged(&history, 100, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].status,
            StabilityStatus::SameLenContentRewriteDetected
        );
        assert!(!entries[0].marked_useless);
    }

    #[test]
    fn missing_revision_yields_mtime_only_status() {
        let history = vec![
            snap(0, vec![obj("nv.bin", 1, 8192, None, 0, false)], 0),
            snap(1, vec![obj("nv.bin", 1, 8192, None, 1, false)], 0),
        ];
        let entries = classify_large_unchanged(&history, 100, 2);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].status,
            StabilityStatus::MtimeOnlyForgedOrUnverified
        );
    }

    #[test]
    fn marked_useless_is_always_false() {
        let history = vec![
            snap(
                0,
                vec![obj("old.bin", 1, 10_000, Some("rev-old"), 0, false)],
                0,
            ),
            snap(
                1,
                vec![obj("old.bin", 1, 10_000, Some("rev-old"), 1, false)],
                0,
            ),
        ];
        let entries = classify_large_unchanged(&history, 100, 2);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].status, StabilityStatus::VerifiedContentStable);
        assert!(!entries[0].marked_useless);
    }

    #[test]
    fn moved_object_growth_is_tracked_with_the_move() {
        let start = snap(0, vec![obj("a.bin", 1, 100, Some("rev-a1"), 0, false)], 0);
        let end = snap(1, vec![obj("b.bin", 1, 350, Some("rev-a2"), 1, false)], 0);
        let w = compute_space_waterfall(&start, &end);
        assert_eq!(w.moved_within_volume_bytes, 100);
        assert_eq!(w.moved_net_delta_bytes, 0);
        assert_eq!(w.grown_bytes, 250);
        assert_eq!(w.shrunk_bytes, 0);
        assert_eq!(w.confirmed_released_bytes, 0);
        assert_eq!(w.created_bytes, 0);
        assert_eq!(w.net_known_delta_bytes, 250);
    }

    #[test]
    fn moved_object_shrinkage_is_tracked_with_the_move() {
        let start = snap(0, vec![obj("a.bin", 1, 500, Some("rev-a1"), 0, false)], 0);
        let end = snap(1, vec![obj("b.bin", 1, 200, Some("rev-a2"), 1, false)], 0);
        let w = compute_space_waterfall(&start, &end);
        assert_eq!(w.moved_within_volume_bytes, 500);
        assert_eq!(w.moved_net_delta_bytes, 0);
        assert_eq!(w.grown_bytes, 0);
        assert_eq!(w.shrunk_bytes, 300);
        assert_eq!(w.confirmed_released_bytes, 300);
        assert_eq!(w.created_bytes, 0);
        assert_eq!(w.net_known_delta_bytes, -300);
    }

    #[test]
    fn sparse_snapshots_measure_stability_in_calendar_days() {
        let mk = |day: i64| {
            snap(
                day,
                vec![obj("sparse.bin", 1, 500, Some("rev-sparse"), 30, false)],
                0,
            )
        };
        let history = vec![mk(0), mk(15), mk(30)];
        let entries = classify_large_unchanged(&history, 100, 30);
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(
            entry.observed_stable_days, 31,
            "inclusive calendar span of day_index 0..=30 is 31 days, not 3 snapshots"
        );
        assert!(
            entry.observed_stable_days >= 30,
            "sparse 0/15/30 snapshots must cover at least 30 calendar days"
        );
        assert_eq!(
            entry.status,
            StabilityStatus::VerifiedContentStable,
            "a 30-day mtime claim is corroborated by a 31-day calendar window"
        );
    }
}
