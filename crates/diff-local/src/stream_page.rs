//! Bounded paginated comparison aggregator with concurrency and backpressure limits.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Resource limits enforced while emitting comparison pages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedBudget {
    /// Hard cap on total payload bytes held in flight for one emitted page.
    pub max_in_flight_bytes: usize,
    /// Maximum number of aggregator jobs allowed to run simultaneously.
    pub max_concurrent_jobs: usize,
    /// Maximum number of rows per emitted page; zero is treated as one so
    /// pagination always makes forward progress.
    pub max_page_items: usize,
    /// Maximum payload bytes allowed on a single page.
    pub max_page_bytes: usize,
}

/// Classification of a diff row between the left and right streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PageDiffKind {
    /// Key present only in the right stream.
    Added,
    /// Key present only in the left stream.
    Removed,
    /// Key present in both streams with different payloads.
    Modified,
}

/// One streamed comparison result row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamDiffRow {
    /// Stable sort key identifying the compared item.
    pub key: String,
    /// How the item differs between the two streams.
    pub kind: PageDiffKind,
    /// Left payload; absent for added rows.
    pub left_payload: Option<String>,
    /// Right payload; absent for removed rows.
    pub right_payload: Option<String>,
}

/// One emitted page of comparison rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageSlice {
    /// Zero-based index of this page within the stream.
    pub page_index: usize,
    /// Rows emitted on this page.
    pub rows: Vec<StreamDiffRow>,
    /// Total payload bytes emitted on this page. When `oversized_rows` is
    /// non-zero this includes that row's full byte footprint, which exceeds
    /// the configured byte budget.
    pub in_flight_bytes: usize,
    /// Number of rows emitted on this page that individually exceed the byte
    /// budget (`max_page_bytes` or `max_in_flight_bytes`). Such a row is
    /// emitted alone on its page, and never skipped, so forward progress is
    /// guaranteed without silently losing the diff.
    #[serde(default)]
    pub oversized_rows: usize,
    /// True when further pages remain.
    pub has_more: bool,
    /// Continuation point (total rows emitted) for resuming after pause.
    pub resume_cursor: usize,
    /// True while the aggregator is paused.
    pub paused: bool,
    /// True once the aggregator is cancelled.
    pub cancelled: bool,
    /// True when both streams are fully consumed.
    pub complete: bool,
}

/// Errors surfaced by the aggregator and concurrency tracker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AggregatorError {
    /// A new job was rejected because the concurrency limit is already met.
    ConcurrencyLimitExceeded {
        /// Number of currently active jobs.
        active: usize,
        /// Configured concurrent job ceiling.
        limit: usize,
    },
    /// The aggregator was cancelled and will emit nothing further.
    Cancelled,
    /// The aggregator is paused; call resume before paging again.
    Paused,
}

/// RAII guard releasing one concurrency slot when dropped.
#[derive(Debug)]
pub struct JobSlotGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for JobSlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Tracks how many comparison jobs are active against a fixed limit.
#[derive(Debug)]
pub struct ConcurrencyTracker {
    limit: usize,
    active: Arc<AtomicUsize>,
}

impl ConcurrencyTracker {
    /// Creates a tracker allowing at most `limit` concurrent jobs.
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            active: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Number of currently active jobs.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Acquires a slot, failing with `ConcurrencyLimitExceeded` when full.
    pub fn try_acquire(&self) -> Result<JobSlotGuard, AggregatorError> {
        let seen = self.active.fetch_add(1, Ordering::SeqCst);
        if seen >= self.limit {
            self.active.fetch_sub(1, Ordering::SeqCst);
            return Err(AggregatorError::ConcurrencyLimitExceeded {
                active: seen,
                limit: self.limit,
            });
        }
        Ok(JobSlotGuard {
            active: Arc::clone(&self.active),
        })
    }
}

/// Bytes accounted for one row: key plus both present payloads.
fn row_bytes(row: &StreamDiffRow) -> usize {
    let mut n = row.key.len();
    if let Some(p) = &row.left_payload {
        n += p.len();
    }
    if let Some(p) = &row.right_payload {
        n += p.len();
    }
    n
}

/// Bounded paginated diff aggregator over two sorted `(key, payload)` streams.
#[derive(Debug)]
pub struct PagedDiffAggregator {
    left: Vec<(String, String)>,
    right: Vec<(String, String)>,
    li: usize,
    ri: usize,
    budget: PagedBudget,
    paused: bool,
    cancelled: bool,
    emitted: usize,
    pages: usize,
    peak: usize,
    slot: Option<JobSlotGuard>,
}

impl PagedDiffAggregator {
    /// Builds an aggregator, holding one concurrency slot from `tracker`.
    pub fn new(
        left: Vec<(String, String)>,
        right: Vec<(String, String)>,
        budget: PagedBudget,
        tracker: &ConcurrencyTracker,
    ) -> Result<Self, AggregatorError> {
        let slot = tracker.try_acquire()?;
        Ok(Self {
            left,
            right,
            li: 0,
            ri: 0,
            budget,
            paused: false,
            cancelled: false,
            emitted: 0,
            pages: 0,
            peak: 0,
            slot: Some(slot),
        })
    }

    /// Suspends page emission; the merge cursor is preserved until resume.
    pub fn pause(&mut self) {
        self.paused = true;
    }

    /// Resumes page emission after a pause.
    pub fn resume(&mut self) {
        self.paused = false;
    }

    /// Cancels the aggregator, releasing its slot; paging then errors.
    pub fn cancel(&mut self) {
        self.cancelled = true;
        self.slot = None;
    }

    /// Highest in-flight byte count observed across emitted pages.
    pub fn peak_in_flight_bytes(&self) -> usize {
        self.peak
    }

    /// Peeks the next diff row plus the cursors after consuming it.
    fn peek(&self) -> Option<(StreamDiffRow, usize, usize)> {
        let mut li = self.li;
        let mut ri = self.ri;
        loop {
            let l = self.left.get(li);
            let r = self.right.get(ri);
            return match (l, r) {
                (None, None) => None,
                (Some((lk, lp)), None) => Some((
                    StreamDiffRow {
                        key: lk.clone(),
                        kind: PageDiffKind::Removed,
                        left_payload: Some(lp.clone()),
                        right_payload: None,
                    },
                    li + 1,
                    ri,
                )),
                (None, Some((rk, rp))) => Some((
                    StreamDiffRow {
                        key: rk.clone(),
                        kind: PageDiffKind::Added,
                        left_payload: None,
                        right_payload: Some(rp.clone()),
                    },
                    li,
                    ri + 1,
                )),
                (Some((lk, lp)), Some((rk, rp))) => {
                    if lk < rk {
                        Some((
                            StreamDiffRow {
                                key: lk.clone(),
                                kind: PageDiffKind::Removed,
                                left_payload: Some(lp.clone()),
                                right_payload: None,
                            },
                            li + 1,
                            ri,
                        ))
                    } else if rk < lk {
                        Some((
                            StreamDiffRow {
                                key: rk.clone(),
                                kind: PageDiffKind::Added,
                                left_payload: None,
                                right_payload: Some(rp.clone()),
                            },
                            li,
                            ri + 1,
                        ))
                    } else if lp == rp {
                        li += 1;
                        ri += 1;
                        continue;
                    } else {
                        Some((
                            StreamDiffRow {
                                key: lk.clone(),
                                kind: PageDiffKind::Modified,
                                left_payload: Some(lp.clone()),
                                right_payload: Some(rp.clone()),
                            },
                            li + 1,
                            ri + 1,
                        ))
                    }
                }
            };
        }
    }

    /// Emits the next bounded page, or errors when paused or cancelled.
    pub fn next_page(&mut self) -> Result<PageSlice, AggregatorError> {
        if self.cancelled {
            self.slot = None;
            return Err(AggregatorError::Cancelled);
        }
        if self.paused {
            return Err(AggregatorError::Paused);
        }
        let mut rows: Vec<StreamDiffRow> = Vec::new();
        let mut bytes = 0usize;
        let mut oversized_rows = 0usize;
        // At least one row is emitted per page so pagination always advances.
        let max_items = self.budget.max_page_items.max(1);
        while rows.len() < max_items {
            let Some((row, nli, nri)) = self.peek() else {
                self.li = self.left.len();
                self.ri = self.right.len();
                break;
            };
            let size = row_bytes(&row);
            let exceeds_page = bytes.saturating_add(size) > self.budget.max_page_bytes;
            let exceeds_in_flight = bytes.saturating_add(size) > self.budget.max_in_flight_bytes;
            if exceeds_page || exceeds_in_flight {
                if rows.is_empty() {
                    // A single row exceeds the byte budget. Emitting nothing
                    // would leave the cursors unadvanced with `has_more: true`
                    // and spin callers forever, so emit it alone and mark it.
                    bytes = size;
                    self.li = nli;
                    self.ri = nri;
                    self.emitted += 1;
                    oversized_rows = 1;
                    rows.push(row);
                }
                break;
            }
            bytes += size;
            self.li = nli;
            self.ri = nri;
            self.emitted += 1;
            rows.push(row);
        }
        self.peak = self.peak.max(bytes);
        let has_more = self.peek().is_some();
        if !has_more {
            self.li = self.left.len();
            self.ri = self.right.len();
        }
        self.pages += 1;
        Ok(PageSlice {
            page_index: self.pages - 1,
            rows,
            in_flight_bytes: bytes,
            oversized_rows,
            has_more,
            resume_cursor: self.emitted,
            paused: self.paused,
            cancelled: self.cancelled,
            complete: !has_more,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn budget(in_flight: usize, items: usize) -> PagedBudget {
        PagedBudget {
            max_in_flight_bytes: in_flight,
            max_concurrent_jobs: 2,
            max_page_items: items,
            max_page_bytes: in_flight,
        }
    }

    type EntryVec = Vec<(String, String)>;

    fn sorted(n: usize) -> (EntryVec, EntryVec) {
        let left: Vec<(String, String)> = (0..n)
            .map(|i| (format!("key-{i:03}"), format!("lp{i}")))
            .collect();
        let right: Vec<(String, String)> = (0..n)
            .filter(|i| i % 3 != 0)
            .map(|i| {
                (
                    format!("key-{i:03}"),
                    if i % 5 == 0 {
                        format!("rp{i}")
                    } else {
                        format!("lp{i}")
                    },
                )
            })
            .collect();
        (left, right)
    }

    fn expected(left: &[(String, String)], right: &[(String, String)]) -> Vec<StreamDiffRow> {
        let mut rows = Vec::new();
        for (k, lp) in left {
            match right.binary_search_by(|(rk, _)| rk.as_str().cmp(k.as_str())) {
                Ok(j) => {
                    let rp = &right[j].1;
                    if rp != lp {
                        rows.push(StreamDiffRow {
                            key: k.clone(),
                            kind: PageDiffKind::Modified,
                            left_payload: Some(lp.clone()),
                            right_payload: Some(rp.clone()),
                        });
                    }
                }
                Err(_) => rows.push(StreamDiffRow {
                    key: k.clone(),
                    kind: PageDiffKind::Removed,
                    left_payload: Some(lp.clone()),
                    right_payload: None,
                }),
            }
        }
        for (k, rp) in right {
            if left
                .binary_search_by(|(lk, _)| lk.as_str().cmp(k.as_str()))
                .is_err()
            {
                rows.push(StreamDiffRow {
                    key: k.clone(),
                    kind: PageDiffKind::Added,
                    left_payload: None,
                    right_payload: Some(rp.clone()),
                });
            }
        }
        rows.sort_by(|a, b| a.key.cmp(&b.key));
        rows
    }

    #[test]
    fn scaled_inputs_respect_byte_cap_and_lose_no_rows() {
        for scale in [1usize, 10] {
            let (left, right) = sorted(20 * scale);
            let cap = 96usize;
            let tracker = ConcurrencyTracker::new(2);
            let mut agg =
                PagedDiffAggregator::new(left.clone(), right.clone(), budget(cap, 5), &tracker)
                    .unwrap();
            let mut all = Vec::new();
            let mut seen = HashSet::new();
            loop {
                let page = agg.next_page().unwrap();
                assert!(page.rows.len() <= 5);
                assert!(page.in_flight_bytes <= cap);
                assert!(!page.paused && !page.cancelled);
                for r in &page.rows {
                    assert!(seen.insert(r.key.clone()), "duplicate row: {}", r.key);
                }
                all.extend(page.rows);
                if !page.has_more {
                    assert!(page.complete);
                    break;
                }
            }
            assert!(agg.peak_in_flight_bytes() <= cap);
            assert!(agg.peak_in_flight_bytes() > 0);
            all.sort_by(|a, b| a.key.cmp(&b.key));
            assert_eq!(all, expected(&left, &right));
        }
    }

    #[test]
    fn pause_resume_preserves_cursor() {
        let (left, right) = sorted(20);
        let tracker = ConcurrencyTracker::new(1);
        let mut agg =
            PagedDiffAggregator::new(left.clone(), right.clone(), budget(64, 3), &tracker).unwrap();
        let first = agg.next_page().unwrap();
        assert!(first.has_more);
        agg.pause();
        assert_eq!(agg.next_page(), Err(AggregatorError::Paused));
        let cursor = first.resume_cursor;
        agg.resume();
        let second = agg.next_page().unwrap();
        assert_eq!(second.resume_cursor, cursor + second.rows.len());
        let mut all = first.rows;
        all.extend(second.rows);
        let _ = second.resume_cursor;
        let mut cursor;
        loop {
            let page = agg.next_page().unwrap();
            cursor = page.resume_cursor;
            all.extend(page.rows);
            if !page.has_more {
                break;
            }
        }
        all.sort_by(|a, b| a.key.cmp(&b.key));
        let exp = expected(&left, &right);
        assert_eq!(all, exp);
        assert_eq!(cursor, exp.len());
    }

    #[test]
    fn cancellation_stops_output() {
        let (left, right) = sorted(6);
        let tracker = ConcurrencyTracker::new(2);
        let mut agg = PagedDiffAggregator::new(left, right, budget(64, 2), &tracker).unwrap();
        assert_eq!(agg.next_page().unwrap().rows.len(), 2);
        agg.cancel();
        assert_eq!(agg.next_page(), Err(AggregatorError::Cancelled));
        assert_eq!(tracker.active(), 0);
    }

    #[test]
    fn concurrency_limit_is_enforced() {
        let tracker = ConcurrencyTracker::new(1);
        let guard = tracker.try_acquire().unwrap();
        assert_eq!(tracker.active(), 1);
        let (left, right) = sorted(4);
        let err = PagedDiffAggregator::new(left, right, budget(64, 2), &tracker).unwrap_err();
        assert_eq!(
            err,
            AggregatorError::ConcurrencyLimitExceeded {
                active: 1,
                limit: 1
            }
        );
        drop(guard);
        assert_eq!(tracker.active(), 0);
        let (left, right) = sorted(4);
        let agg = PagedDiffAggregator::new(left, right, budget(64, 2), &tracker).unwrap();
        assert_eq!(tracker.active(), 1);
        drop(agg);
        assert_eq!(tracker.active(), 0);
    }

    #[test]
    fn oversized_single_row_terminates_and_surfaces_diff_without_false_equality() {
        let big_left = format!("左{}", "中".repeat(240));
        let big_right = format!("右{}", "文".repeat(240));
        let left: Vec<(String, String)> = vec![
            ("a".to_string(), "1".to_string()),
            ("big".to_string(), big_left.clone()),
            ("z".to_string(), "9".to_string()),
        ];
        let right: Vec<(String, String)> = vec![
            ("a".to_string(), "2".to_string()),
            ("big".to_string(), big_right.clone()),
            ("y".to_string(), "8".to_string()),
        ];
        assert!(
            row_bytes(&StreamDiffRow {
                key: "big".into(),
                kind: PageDiffKind::Modified,
                left_payload: Some(big_left.clone()),
                right_payload: Some(big_right.clone()),
            }) > 48
        );
        let expected = expected(&left, &right);
        let cap = 48usize;
        let tracker = ConcurrencyTracker::new(1);
        let mut agg =
            PagedDiffAggregator::new(left.clone(), right.clone(), budget(cap, 4), &tracker)
                .unwrap();

        let max_iterations = left.len() + right.len() + 2;
        let mut iterations = 0usize;
        let mut saw_oversized = false;
        let mut collected = Vec::new();
        let mut prev_cursor = 0usize;
        loop {
            iterations += 1;
            assert!(
                iterations <= max_iterations,
                "pagination did not terminate within {max_iterations} pages"
            );
            let page = agg.next_page().unwrap();
            assert!(
                !page.rows.is_empty() || !page.has_more,
                "a page with has_more=true must advance and emit rows"
            );
            assert!(page.resume_cursor >= prev_cursor);
            assert_eq!(page.resume_cursor, prev_cursor + page.rows.len());
            prev_cursor = page.resume_cursor;
            if page.oversized_rows > 0 {
                saw_oversized = true;
                assert_eq!(page.oversized_rows, 1);
                assert_eq!(page.rows.len(), 1);
                assert!(page.in_flight_bytes > cap);
            } else {
                assert!(page.in_flight_bytes <= cap);
            }
            collected.extend(page.rows);
            if !page.has_more {
                assert!(page.complete);
                break;
            }
            assert!(!page.complete);
        }
        assert!(saw_oversized, "oversized row must be surfaced explicitly");
        assert_eq!(collected, expected);
        assert!(collected.iter().any(|r| {
            r.key == "big"
                && r.kind == PageDiffKind::Modified
                && r.left_payload.as_deref() == Some(big_left.as_str())
                && r.right_payload.as_deref() == Some(big_right.as_str())
        }));
        drop(agg);
        assert_eq!(tracker.active(), 0);
    }
}
