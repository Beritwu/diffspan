//! Consumer-side integration tests covering bounded chunk-stream and
//! staging-copy verification, chunked parsing, external merge-sort, bounded
//! streaming pagination, and cancellation boundaries.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use diff_core::{
    compare_pair, BytesVerdict, Cancel, CompareInputs, CompareMode, CompareRequest,
    ContentRevision, CoverageState, GapReason, Limits, RunState, SemanticVerdict, SourceInput,
};
use diff_local::chunks::{
    combine_chunk_revisions, verify_chunk_stream, verify_staging_copy_files, ChunkBudget,
    ChunkErrorKind, ChunkManifest, ChunkSpec, StagingRejectReason,
};
use diff_local::stream_page::{
    AggregatorError, ConcurrencyTracker, PageDiffKind, PagedBudget, PagedDiffAggregator,
    StreamDiffRow,
};
use diff_local::stream_sort::{
    external_merge_sort, parse_records_chunked, RecordFormat, SortBudget, SortError, SortedRecord,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Shared test helpers
// ---------------------------------------------------------------------------

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "diffspan_rcs_consumer_{label}_{}_{id}",
            std::process::id()
        ));
        if path.exists() {
            fs::remove_dir_all(&path).expect("clean stale temp dir");
        }
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct FlagCancel {
    flag: Arc<AtomicBool>,
}

impl Cancel for FlagCancel {
    fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

fn pattern_bytes(len: usize, seed: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    for _ in 0..len {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        out.push((state >> 24) as u8);
    }
    out
}

// ---------------------------------------------------------------------------
// Bounded chunk verification & staging copy consumer tests
// ---------------------------------------------------------------------------

#[test]
fn bounded_chunk_stream_and_staging_copy_verify_with_digest_parity() {
    let dir = TempDirGuard::new("chunks_ok");
    let data = pattern_bytes(1050, 0xDEAD_BEEF);

    // Chunk 0 fits within the 64-byte buffer; Chunk 1 spans multiple buffer
    // slices and therefore derives its expected digest via combine_chunk_revisions.
    let buf_cap = 64usize;
    let c0_len = 50u64;
    let c1_offset = 50u64;
    let c1_len = 1000u64;

    let c0_digest = ContentRevision::of_bytes(&data[..c0_len as usize]);
    let mut c1_parts = Vec::new();
    let mut pos = c1_offset as usize;
    while pos < data.len() {
        let end = std::cmp::min(pos + buf_cap, data.len());
        c1_parts.push(ContentRevision::of_bytes(&data[pos..end]));
        pos = end;
    }
    let c1_digest = combine_chunk_revisions(&c1_parts);
    let expected_whole = combine_chunk_revisions(&[c0_digest.clone(), c1_digest.clone()]);

    let manifest = ChunkManifest {
        total_bytes: data.len() as u64,
        expected_whole_digest: Some(expected_whole.clone()),
        chunks: vec![
            ChunkSpec {
                index: 0,
                rel_path: "part-0".to_string(),
                offset: 0,
                len: c0_len,
                expected_digest: c0_digest,
            },
            ChunkSpec {
                index: 1,
                rel_path: "part-1".to_string(),
                offset: c1_offset,
                len: c1_len,
                expected_digest: c1_digest,
            },
        ],
        require_unique_chunk_paths: true,
    };
    let budget = ChunkBudget {
        max_read_bytes: 4096,
        max_buffer_bytes: buf_cap,
    };

    let mut max_slice_seen = 0usize;
    let report = verify_chunk_stream(&manifest, &budget, |spec, sub_off, sub_len| {
        max_slice_seen = max_slice_seen.max(sub_len);
        let start = (spec.offset + sub_off) as usize;
        Ok(data[start..start + sub_len].to_vec())
    });

    assert!(report.complete);
    assert!(!report.tail_unverified);
    assert_eq!(report.first_error, None);
    assert_eq!(report.verified_equal, Some(true));
    assert_eq!(report.verified_bytes, data.len() as u64);
    assert_eq!(report.verified_intervals, vec![(0, data.len() as u64)]);
    assert_eq!(report.whole_digest.as_ref(), Some(&expected_whole));
    assert!(report.peak_buffer_bytes <= buf_cap);
    assert_eq!(max_slice_seen, buf_cap);

    // Real file-backed staging verification must certify an exact copy while
    // leaving the source file bit-identical.
    let source_path = dir.path().join("source.bin");
    let staging_path = dir.path().join("staging.bin");
    fs::write(&source_path, &data).expect("write source");
    fs::write(&staging_path, &data).expect("write staging");
    let before_digest = ContentRevision::of_bytes(&fs::read(&source_path).expect("read before"));

    let staging_report = verify_staging_copy_files(
        &source_path,
        &staging_path,
        &manifest,
        &budget,
        data.len() as u64,
        false,
    );
    assert_eq!(staging_report.rejected_reason, None);
    assert!(staging_report.digest_gaps.is_empty());
    assert_eq!(
        staging_report.usable_intervals,
        vec![(0, data.len() as u64)]
    );
    assert_eq!(staging_report.required_space_bytes, data.len() as u64);

    let after_bytes = fs::read(&source_path).expect("read after");
    assert_eq!(after_bytes, data);
    assert_eq!(ContentRevision::of_bytes(&after_bytes), before_digest);
}

#[test]
fn chunk_stream_and_staging_failures_reject_corruption_gaps_and_quota_shortfalls() {
    let dir = TempDirGuard::new("chunks_fail");
    let data = pattern_bytes(64, 0xCAFE_BABE);
    let make_spec = |index: u64, rel: &str, offset: u64, len: u64| ChunkSpec {
        index,
        rel_path: rel.to_string(),
        offset,
        len,
        expected_digest: ContentRevision::of_bytes(&data[offset as usize..(offset + len) as usize]),
    };
    let budget = ChunkBudget {
        max_read_bytes: 128,
        max_buffer_bytes: 32,
    };

    // 1. Missing chunk index gap and out-of-order chunk fail closed.
    let gap_manifest = ChunkManifest {
        total_bytes: 64,
        expected_whole_digest: None,
        chunks: vec![make_spec(0, "c0", 0, 32), make_spec(2, "c2", 32, 32)],
        require_unique_chunk_paths: true,
    };
    let gap_rep = verify_chunk_stream(&gap_manifest, &budget, |spec, off, len| {
        let s = (spec.offset + off) as usize;
        Ok(data[s..s + len].to_vec())
    });
    assert_eq!(gap_rep.first_error, Some(ChunkErrorKind::MissingChunkGap));
    assert_eq!(gap_rep.verified_equal, None);
    assert!(!gap_rep.complete);

    let ooo_manifest = ChunkManifest {
        total_bytes: 64,
        expected_whole_digest: None,
        chunks: vec![make_spec(0, "c0", 0, 32), make_spec(0, "c1", 32, 32)],
        require_unique_chunk_paths: true,
    };
    let ooo_rep = verify_chunk_stream(&ooo_manifest, &budget, |spec, off, len| {
        let s = (spec.offset + off) as usize;
        Ok(data[s..s + len].to_vec())
    });
    assert_eq!(ooo_rep.first_error, Some(ChunkErrorKind::OutOfOrderChunk));
    assert_eq!(ooo_rep.verified_equal, None);

    // 2. Duplicate path rejected when uniqueness is required.
    let dup_manifest = ChunkManifest {
        total_bytes: 64,
        expected_whole_digest: None,
        chunks: vec![make_spec(0, "same", 0, 32), make_spec(1, "same", 32, 32)],
        require_unique_chunk_paths: true,
    };
    let dup_rep = verify_chunk_stream(&dup_manifest, &budget, |spec, off, len| {
        let s = (spec.offset + off) as usize;
        Ok(data[s..s + len].to_vec())
    });
    assert_eq!(dup_rep.first_error, Some(ChunkErrorKind::DuplicatePath));
    assert_eq!(dup_rep.verified_equal, None);

    // 3. Budget exhaustion leaves tail_unverified = true and verified_equal = None.
    let valid_manifest = ChunkManifest {
        total_bytes: 64,
        expected_whole_digest: Some(combine_chunk_revisions(&[
            ContentRevision::of_bytes(&data[..32]),
            ContentRevision::of_bytes(&data[32..]),
        ])),
        chunks: vec![make_spec(0, "c0", 0, 32), make_spec(1, "c1", 32, 32)],
        require_unique_chunk_paths: true,
    };
    let tight_budget = ChunkBudget {
        max_read_bytes: 40,
        max_buffer_bytes: 32,
    };
    let budget_rep = verify_chunk_stream(&valid_manifest, &tight_budget, |spec, off, len| {
        let s = (spec.offset + off) as usize;
        Ok(data[s..s + len].to_vec())
    });
    assert_eq!(budget_rep.first_error, Some(ChunkErrorKind::BudgetExceeded));
    assert!(budget_rep.tail_unverified);
    assert_eq!(budget_rep.verified_equal, None);
    assert!(!budget_rep.complete);

    // 4. Whole-object digest mismatch fails even when every chunk digest passes.
    let wrong_whole = ChunkManifest {
        expected_whole_digest: Some(ContentRevision::of_bytes(b"tampered-whole-digest")),
        ..valid_manifest.clone()
    };
    let whole_rep = verify_chunk_stream(&wrong_whole, &budget, |spec, off, len| {
        let s = (spec.offset + off) as usize;
        Ok(data[s..s + len].to_vec())
    });
    assert_eq!(whole_rep.first_error, Some(ChunkErrorKind::DigestMismatch));
    assert_eq!(whole_rep.verified_equal, Some(false));
    assert!(!whole_rep.complete);

    // 5. File-backed staging rejections: digest-only, 1-byte-short quota,
    // corrupted staging chunk, and unreadable missing file.
    let source_path = dir.path().join("source.bin");
    let staging_path = dir.path().join("staging.bin");
    fs::write(&source_path, &data).expect("write source");
    let mut bad_staging = data.clone();
    bad_staging[40] ^= 0x5A;
    fs::write(&staging_path, &bad_staging).expect("write corrupted staging");

    let digest_only_rep = verify_staging_copy_files(
        &source_path,
        &staging_path,
        &valid_manifest,
        &budget,
        64,
        true,
    );
    assert_eq!(
        digest_only_rep.rejected_reason,
        Some(StagingRejectReason::DigestOnlyNoBytes)
    );
    assert!(!digest_only_rep.recoverable);

    let short_quota_rep = verify_staging_copy_files(
        &source_path,
        &staging_path,
        &valid_manifest,
        &budget,
        63,
        false,
    );
    assert_eq!(
        short_quota_rep.rejected_reason,
        Some(StagingRejectReason::InsufficientSpace {
            required_bytes: 64,
            limit_bytes: 63,
        })
    );
    assert!(!short_quota_rep.recoverable);

    let corrupt_rep = verify_staging_copy_files(
        &source_path,
        &staging_path,
        &valid_manifest,
        &budget,
        64,
        false,
    );
    assert_eq!(
        corrupt_rep.rejected_reason,
        Some(StagingRejectReason::CorruptedChunk)
    );
    assert!(corrupt_rep.recoverable);
    assert_eq!(corrupt_rep.digest_gaps, vec![32]);

    let missing_rep = verify_staging_copy_files(
        &source_path,
        &dir.path().join("no_such_staging.bin"),
        &valid_manifest,
        &budget,
        64,
        false,
    );
    assert_eq!(
        missing_rep.rejected_reason,
        Some(StagingRejectReason::UnreadableStaging)
    );
    assert!(!missing_rep.recoverable);
}

// ---------------------------------------------------------------------------
// Stream sorting, paging & cancellation consumer tests
// ---------------------------------------------------------------------------

struct SmallRead<R> {
    inner: R,
    max_read: usize,
}

impl<R: Read> Read for SmallRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let cap = buf.len().min(self.max_read);
        self.inner.read(&mut buf[..cap])
    }
}

fn diff_ground_truth(left: &[(String, String)], right: &[(String, String)]) -> Vec<StreamDiffRow> {
    let mut rows = Vec::new();
    for (lk, lp) in left {
        match right.binary_search_by(|(rk, _)| rk.cmp(lk)) {
            Ok(idx) => {
                if &right[idx].1 != lp {
                    rows.push(StreamDiffRow {
                        key: lk.clone(),
                        kind: PageDiffKind::Modified,
                        left_payload: Some(lp.clone()),
                        right_payload: Some(right[idx].1.clone()),
                    });
                }
            }
            Err(_) => rows.push(StreamDiffRow {
                key: lk.clone(),
                kind: PageDiffKind::Removed,
                left_payload: Some(lp.clone()),
                right_payload: None,
            }),
        }
    }
    for (rk, rp) in right {
        if left.binary_search_by(|(lk, _)| lk.cmp(rk)).is_err() {
            rows.push(StreamDiffRow {
                key: rk.clone(),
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
fn chunked_parse_and_external_merge_sort_feed_exact_diff_aggregation() {
    let spill_dir = TempDirGuard::new("ext_sort");
    // Out-of-order CSV records including RFC 4180 multiline quoted fields,
    // escaped quotes, and multi-byte UTF-8 characters split across 5-byte chunks.
    let left_csv = "\
id,note
k04,\"multi\n\"\"line\"\" 中文\"
k01,alpha
k03,gamma
k02,beta
";
    let right_csv = "\
id,note
k05,epsilon
k02,beta-updated
k04,\"multi\n\"\"line\"\" 中文\"
k01,alpha
";

    let keys = vec!["id".to_string()];
    let in_mem_budget = SortBudget {
        read_chunk_bytes: 5,
        max_line_bytes: 4096,
        max_in_memory_bytes: 1 << 20,
        max_temp_bytes: 1 << 20,
    };
    let ext_budget = SortBudget {
        read_chunk_bytes: 5,
        max_line_bytes: 4096,
        max_in_memory_bytes: 32,
        max_temp_bytes: 64 * 1024,
    };

    let mem_left = parse_records_chunked(
        &mut SmallRead {
            inner: Cursor::new(left_csv.as_bytes()),
            max_read: 5,
        },
        RecordFormat::Csv,
        &keys,
        &in_mem_budget,
    )
    .expect("in-memory csv parse");

    let (ext_left, left_stats) = external_merge_sort(
        &mut SmallRead {
            inner: Cursor::new(left_csv.as_bytes()),
            max_read: 5,
        },
        RecordFormat::Csv,
        &keys,
        &ext_budget,
        spill_dir.path(),
    )
    .expect("external merge sort left");

    assert_eq!(ext_left, mem_left);
    assert_eq!(left_stats.input_records, 4);
    assert!(left_stats.spill_files_created >= 2);
    assert!(left_stats.temp_bytes_peak > 0);
    assert!(left_stats.temp_bytes_peak <= ext_budget.max_temp_bytes);
    assert!(
        fs::read_dir(spill_dir.path())
            .expect("read spill dir")
            .next()
            .is_none(),
        "external sort must clean all spill files"
    );

    let (ext_right, right_stats) = external_merge_sort(
        &mut SmallRead {
            inner: Cursor::new(right_csv.as_bytes()),
            max_read: 5,
        },
        RecordFormat::Csv,
        &keys,
        &ext_budget,
        spill_dir.path(),
    )
    .expect("external merge sort right");
    assert_eq!(right_stats.input_records, 4);
    assert!(fs::read_dir(spill_dir.path())
        .expect("read spill dir")
        .next()
        .is_none());

    // JSONL chunked parse with compound keys and escaped Unicode.
    let jsonl = "{\"grp\":\"b\",\"id\":\"2\",\"v\":\"\\u65e5\"}\n{\"grp\":\"a\",\"id\":\"1\",\"v\":\"x\\\"y\"}\n";
    let json_recs: Vec<SortedRecord> = parse_records_chunked(
        &mut SmallRead {
            inner: Cursor::new(jsonl.as_bytes()),
            max_read: 7,
        },
        RecordFormat::Jsonl,
        &["grp".to_string(), "id".to_string()],
        &in_mem_budget,
    )
    .expect("parse jsonl chunked");
    assert_eq!(json_recs.len(), 2);
    assert_eq!(json_recs[0].key, "1:a|1:1|");
    assert_eq!(json_recs[1].key, "1:b|1:2|");

    // Feed sorted CSV streams into PagedDiffAggregator and confirm exact diff.
    let left_pairs: Vec<(String, String)> =
        ext_left.into_iter().map(|r| (r.key, r.payload)).collect();
    let right_pairs: Vec<(String, String)> =
        ext_right.into_iter().map(|r| (r.key, r.payload)).collect();
    let expected = diff_ground_truth(&left_pairs, &right_pairs);

    let tracker = ConcurrencyTracker::new(2);
    let mut agg = PagedDiffAggregator::new(
        left_pairs,
        right_pairs,
        PagedBudget {
            max_in_flight_bytes: 256,
            max_concurrent_jobs: 2,
            max_page_items: 2,
            max_page_bytes: 256,
        },
        &tracker,
    )
    .expect("create aggregator");

    let mut collected = Vec::new();
    loop {
        let page = agg.next_page().expect("emit page");
        collected.extend(page.rows);
        if !page.has_more {
            assert!(page.complete);
            break;
        }
    }
    assert_eq!(collected, expected);
    assert_eq!(collected.len(), 3); // k02 modified, k03 removed, k05 added
}

#[test]
fn stream_sort_rejects_oversized_malformed_and_temp_overflow_and_caps_concurrency() {
    let spill_dir = TempDirGuard::new("sort_fail");
    let keys = vec!["id".to_string()];

    // 1. Oversized line rejected with LineTooLong.
    let long_jsonl = "{\"id\":\"1\",\"payload\":\"exceeds-max-line-bytes-limit\"}\n";
    let err = parse_records_chunked(
        &mut Cursor::new(long_jsonl.as_bytes()),
        RecordFormat::Jsonl,
        &keys,
        &SortBudget {
            read_chunk_bytes: 8,
            max_line_bytes: 20,
            max_in_memory_bytes: 4096,
            max_temp_bytes: 4096,
        },
    )
    .expect_err("oversized line must fail");
    assert_eq!(err, SortError::LineTooLong { limit: 20 });

    // 2. Malformed CSV (unterminated quote) and malformed JSONL surface exact offset.
    let bad_csv = "id,note\n1,ok\n2,\"unterminated";
    let csv_err = parse_records_chunked(
        &mut Cursor::new(bad_csv.as_bytes()),
        RecordFormat::Csv,
        &keys,
        &SortBudget {
            read_chunk_bytes: 4,
            max_line_bytes: 1024,
            max_in_memory_bytes: 4096,
            max_temp_bytes: 4096,
        },
    )
    .expect_err("unterminated csv quote must fail");
    assert!(matches!(
        csv_err,
        SortError::MalformedRecord { offset: 13, .. }
    ));

    let bad_json = "{\"id\":\"1\"}\n{not-json}\n";
    let json_err = parse_records_chunked(
        &mut Cursor::new(bad_json.as_bytes()),
        RecordFormat::Jsonl,
        &keys,
        &SortBudget {
            read_chunk_bytes: 5,
            max_line_bytes: 1024,
            max_in_memory_bytes: 4096,
            max_temp_bytes: 4096,
        },
    )
    .expect_err("malformed jsonl must fail");
    assert!(matches!(
        json_err,
        SortError::MalformedRecord { offset: 11, .. }
    ));

    // 3. Temp budget overflow returns TempBudgetExceeded and leaves spill_dir clean.
    let overflow_csv = "id,val\n1,aaaaaaaaaaaa\n2,bbbbbbbbbbbb\n3,cccccccccccc\n";
    let temp_err = external_merge_sort(
        &mut Cursor::new(overflow_csv.as_bytes()),
        RecordFormat::Csv,
        &keys,
        &SortBudget {
            read_chunk_bytes: 8,
            max_line_bytes: 1024,
            max_in_memory_bytes: 1,
            max_temp_bytes: 10,
        },
        spill_dir.path(),
    )
    .expect_err("temp budget overflow must fail");
    assert!(matches!(temp_err, SortError::TempBudgetExceeded { .. }));
    assert!(
        fs::read_dir(spill_dir.path())
            .expect("read spill dir")
            .next()
            .is_none(),
        "failed external sort must clean partial spill files"
    );

    // 4. ConcurrencyTracker caps active jobs and releases slots on drop.
    let tracker = ConcurrencyTracker::new(1);
    let _slot = tracker.try_acquire().expect("acquire first slot");
    assert_eq!(tracker.active(), 1);
    let conc_err = PagedDiffAggregator::new(
        vec![("a".into(), "1".into())],
        vec![("a".into(), "2".into())],
        PagedBudget {
            max_in_flight_bytes: 128,
            max_concurrent_jobs: 1,
            max_page_items: 4,
            max_page_bytes: 128,
        },
        &tracker,
    )
    .expect_err("second concurrent job must be rejected");
    assert_eq!(
        conc_err,
        AggregatorError::ConcurrencyLimitExceeded {
            active: 1,
            limit: 1,
        }
    );
}

#[test]
fn paged_stream_cursor_enforces_in_flight_budgets_and_pause_resume() {
    let left: Vec<(String, String)> = (0..60)
        .map(|i| (format!("k-{i:03}"), format!("left-{i}")))
        .collect();
    let right: Vec<(String, String)> = (0..60)
        .filter(|i| i % 4 != 0)
        .map(|i| {
            let val = if i % 3 == 0 {
                format!("right-{i}")
            } else {
                format!("left-{i}")
            };
            (format!("k-{i:03}"), val)
        })
        .collect();
    let expected = diff_ground_truth(&left, &right);

    let cap = 72usize;
    let tracker = ConcurrencyTracker::new(2);
    let mut agg = PagedDiffAggregator::new(
        left,
        right,
        PagedBudget {
            max_in_flight_bytes: cap,
            max_concurrent_jobs: 2,
            max_page_items: 4,
            max_page_bytes: cap,
        },
        &tracker,
    )
    .expect("create paged aggregator");

    let first = agg.next_page().expect("first page");
    assert_eq!(first.page_index, 0);
    assert!(first.has_more);
    assert!(!first.complete);
    assert!(first.in_flight_bytes <= cap);
    let paused_cursor = first.resume_cursor;

    // Pause blocks paging without advancing or dropping the cursor.
    agg.pause();
    assert_eq!(agg.next_page(), Err(AggregatorError::Paused));
    agg.resume();

    let mut seen = HashSet::new();
    let mut all = first.rows;
    for r in &all {
        assert!(seen.insert(r.key.clone()));
    }

    let mut expected_page_index = 1usize;
    let mut prev_cursor = paused_cursor;
    loop {
        let page = agg.next_page().expect("subsequent page");
        assert_eq!(page.page_index, expected_page_index);
        assert!(page.rows.len() <= 4);
        assert!(page.in_flight_bytes <= cap);
        assert!(!page.paused && !page.cancelled);
        assert_eq!(page.resume_cursor, prev_cursor + page.rows.len());
        prev_cursor = page.resume_cursor;
        for r in &page.rows {
            assert!(seen.insert(r.key.clone()), "duplicate key {}", r.key);
        }
        all.extend(page.rows);
        if !page.has_more {
            assert!(page.complete);
            break;
        }
        assert!(!page.complete);
        expected_page_index += 1;
    }

    assert!(agg.peak_in_flight_bytes() <= cap);
    assert!(agg.peak_in_flight_bytes() > 0);
    assert_eq!(all, expected);
    assert_eq!(prev_cursor, expected.len());
}

#[test]
fn cancelled_stream_and_compare_preserve_gap_without_upgrading_to_equal() {
    let left: Vec<(String, String)> = (0..12)
        .map(|i| (format!("row-{i:02}"), format!("old-{i}")))
        .collect();
    let right: Vec<(String, String)> = (0..12)
        .map(|i| (format!("row-{i:02}"), format!("new-{i}")))
        .collect();

    let tracker = ConcurrencyTracker::new(1);
    let mut agg = PagedDiffAggregator::new(
        left,
        right,
        PagedBudget {
            max_in_flight_bytes: 128,
            max_concurrent_jobs: 1,
            max_page_items: 3,
            max_page_bytes: 128,
        },
        &tracker,
    )
    .expect("create cancellable aggregator");

    let page0 = agg.next_page().expect("first partial page");
    assert_eq!(page0.rows.len(), 3);
    assert!(page0.has_more);
    assert!(!page0.complete);
    assert_eq!(tracker.active(), 1);

    agg.cancel();
    assert_eq!(
        tracker.active(),
        0,
        "cancellation must release concurrency slot immediately"
    );
    assert_eq!(agg.next_page(), Err(AggregatorError::Cancelled));

    // Cancellation in diff_core::compare_pair must preserve the coverage gap and
    // never promote identical-prefix or cancelled inputs to Same/Equivalent.
    let cancel_flag = Arc::new(AtomicBool::new(true));
    let cancel = FlagCancel {
        flag: Arc::clone(&cancel_flag),
    };
    let req = CompareRequest::new(
        "stream-cancel-check",
        "stream.csv",
        CompareMode::Semantic,
        SourceInput::new("left/stream.csv"),
        SourceInput::new("right/stream.csv"),
    )
    .with_limits(Limits::defaults());

    let res = compare_pair(
        &req,
        CompareInputs {
            left: b"id,v\n1,a\n",
            right: b"id,v\n1,a\n",
        },
        &cancel,
    );
    res.validate().expect("cancelled result must validate");
    assert_eq!(res.state, RunState::Cancelled);
    assert_eq!(res.coverage.reason, Some(GapReason::Cancelled));
    assert_ne!(res.coverage.state, CoverageState::Complete);
    assert_eq!(res.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Unknown);
}
