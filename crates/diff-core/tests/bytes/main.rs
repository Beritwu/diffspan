//! Integration tests for the byte layer (T05 / V05).
//!
//! Covers exact verification, located change ranges, reconstruction of the
//! right side from `left` plus changes, large-shift alignment bounds, the
//! engine's `Exact` mode limits, cancellation and structural result
//! invariants.

use diff_core::bytes::{compare_bytes, verify_exact_cancellable, ByteFailure};
use diff_core::{
    compare_pair, Basis, ByteSpan, BytesVerdict, Change, ChangeKind, CompareInputs, CompareMode,
    CompareRequest, CompareResult, CoverageState, ErrorCode, GapReason, Importance, LimitKind,
    Limits, RunState, SemanticVerdict, SourceInput,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Deterministic pseudo-random bytes (SplitMix64) with a fixed seed.
fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.push((z & 0xFF) as u8);
    }
    out
}

/// Rebuild the right side from `left` and the located changes.
///
/// Changes must be ordered and non-overlapping. Unchanged gaps are copied
/// from `left` and verified to match the corresponding right-side bytes.
fn reconstruct_right(left: &[u8], right: &[u8], changes: &[Change]) -> Vec<u8> {
    let mut out = Vec::with_capacity(right.len());
    let mut lcur = 0usize;
    let mut rcur = 0usize;
    for change in changes {
        match change.kind {
            ChangeKind::RightOnly => {
                assert!(
                    change.left.is_none(),
                    "RightOnly change must not have a left location"
                );
                let rloc = change
                    .right
                    .as_ref()
                    .expect("RightOnly needs a right location");
                let rs = rloc.span.start as usize;
                let re = rloc.span.end as usize;
                assert!(rs >= rcur, "right spans must be ordered: {rs} < {rcur}");
                assert!(re >= rs, "right span must be well formed");
                let gap = rs - rcur;
                assert!(lcur + gap <= left.len(), "gap exceeds left input");
                assert_eq!(
                    &left[lcur..lcur + gap],
                    &right[rcur..rs],
                    "unchanged gap differs between left and right"
                );
                out.extend_from_slice(&left[lcur..lcur + gap]);
                out.extend_from_slice(&right[rs..re]);
                lcur += gap;
                rcur = re;
            }
            ChangeKind::LeftOnly => {
                assert!(
                    change.right.is_none(),
                    "LeftOnly change must not have a right location"
                );
                let lloc = change
                    .left
                    .as_ref()
                    .expect("LeftOnly needs a left location");
                let ls = lloc.span.start as usize;
                let le = lloc.span.end as usize;
                assert!(ls >= lcur, "left spans must be ordered: {ls} < {lcur}");
                assert!(le >= ls, "left span must be well formed");
                let gap = ls - lcur;
                assert!(rcur + gap <= right.len(), "gap exceeds right input");
                assert_eq!(
                    &left[lcur..ls],
                    &right[rcur..rcur + gap],
                    "unchanged gap differs between left and right"
                );
                out.extend_from_slice(&left[lcur..ls]);
                lcur = le;
                rcur += gap;
            }
            ChangeKind::Changed => {
                let lloc = change.left.as_ref().expect("Changed needs a left location");
                let rloc = change
                    .right
                    .as_ref()
                    .expect("Changed needs a right location");
                let ls = lloc.span.start as usize;
                let le = lloc.span.end as usize;
                let rs = rloc.span.start as usize;
                let re = rloc.span.end as usize;
                assert!(ls >= lcur, "left spans must be ordered: {ls} < {lcur}");
                assert!(rs >= rcur, "right spans must be ordered: {rs} < {rcur}");
                assert!(le >= ls && re >= rs, "changed spans must be well formed");
                let lgap = ls - lcur;
                let rgap = rs - rcur;
                assert_eq!(
                    lgap, rgap,
                    "aligned gaps before a change must have equal length"
                );
                assert_eq!(
                    &left[lcur..ls],
                    &right[rcur..rs],
                    "unchanged gap differs between left and right"
                );
                out.extend_from_slice(&left[lcur..ls]);
                out.extend_from_slice(&right[rs..re]);
                lcur = le;
                rcur = re;
            }
        }
    }
    assert!(
        lcur <= left.len() && rcur <= right.len(),
        "cursors must stay inside inputs"
    );
    assert_eq!(
        left.len() - lcur,
        right.len() - rcur,
        "trailing unchanged gaps must have equal length"
    );
    assert_eq!(
        &left[lcur..],
        &right[rcur..],
        "trailing unchanged gap differs between left and right"
    );
    out.extend_from_slice(&left[lcur..]);
    out
}

/// Assert the change-list contract and that `left` + changes rebuilds `right`.
fn assert_change_contract(left: &[u8], right: &[u8], changes: &[Change]) {
    for change in changes {
        assert_eq!(change.importance, Importance::Major);
        match change.kind {
            ChangeKind::Changed => {
                assert!(change.left.is_some(), "Changed needs a left location");
                assert!(change.right.is_some(), "Changed needs a right location");
            }
            ChangeKind::LeftOnly => {
                assert!(change.left.is_some(), "LeftOnly needs a left location");
                assert!(
                    change.right.is_none(),
                    "LeftOnly must not have a right location"
                );
            }
            ChangeKind::RightOnly => {
                assert!(
                    change.left.is_none(),
                    "RightOnly must not have a left location"
                );
                assert!(change.right.is_some(), "RightOnly needs a right location");
            }
        }
        if let Some(loc) = &change.left {
            assert!(!loc.span.is_empty(), "left span must be non-empty");
            assert!(
                loc.span.end <= left.len() as u64,
                "left span exceeds left input"
            );
            assert_eq!(loc.line, None, "byte layer has no line numbers");
            assert_eq!(loc.normalized, None, "byte layer has no normalized span");
        }
        if let Some(loc) = &change.right {
            assert!(!loc.span.is_empty(), "right span must be non-empty");
            assert!(
                loc.span.end <= right.len() as u64,
                "right span exceeds right input"
            );
            assert_eq!(loc.line, None, "byte layer has no line numbers");
            assert_eq!(loc.normalized, None, "byte layer has no normalized span");
        }
    }
    let rebuilt = reconstruct_right(left, right, changes);
    assert_eq!(
        rebuilt,
        right.to_vec(),
        "changes must rebuild the right side"
    );
}

/// Sum of reported span lengths on one side.
fn total_span_bytes(changes: &[Change], pick_left: bool) -> u64 {
    changes
        .iter()
        .map(|change| {
            let loc = if pick_left {
                change.left.as_ref()
            } else {
                change.right.as_ref()
            };
            loc.map_or(0, |loc| loc.span.len())
        })
        .sum()
}

/// Whether any reported right span contains `offset`.
fn right_spans_cover(changes: &[Change], offset: u64) -> bool {
    changes
        .iter()
        .filter_map(|change| change.right.as_ref())
        .any(|loc| loc.span.contains(offset))
}

fn exact_request() -> CompareRequest {
    CompareRequest::new(
        "req-bytes",
        "scope-bytes",
        CompareMode::Exact,
        SourceInput::new("left.bin"),
        SourceInput::new("right.bin"),
    )
}

fn assert_result_invariants(result: &CompareResult) {
    assert!(!result.applicable, "results are always read-only");
    assert_eq!(
        result.validate(),
        Ok(()),
        "result must satisfy contract invariants"
    );
}

/// Cancels after `limit` polls, used to exercise chunked cancellation checks.
struct CancelAfter {
    calls: AtomicUsize,
    limit: usize,
}

impl diff_core::Cancel for CancelAfter {
    fn is_cancelled(&self) -> bool {
        self.calls.fetch_add(1, Ordering::Relaxed) + 1 >= self.limit
    }
}

// ---------------------------------------------------------------------------
// Direct byte-layer tests
// ---------------------------------------------------------------------------

#[test]
fn verify_exact_semantics() {
    let cancel = AtomicBool::new(false);
    assert_eq!(
        verify_exact_cancellable(b"AB", b"AC", &cancel),
        Ok(BytesVerdict::Different)
    );
    assert_eq!(
        verify_exact_cancellable(b"AB", b"AB", &cancel),
        Ok(BytesVerdict::Same)
    );
    assert_eq!(
        verify_exact_cancellable(b"", b"", &cancel),
        Ok(BytesVerdict::Same)
    );
    assert_eq!(
        verify_exact_cancellable(b"", b"x", &cancel),
        Ok(BytesVerdict::Different)
    );
    assert_eq!(
        verify_exact_cancellable(b"x", b"", &cancel),
        Ok(BytesVerdict::Different)
    );

    // Equal and unequal inputs spanning multiple comparison chunks.
    let data = pseudo_random(200_000, 7);
    assert_eq!(
        verify_exact_cancellable(&data, &data, &cancel),
        Ok(BytesVerdict::Same)
    );
    let mut changed = data.clone();
    changed[190_000] ^= 0xFF;
    assert_eq!(
        verify_exact_cancellable(&data, &changed, &cancel),
        Ok(BytesVerdict::Different)
    );
}

#[test]
fn verify_exact_checks_cancel_per_chunk() {
    let probe = CancelAfter {
        calls: AtomicUsize::new(0),
        limit: 3,
    };
    let data = pseudo_random(200_000, 11);
    // The initial check and the first chunk pass; cancellation is observed
    // before the second chunk finishes the equal input.
    assert_eq!(
        verify_exact_cancellable(&data, &data, &probe),
        Err(ByteFailure::Cancelled)
    );
}

#[test]
fn ab_vs_ac_reports_single_changed_byte() {
    let cancel = AtomicBool::new(false);
    let left = b"AB";
    let right = b"AC";
    assert_eq!(
        verify_exact_cancellable(left, right, &cancel),
        Ok(BytesVerdict::Different)
    );

    let cmp = compare_bytes(left, right, &cancel).expect("byte comparison must succeed");
    assert_eq!(cmp.verdict, BytesVerdict::Different);
    assert_eq!(cmp.total_changes, 1);
    assert_eq!(cmp.changes.len(), 1);
    let change = &cmp.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Major);
    assert_eq!(
        change.left.as_ref().map(|loc| loc.span),
        Some(ByteSpan::new(1, 2))
    );
    assert_eq!(
        change.right.as_ref().map(|loc| loc.span),
        Some(ByteSpan::new(1, 2))
    );
    assert_change_contract(left, right, &cmp.changes);
}

#[test]
fn identical_inputs_have_no_changes() {
    let cancel = AtomicBool::new(false);
    for data in [b"".as_slice(), b"identical content".as_slice()] {
        let cmp = compare_bytes(data, data, &cancel).expect("byte comparison must succeed");
        assert_eq!(cmp.verdict, BytesVerdict::Same);
        assert!(cmp.changes.is_empty());
        assert_eq!(cmp.total_changes, 0);
        assert_change_contract(data, data, &cmp.changes);
    }
}

#[test]
fn empty_vs_non_empty_uses_full_span() {
    let cancel = AtomicBool::new(false);

    let empty = b"".as_slice();
    let body = b"abc";
    let cmp = compare_bytes(empty, body, &cancel).expect("byte comparison must succeed");
    assert_eq!(cmp.verdict, BytesVerdict::Different);
    assert_eq!(cmp.total_changes, 1);
    assert_eq!(cmp.changes.len(), 1);
    let change = &cmp.changes[0];
    assert_eq!(change.kind, ChangeKind::RightOnly);
    assert!(change.left.is_none());
    assert_eq!(
        change.right.as_ref().map(|loc| loc.span),
        Some(ByteSpan::new(0, 3))
    );
    assert_change_contract(empty, body, &cmp.changes);

    let cmp = compare_bytes(body, empty, &cancel).expect("byte comparison must succeed");
    assert_eq!(cmp.verdict, BytesVerdict::Different);
    assert_eq!(cmp.total_changes, 1);
    assert_eq!(cmp.changes.len(), 1);
    let change = &cmp.changes[0];
    assert_eq!(change.kind, ChangeKind::LeftOnly);
    assert!(change.right.is_none());
    assert_eq!(
        change.left.as_ref().map(|loc| loc.span),
        Some(ByteSpan::new(0, 3))
    );
    assert_change_contract(body, empty, &cmp.changes);
}

#[test]
fn append_only_is_right_only_and_limited_to_tail() {
    let cancel = AtomicBool::new(false);
    let left = b"hello";
    let right = b"hello world";
    let cmp = compare_bytes(left, right, &cancel).expect("byte comparison must succeed");
    assert_eq!(cmp.verdict, BytesVerdict::Different);
    assert!(!cmp.changes.is_empty());
    assert_eq!(cmp.total_changes, cmp.changes.len() as u64);
    for change in &cmp.changes {
        assert_eq!(change.kind, ChangeKind::RightOnly);
        assert!(change.left.is_none());
        let span = change
            .right
            .as_ref()
            .expect("RightOnly has a right span")
            .span;
        assert!(
            span.start >= 5,
            "append change must start at or after offset 5"
        );
        assert!(span.end <= right.len() as u64);
    }
    assert_eq!(
        total_span_bytes(&cmp.changes, false),
        6,
        "only the 6 appended bytes should be reported"
    );
    assert_change_contract(left, right, &cmp.changes);
}

#[test]
fn central_insertion_of_64_bytes_is_localized() {
    let cancel = AtomicBool::new(false);
    let left = pseudo_random(4096, 0x5EED);
    let insert_pos = 2048usize;
    let inserted = pseudo_random(64, 0xA11CE);
    let mut right = Vec::with_capacity(left.len() + inserted.len());
    right.extend_from_slice(&left[..insert_pos]);
    right.extend_from_slice(&inserted);
    right.extend_from_slice(&left[insert_pos..]);

    assert_eq!(
        verify_exact_cancellable(&left, &right, &cancel),
        Ok(BytesVerdict::Different)
    );
    let cmp = compare_bytes(&left, &right, &cancel).expect("byte comparison must succeed");
    assert_eq!(cmp.verdict, BytesVerdict::Different);
    assert!(!cmp.changes.is_empty());
    assert_eq!(cmp.total_changes, cmp.changes.len() as u64);
    assert_change_contract(&left, &right, &cmp.changes);

    // The inserted range is covered by reported right spans.
    assert!(
        right_spans_cover(&cmp.changes, insert_pos as u64)
            && right_spans_cover(&cmp.changes, (insert_pos + inserted.len() - 1) as u64),
        "reported changes must include the insertion point"
    );
    let reported_right = total_span_bytes(&cmp.changes, false);
    assert!(
        reported_right <= 2048,
        "insertion of 64 bytes must not report almost the whole 4 KiB file, got {reported_right}"
    );
}

#[test]
fn large_shift_of_one_mib_is_aligned_not_reported_wholesale() {
    let cancel = AtomicBool::new(false);
    let left = pseudo_random(1024 * 1024, 0x1234_5678_9ABC_DEF0);
    let prefix = pseudo_random(100, 0xDEAD_BEEF);
    let mut right = Vec::with_capacity(prefix.len() + left.len());
    right.extend_from_slice(&prefix);
    right.extend_from_slice(&left);

    assert_eq!(
        verify_exact_cancellable(&left, &right, &cancel),
        Ok(BytesVerdict::Different)
    );
    let cmp = compare_bytes(&left, &right, &cancel).expect("byte comparison must succeed");
    assert_eq!(cmp.verdict, BytesVerdict::Different);
    assert_change_contract(&left, &right, &cmp.changes);

    let reported_right = total_span_bytes(&cmp.changes, false);
    let reported_left = total_span_bytes(&cmp.changes, true);
    assert!(
        reported_right <= 8192,
        "large shift must not report the whole file on the right, got {reported_right}"
    );
    assert!(
        reported_left <= 8192,
        "large shift must not report the whole file on the left, got {reported_left}"
    );
    // The leading prefix is reported at the start of the right side.
    assert_eq!(cmp.changes[0].right.as_ref().map(|l| l.span.start), Some(0));

    // Prefix shift plus a trailing modification must also reconstruct.
    let mut right_tail = Vec::with_capacity(prefix.len() + left.len());
    right_tail.extend_from_slice(&prefix);
    right_tail.extend_from_slice(&left);
    let tail_start = right_tail.len() - 16;
    for byte in &mut right_tail[tail_start..] {
        *byte ^= 0xFF;
    }
    let cmp = compare_bytes(&left, &right_tail, &cancel).expect("byte comparison must succeed");
    assert_eq!(cmp.verdict, BytesVerdict::Different);
    assert_change_contract(&left, &right_tail, &cmp.changes);
    let reported_right = total_span_bytes(&cmp.changes, false);
    assert!(
        reported_right <= 8192,
        "prefix shift plus tail edit must stay bounded, got {reported_right}"
    );
}

/// Deterministic 8 KiB pair with five dispersed single-byte modifications.
///
/// The fixed seed is chosen so the 8192 bytes split into at least nine
/// content-defined chunks (the alignment runs `ByteAlignment::Complete`) and
/// each of the five edits sits inside its own chunk with an untouched chunk
/// between neighbours, giving one located change per edit.
fn dispersed_changes_pair() -> (Vec<u8>, Vec<u8>) {
    let left = pseudo_random(8192, 2088);
    let mut right = left.clone();
    for position in [60usize, 1494, 2703, 5087, 7016] {
        right[position] ^= 0xA5;
    }
    (left, right)
}

#[test]
fn five_dispersed_modifications_reconstruct() {
    let cancel = AtomicBool::new(false);
    let (left, right) = dispersed_changes_pair();
    let cmp = compare_bytes(&left, &right, &cancel).expect("byte comparison must succeed");
    assert_eq!(cmp.verdict, BytesVerdict::Different);
    assert_eq!(cmp.total_changes, cmp.changes.len() as u64);
    assert_eq!(
        cmp.changes.len(),
        5,
        "five dispersed single-byte edits must be reported separately"
    );
    assert_change_contract(&left, &right, &cmp.changes);
    for (change, position) in cmp.changes.iter().zip([60u64, 1494, 2703, 5087, 7016]) {
        assert_eq!(change.kind, ChangeKind::Changed);
        let left_span = change.left.as_ref().expect("Changed has left").span;
        let right_span = change.right.as_ref().expect("Changed has right").span;
        assert_eq!(left_span, ByteSpan::new(position, position + 1));
        assert_eq!(right_span, ByteSpan::new(position, position + 1));
    }
}

#[test]
fn pre_cancel_returns_cancelled() {
    let cancel = AtomicBool::new(true);
    assert_eq!(
        verify_exact_cancellable(b"AB", b"AC", &cancel),
        Err(ByteFailure::Cancelled)
    );
    assert_eq!(
        compare_bytes(b"AB", b"AC", &cancel),
        Err(ByteFailure::Cancelled)
    );
    // Identical and empty inputs must still observe pre-cancellation.
    assert_eq!(
        verify_exact_cancellable(b"AB", b"AB", &cancel),
        Err(ByteFailure::Cancelled)
    );
    assert_eq!(
        compare_bytes(b"AB", b"AB", &cancel),
        Err(ByteFailure::Cancelled)
    );
    assert_eq!(
        compare_bytes(b"", b"", &cancel),
        Err(ByteFailure::Cancelled)
    );
}

// ---------------------------------------------------------------------------
// Engine integration tests (compare_pair with CompareMode::Exact)
// ---------------------------------------------------------------------------

#[test]
fn engine_exact_differing_and_same_inputs() {
    let cancel = AtomicBool::new(false);
    let request = exact_request();

    let result = compare_pair(
        &request,
        CompareInputs {
            left: b"AB",
            right: b"AC",
        },
        &cancel,
    );
    assert_result_invariants(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.mode, CompareMode::Exact);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.bytes.coverage, CoverageState::Complete);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert!(!result.changes_truncated);
    assert!(!result.has_more);
    assert_eq!(result.total_changes, Some(1));
    assert_eq!(result.changes.len(), 1);

    let same = compare_pair(
        &request,
        CompareInputs {
            left: b"AB",
            right: b"AB",
        },
        &cancel,
    );
    assert_result_invariants(&same);
    assert_eq!(same.state, RunState::Completed);
    assert_eq!(same.bytes.verdict, BytesVerdict::Same);
    assert_eq!(same.bytes.basis, Basis::Bytewise);
    assert_eq!(same.bytes.coverage, CoverageState::Complete);
    assert!(same.changes.is_empty());
    assert_eq!(same.total_changes, Some(0));
    assert!(!same.changes_truncated);
    assert!(!same.has_more);

    let empty = compare_pair(
        &request,
        CompareInputs {
            left: b"",
            right: b"",
        },
        &cancel,
    );
    assert_result_invariants(&empty);
    assert_eq!(empty.state, RunState::Completed);
    assert_eq!(empty.bytes.verdict, BytesVerdict::Same);
    assert!(empty.changes.is_empty());
}

#[test]
fn engine_truncates_changes_by_max_changes() {
    let cancel = AtomicBool::new(false);
    let (left, right) = dispersed_changes_pair();

    let baseline = compare_bytes(&left, &right, &cancel).expect("byte comparison must succeed");
    assert_eq!(
        baseline.total_changes, 5,
        "fixture must yield 5 located changes"
    );
    assert_eq!(baseline.changes.len(), 5);

    for max_changes in [2u64, 0] {
        let mut limits = Limits::defaults();
        limits.max_changes = max_changes;
        let request = exact_request().with_limits(limits);
        let result = compare_pair(
            &request,
            CompareInputs {
                left: &left,
                right: &right,
            },
            &cancel,
        );
        assert_result_invariants(&result);
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.bytes.verdict, BytesVerdict::Different);
        assert_eq!(result.total_changes, Some(5));
        assert!(
            result.changes_truncated,
            "max_changes={max_changes} must truncate"
        );
        assert!(
            result.has_more,
            "max_changes={max_changes} must set has_more"
        );
        let expected_len = if max_changes == 0 { 0 } else { 2 };
        assert_eq!(result.changes.len(), expected_len);
        if expected_len > 0 {
            assert_eq!(result.changes, baseline.changes[..expected_len].to_vec());
        }
    }
}

#[test]
fn engine_truncates_changes_by_return_bytes() {
    let cancel = AtomicBool::new(false);
    let (left, right) = dispersed_changes_pair();
    let baseline = compare_bytes(&left, &right, &cancel).expect("byte comparison must succeed");
    assert_eq!(baseline.total_changes, 5);

    let first = &baseline.changes[0];
    let first_cost = first.left.as_ref().map_or(0, |loc| loc.span.len())
        + first.right.as_ref().map_or(0, |loc| loc.span.len());
    assert!(first_cost > 0);

    // Exactly enough budget for the first change: only it survives.
    let mut limits = Limits::defaults();
    limits.return_bytes = first_cost;
    let request = exact_request().with_limits(limits);
    let result = compare_pair(
        &request,
        CompareInputs {
            left: &left,
            right: &right,
        },
        &cancel,
    );
    assert_result_invariants(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.changes.len(), 1);
    assert_eq!(result.changes[0], baseline.changes[0]);
    assert_eq!(result.total_changes, Some(5));
    assert!(result.changes_truncated);
    assert!(result.has_more);

    // Zero budget: no changes survive, truncation is declared explicitly.
    let mut limits = Limits::defaults();
    limits.return_bytes = 0;
    let request = exact_request().with_limits(limits);
    let result = compare_pair(
        &request,
        CompareInputs {
            left: &left,
            right: &right,
        },
        &cancel,
    );
    assert_result_invariants(&result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert!(result.changes.is_empty());
    assert_eq!(result.total_changes, Some(5));
    assert!(result.changes_truncated);
    assert!(result.has_more);
}

#[test]
fn engine_read_budget_failure_is_explicit() {
    let cancel = AtomicBool::new(false);
    let left = vec![0u8; 10];
    let right = vec![1u8; 10];
    let mut limits = Limits::defaults();
    limits.read_bytes = 2;
    let request = exact_request().with_limits(limits);
    let result = compare_pair(
        &request,
        CompareInputs {
            left: &left,
            right: &right,
        },
        &cancel,
    );
    assert_result_invariants(&result);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::LimitExceeded));
    assert!(result.changes.is_empty());
    assert!(
        result.errors.iter().any(|error| {
            error.code == ErrorCode::LimitExceeded && error.limit == Some(LimitKind::ReadBytes)
        }),
        "errors must report LimitExceeded + ReadBytes, got {:?}",
        result.errors
    );
}

#[test]
fn engine_pre_cancel_reports_cancelled() {
    let cancel = AtomicBool::new(true);
    let request = exact_request();
    let result = compare_pair(
        &request,
        CompareInputs {
            left: b"AB",
            right: b"AC",
        },
        &cancel,
    );
    assert_result_invariants(&result);
    assert_eq!(result.state, RunState::Cancelled);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::Cancelled));
    assert!(result.changes.is_empty());
}

#[test]
fn engine_include_changes_false_keeps_verdicts_only() {
    let cancel = AtomicBool::new(false);
    let request = exact_request().with_include_changes(false);

    let different = compare_pair(
        &request,
        CompareInputs {
            left: b"AB",
            right: b"AC",
        },
        &cancel,
    );
    assert_result_invariants(&different);
    assert_eq!(different.state, RunState::Completed);
    assert_eq!(different.bytes.verdict, BytesVerdict::Different);
    assert_eq!(different.bytes.basis, Basis::Bytewise);
    assert_eq!(different.bytes.coverage, CoverageState::Complete);
    assert!(different.changes.is_empty());
    assert!(!different.changes_truncated);
    assert!(!different.has_more);

    let same = compare_pair(
        &request,
        CompareInputs {
            left: b"AB",
            right: b"AB",
        },
        &cancel,
    );
    assert_result_invariants(&same);
    assert_eq!(same.state, RunState::Completed);
    assert_eq!(same.bytes.verdict, BytesVerdict::Same);
    assert_eq!(same.bytes.basis, Basis::Bytewise);
    assert!(same.changes.is_empty());
    assert!(!same.changes_truncated);
    assert!(!same.has_more);
}

#[test]
fn periodic_content_large_shift_stays_localized() {
    let cancel = AtomicBool::new(false);
    let left: Vec<u8> = (0..(1usize << 20)).map(|i| (i % 251) as u8).collect();
    let prefix = pseudo_random(4096, 0x600D_F00D);
    let mut right = Vec::with_capacity(prefix.len() + left.len());
    right.extend_from_slice(&prefix);
    right.extend_from_slice(&left);

    let cmp = compare_bytes(&left, &right, &cancel).expect("byte comparison must succeed");
    assert_eq!(cmp.verdict, BytesVerdict::Different);
    assert_change_contract(&left, &right, &cmp.changes);
    let reported_right = total_span_bytes(&cmp.changes, false);
    let reported_left = total_span_bytes(&cmp.changes, true);
    assert!(
        reported_right <= 8192,
        "periodic shift must stay localized on the right, got {reported_right}"
    );
    assert!(
        reported_left <= 8192,
        "periodic shift must stay localized on the left, got {reported_left}"
    );
}
