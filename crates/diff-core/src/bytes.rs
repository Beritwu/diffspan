//! Exact byte verification and located byte ranges.
//!
//! Implementation is owned by the T05 work item; this file defines the
//! module boundary consumed by [`crate::engine`].

use crate::model::*;
use crate::Cancel;

/// Number of bytes compared between cancellation polls.
const CHECK_CHUNK: usize = 64 * 1024;

/// Cancellation observed while comparing bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteFailure {
    /// The caller raised the cancellation flag.
    Cancelled,
}

/// Result of a byte comparison with located ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteComparison {
    /// Verdict of the exact check.
    pub verdict: BytesVerdict,
    /// Located non-equal regions in result order.
    pub changes: Vec<Change>,
    /// Total number of located changes before any engine-side truncation.
    pub total_changes: u64,
}

/// Verify whether two byte slices are exactly equal.
///
/// Length mismatch or the first differing byte proves `Different`; `Same`
/// requires checking every byte of both inputs in this call.
pub fn verify_exact_cancellable(
    left: &[u8],
    right: &[u8],
    cancel: &dyn Cancel,
) -> Result<BytesVerdict, ByteFailure> {
    if cancel.is_cancelled() {
        return Err(ByteFailure::Cancelled);
    }
    if left.len() != right.len() {
        return Ok(BytesVerdict::Different);
    }
    let mut pos = 0usize;
    while pos < left.len() {
        if cancel.is_cancelled() {
            return Err(ByteFailure::Cancelled);
        }
        let end = pos.saturating_add(CHECK_CHUNK).min(left.len());
        let (Some(a), Some(b)) = (left.get(pos..end), right.get(pos..end)) else {
            return Ok(BytesVerdict::Different);
        };
        if a != b {
            return Ok(BytesVerdict::Different);
        }
        pos = end;
    }
    Ok(BytesVerdict::Same)
}

/// Compute exact verdict and located difference ranges.
///
/// The exact verdict is established first by [`verify_exact_cancellable`].
/// Equal inputs produce an empty change list. Differing inputs are aligned
/// with [`ca_diff::diff_bytes_cancellable`] under
/// [`ca_diff::ByteAlignment::Complete`]; every non-`Same` hunk becomes one
/// [`Change`] whose left and right spans are zero-based half-open ranges into
/// the original inputs. Applying the returned changes in order to `left`
/// reproduces `right` exactly.
///
/// # Errors
///
/// Returns [`ByteFailure::Cancelled`] when `cancel` is raised before the
/// verdict or the alignment finishes.
pub fn compare_bytes(
    left: &[u8],
    right: &[u8],
    cancel: &dyn Cancel,
) -> Result<ByteComparison, ByteFailure> {
    if cancel.is_cancelled() {
        return Err(ByteFailure::Cancelled);
    }
    let verdict = verify_exact_cancellable(left, right, cancel)?;
    if verdict == BytesVerdict::Same {
        return Ok(ByteComparison {
            verdict,
            changes: Vec::new(),
            total_changes: 0,
        });
    }

    // Different: trim the common prefix and suffix first, then align only the
    // differing middle. This keeps insertions or shifts in front of large
    // identical tails (including periodic content) localized instead of
    // letting chunk-level alignment lose the shared tail.
    let limit = left.len().min(right.len());
    let mut prefix = 0usize;
    while prefix < limit && left[prefix] == right[prefix] {
        if prefix & 0xFFFF == 0 && cancel.is_cancelled() {
            return Err(ByteFailure::Cancelled);
        }
        prefix += 1;
    }
    let remaining = limit - prefix;
    let mut suffix = 0usize;
    while suffix < remaining && left[left.len() - 1 - suffix] == right[right.len() - 1 - suffix] {
        if suffix & 0xFFFF == 0 && cancel.is_cancelled() {
            return Err(ByteFailure::Cancelled);
        }
        suffix += 1;
    }
    let left_mid = left.get(prefix..left.len() - suffix).unwrap_or_default();
    let right_mid = right.get(prefix..right.len() - suffix).unwrap_or_default();
    let offset = u64::try_from(prefix).unwrap_or(u64::MAX);

    // The byte engine only ever reports `DiffError::Cancelled`; the `Regex`
    // and `Malformed` variants originate from other engines in the upstream
    // crate and are unreachable here. They are still mapped to cancellation
    // so an unexpected upstream error never yields a partial change list.
    let hunks = if left_mid.is_empty() && right_mid.is_empty() {
        Vec::new()
    } else {
        match ca_diff::diff_bytes_cancellable(
            left_mid,
            right_mid,
            ca_diff::ByteAlignment::Complete,
            cancel,
        ) {
            Ok(hunks) => hunks,
            Err(ca_diff::DiffError::Cancelled) => return Err(ByteFailure::Cancelled),
            Err(_) => return Err(ByteFailure::Cancelled),
        }
    };

    let mut changes = Vec::new();
    for hunk in hunks {
        if hunk.kind == ca_diff::HunkKind::Same {
            continue;
        }
        let left_span = ByteSpan::new(
            hunk.left.start.saturating_add(offset),
            hunk.left.end.saturating_add(offset),
        );
        let right_span = ByteSpan::new(
            hunk.right.start.saturating_add(offset),
            hunk.right.end.saturating_add(offset),
        );
        let left_loc = non_empty_location(left_span);
        let right_loc = non_empty_location(right_span);
        let kind = match (left_loc.is_some(), right_loc.is_some()) {
            (true, true) => ChangeKind::Changed,
            (true, false) => ChangeKind::LeftOnly,
            (false, true) => ChangeKind::RightOnly,
            // An empty hunk on both sides carries no change; skip defensively.
            (false, false) => continue,
        };
        changes.push(Change::plain(kind, Importance::Major, left_loc, right_loc));
    }
    let total_changes = u64::try_from(changes.len()).unwrap_or(u64::MAX);
    Ok(ByteComparison {
        verdict,
        changes,
        total_changes,
    })
}

/// Wrap a span in a [`Location`] unless it is empty.
fn non_empty_location(span: ByteSpan) -> Option<Location> {
    if span.is_empty() {
        None
    } else {
        Some(Location {
            span,
            line: None,
            normalized: None,
        })
    }
}
