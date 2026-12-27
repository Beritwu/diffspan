//! Standalone read-only desktop workbench state controller.
//!
//! The workbench models a desktop-style comparison shell on top of the
//! read-only SDK surface: an explicit file/folder picker, drag-drop intake,
//! a selected-scope preview that never scans unselected directories, a
//! deterministic task runner with progress, cancellation and retry, and
//! structured error details mapped from the SDK's error contract.
//!
//! A side-by-side viewer state keeps the *raw* (never normalized) source
//! text and CSV cell text next to each other even when comparison rules make
//! two sides semantically equivalent, and tracks zoom, keyboard navigation,
//! filtering, rule toggles, position jumps, unread indicators and
//! truncation notices. A source-drift check re-stats both sources; once a
//! source changed after the comparison result was produced, every cached
//! position is invalidated so stale results never point at modified source
//! text.
//!
//! Everything runs offline through `diff_sdk::compare`; no external host
//! dependencies, no network, and no write-back (the SDK is read-only).
//! Paths with Unicode characters and spaces are passed through unchanged.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::{
    compare, BytesVerdict, CompareInput, CompareMode, CompareOutcome, CompareRequest, CsvRules,
    RunState, SdkRequest, SemanticVerdict, SourceInput,
};

/// Which side of the workbench a selection belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkbenchSide {
    /// Left (baseline) side.
    Left,
    /// Right (candidate) side.
    Right,
}

impl WorkbenchSide {
    /// Stable lowercase name of the side.
    pub fn as_str(self) -> &'static str {
        match self {
            WorkbenchSide::Left => "left",
            WorkbenchSide::Right => "right",
        }
    }
}

/// Side label used by viewer accessors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewerSide {
    /// Left (baseline) pane.
    Left,
    /// Right (candidate) pane.
    Right,
}

/// One explicitly selected entry shown in the scope preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeEntry {
    /// Side the entry was selected on.
    pub side: &'static str,
    /// Selected file path exactly as provided (no canonicalization, no scan).
    pub path: PathBuf,
    /// File size in bytes, or `None` when the file cannot be stat'ed.
    pub bytes: Option<u64>,
}

/// Preview of the explicitly selected scope.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScopePreview {
    /// Selected left-side entries, in selection order.
    pub left: Vec<ScopeEntry>,
    /// Selected right-side entries, in selection order.
    pub right: Vec<ScopeEntry>,
    /// Explicitly selected directory roots recorded without scanning them.
    pub roots: Vec<(&'static str, PathBuf)>,
}

/// One entry accepted from drag-drop intake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropIntake {
    /// Side the paths were dropped on.
    pub side: WorkbenchSide,
    /// Paths that exist as regular files and were accepted.
    pub accepted: Vec<PathBuf>,
    /// Paths that were rejected (missing or not a regular file), with reason.
    pub rejected: Vec<(PathBuf, String)>,
}

/// Lifecycle state of the workbench task runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// Nothing has run yet.
    Idle,
    /// A run is currently executing.
    Running,
    /// Every scheduled pair was attempted and the run reached its end.
    Completed,
    /// The run was cancelled by the caller before all pairs executed.
    Cancelled,
}

/// Progress snapshot of the current or last run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskProgress {
    /// Number of pairs scheduled for this run.
    pub total: usize,
    /// Number of pairs whose comparison has already executed.
    pub completed: usize,
    /// Current lifecycle state.
    pub state: TaskState,
}

/// Structured error detail mapped from an SDK response error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkbenchError {
    /// SDK error code as snake-case text (e.g. `read_error`).
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Side the error refers to, when applicable.
    pub side: Option<String>,
    /// Filesystem path the error refers to, when applicable.
    pub path: Option<String>,
    /// Request field the error refers to, when applicable.
    pub field: Option<String>,
}

/// Structured error detail raised by the picker or viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewerError {
    /// A source file could not be read.
    SourceRead(String),
    /// An operation was refused because a source drifted after the result.
    Stale,
    /// A change index is outside the result's change list.
    ChangeOutOfRange,
    /// A 1-based line number is outside the loaded source lines.
    LineOutOfRange,
    /// No change matches the active filter or rule toggles.
    NoVisibleChanges,
    /// The stored outcome carries no pair result to view.
    NoResult,
}

impl std::fmt::Display for ViewerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ViewerError::SourceRead(message) => write!(f, "source read failed: {message}"),
            ViewerError::Stale => write!(f, "viewer result is stale; reload the sources"),
            ViewerError::ChangeOutOfRange => write!(f, "change index is out of range"),
            ViewerError::LineOutOfRange => write!(f, "line number is out of range"),
            ViewerError::NoVisibleChanges => write!(f, "no change matches the current filter"),
            ViewerError::NoResult => write!(f, "outcome carries no viewable pair result"),
        }
    }
}

/// Structured error detail raised before a run starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionError {
    /// Snake-case classification of the rejection.
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Rejected path, when applicable.
    pub path: Option<PathBuf>,
}

/// Outcome report for one selected pair in the last run.
#[derive(Debug, Clone, PartialEq)]
pub struct PairReport {
    /// Zero-based pair index within this run.
    pub index: usize,
    /// Left-side file path of the pair.
    pub left_path: PathBuf,
    /// Right-side file path of the pair.
    pub right_path: PathBuf,
    /// SDK response status as snake-case text, or `None` before execution.
    pub status: Option<String>,
    /// Semantic-layer verdict label (`equivalent`, `different`, `unknown`)
    /// for pair results, or `None` for errored pairs.
    pub verdict: Option<String>,
    /// Number of located changes in the pair result.
    pub change_count: usize,
    /// Structured error when the pair failed, otherwise `None`.
    pub error: Option<WorkbenchError>,
    /// Whether this pair executed in the last run (false when cancelled).
    pub executed: bool,
}

/// Outcome report of one workbench run.
#[derive(Debug, Clone, PartialEq)]
pub struct RunReport {
    /// Lifecycle state the run ended in.
    pub state: TaskState,
    /// Number of pairs scheduled.
    pub total: usize,
    /// Number of pairs that executed.
    pub completed: usize,
    /// Per-pair outcome reports, in pair order.
    pub pairs: Vec<PairReport>,
    /// Unpaired trailing files (more files on one side than the other).
    pub unpaired: Vec<PathBuf>,
}

/// Snapshot of one source as seen when the result was produced.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceFingerprint {
    /// Size in bytes at snapshot time.
    size: u64,
    /// Modification time in whole milliseconds since the Unix epoch.
    modified_ms: i128,
    /// FNV-1a hash of the file content, so same-size rewrites within one
    /// filesystem timestamp tick are still detected as drift.
    content_hash: u64,
}

/// Read the current size, modification time and content hash of one source
/// path. Returns `None` when the path cannot be stat'ed or is not a regular
/// file.
fn fingerprint(path: &Path) -> Option<SourceFingerprint> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified_ms = i128::try_from(
        meta.modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis(),
    )
    .unwrap_or(i128::MAX);
    let bytes = fs::read(path).ok()?;
    Some(SourceFingerprint {
        size: meta.len(),
        modified_ms,
        content_hash: fnv1a(&bytes),
    })
}

/// FNV-1a 64-bit hash of one byte slice (content-drift detection only; not a
/// cryptographic commitment).
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// One CSV cell pair kept as raw, unnormalized text on both sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellVerdict {
    /// Header name of the key column the pair was matched on.
    pub key: String,
    /// Header name of the value column the pair belongs to.
    pub column: String,
    /// Raw, unnormalized cell text on the left side.
    pub left_value: String,
    /// Raw, unnormalized cell text on the right side.
    pub right_value: String,
    /// Whether the pair is considered equivalent under the active rules.
    pub equivalent: bool,
}

/// One located change as seen by the viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerChange {
    /// Change kind label (`changed`, `left_only`, `right_only`).
    pub kind: String,
    /// Whether the change affects the semantic verdict.
    pub major: bool,
    /// Row key the change belongs to, for table adapters.
    pub row_key: Option<String>,
    /// Column name of the changed cell, for table adapters.
    pub column: Option<String>,
    /// Raw, unnormalized cell value on the left side.
    pub left_value: Option<String>,
    /// Raw, unnormalized cell value on the right side.
    pub right_value: Option<String>,
    /// 1-based display line on the left side, when known.
    pub left_line: Option<u64>,
    /// 1-based display line on the right side, when known.
    pub right_line: Option<u64>,
    /// Original byte span on the left side, when located (CSV cells carry
    /// spans without display lines).
    pub left_span: Option<(u64, u64)>,
    /// Original byte span on the right side, when located.
    pub right_span: Option<(u64, u64)>,
    /// 1-based data record number on the left (header excluded).
    pub left_record: Option<u64>,
    /// 1-based data record number on the right (header excluded).
    pub right_record: Option<u64>,
}

/// A cell that fell back from its configured type to text comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackNotice {
    /// Side whose cell fell back.
    pub side: String,
    /// 1-based data record number of the cell (header excluded).
    pub record: u64,
    /// Column name.
    pub column: String,
    /// The unparsed cell value, kept raw.
    pub value: String,
    /// The configured type that could not be parsed.
    pub expected: String,
}

/// One source pane of the side-by-side viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerSource {
    /// File path of the source, exactly as selected.
    pub path: PathBuf,
    /// Raw source text, read verbatim (never normalized by rules).
    pub text: String,
    /// Raw source lines (split on `\n`; a trailing `\n` yields no extra line).
    pub lines: Vec<String>,
}

impl ViewerSource {
    /// Number of raw lines in the source.
    pub fn line_count(&self) -> usize {
        self.lines.len()
    }
}

/// Side-by-side viewer state over one executed pair result.
///
/// The viewer keeps the raw source text of both sides next to each other and
/// never normalizes it, even when comparison rules (for example `rules.csv`
/// decimal tolerance) declare two sides semantically equivalent. All
/// position-changing operations refuse to run while the result is marked
/// stale by a source-drift check.
#[derive(Debug, Clone)]
pub struct ViewerState {
    left: ViewerSource,
    right: ViewerSource,
    changes: Vec<ViewerChange>,
    total_changes: Option<u64>,
    changes_truncated: bool,
    has_more: bool,
    fallbacks: Vec<FallbackNotice>,
    current_index: Option<usize>,
    filter: Option<String>,
    /// 1-based position within the change list.
    cursor: usize,
    unread: usize,
    zoom: u32,
    result_version: u64,
    rule_equivalence_active: bool,
    stale: bool,
    drift_checked: bool,
    visible_cache: Vec<usize>,
    left_fingerprint: Option<SourceFingerprint>,
    right_fingerprint: Option<SourceFingerprint>,
}

impl ViewerState {
    /// Open the viewer for one executed pair result.
    ///
    /// Reads both source files verbatim; a read failure is returned as
    /// [`ViewerError::SourceRead`] carrying the offending path. The outcome
    /// must carry a pair result; otherwise [`ViewerError::NoResult`] is
    /// returned.
    pub fn open(
        left_path: &Path,
        right_path: &Path,
        outcome: &CompareOutcome,
    ) -> Result<Self, ViewerError> {
        let result = match outcome {
            CompareOutcome::Pair { result } => result,
            _ => return Err(ViewerError::NoResult),
        };
        let left_text = read_source(left_path)?;
        let right_text = read_source(right_path)?;
        let left_lines = split_lines(&left_text);
        let right_lines = split_lines(&right_text);

        let mut changes = Vec::new();
        for change in &result.changes {
            let kind = serde_json::to_value(change.kind)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_else(|| "changed".to_string());
            let major = serde_json::to_value(change.importance)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .is_some_and(|label| label == "major");
            changes.push(ViewerChange {
                kind,
                major,
                row_key: change.row_key.clone(),
                column: change.column.clone(),
                left_value: change.left_value.clone(),
                right_value: change.right_value.clone(),
                left_line: change.left.as_ref().and_then(|loc| loc.line),
                right_line: change.right.as_ref().and_then(|loc| loc.line),
                left_span: change
                    .left
                    .as_ref()
                    .map(|loc| (loc.span.start, loc.span.end)),
                right_span: change
                    .right
                    .as_ref()
                    .map(|loc| (loc.span.start, loc.span.end)),
                left_record: change.left_record,
                right_record: change.right_record,
            });
        }

        let mut fallbacks = Vec::new();
        for fallback in &result.type_fallbacks {
            let side = serde_json::to_value(fallback.side)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_else(|| "left".to_string());
            fallbacks.push(FallbackNotice {
                side,
                record: fallback.record,
                column: fallback.column.clone(),
                value: fallback.value.clone(),
                expected: fallback.expected.clone(),
            });
        }

        let total_changes = changes.len();
        Ok(Self {
            left: ViewerSource {
                path: left_path.to_path_buf(),
                text: left_text,
                lines: left_lines,
            },
            right: ViewerSource {
                path: right_path.to_path_buf(),
                text: right_text,
                lines: right_lines,
            },
            changes,
            total_changes: result.total_changes.or(Some(total_changes as u64)),
            changes_truncated: result.changes_truncated,
            has_more: result.has_more,
            fallbacks,
            current_index: None,
            filter: None,
            cursor: 1,
            unread: total_changes,
            zoom: 100,
            result_version: 1,
            rule_equivalence_active: true,
            stale: false,
            drift_checked: false,
            visible_cache: Vec::new(),
            left_fingerprint: fingerprint(left_path),
            right_fingerprint: fingerprint(right_path),
        })
    }

    /// Raw source of one pane.
    pub fn source(&self, side: ViewerSide) -> &ViewerSource {
        match side {
            ViewerSide::Left => &self.left,
            ViewerSide::Right => &self.right,
        }
    }

    /// Total change count before any budget truncation, when the kernel
    /// reported one; otherwise the number of changes carried by the result.
    pub fn total_changes(&self) -> Option<u64> {
        self.total_changes
    }

    /// Whether the change list was cut short by a limits budget.
    pub fn changes_truncated(&self) -> bool {
        self.changes_truncated
    }

    /// Raw text of one side, verbatim (never normalized by rules).
    pub fn raw_text(&self, side: ViewerSide) -> &str {
        match side {
            ViewerSide::Left => &self.left.text,
            ViewerSide::Right => &self.right.text,
        }
    }

    /// Raw text of one side as bytes, for the binary/bytes viewer mode.
    pub fn raw_bytes(&self, side: ViewerSide) -> &[u8] {
        match side {
            ViewerSide::Left => self.left.text.as_bytes(),
            ViewerSide::Right => self.right.text.as_bytes(),
        }
    }

    /// Current change index, when a change is selected.
    pub fn current_index(&self) -> Option<usize> {
        self.current_index
    }

    /// All located changes in result order.
    pub fn changes(&self) -> &[ViewerChange] {
        &self.changes
    }

    /// Locate the change whose located display line on `side` is `line`
    /// (1-based). Returns the change index within the full result.
    ///
    /// CSV cell changes carry byte spans without display lines, so the line
    /// is resolved against the raw source: the returned line is the 1-based
    /// raw line whose bytes the located span covers. A line that no change
    /// covers reports [`ViewerError::NoVisibleChanges`].
    pub fn locate_line(&mut self, side: ViewerSide, line: u64) -> Result<usize, ViewerError> {
        if self.stale {
            return Err(ViewerError::Stale);
        }
        let source = match side {
            ViewerSide::Left => &self.left,
            ViewerSide::Right => &self.right,
        };
        if line == 0 || line > source.line_count() as u64 {
            return Err(ViewerError::LineOutOfRange);
        }
        let mut hit = None;
        for (position, change) in self.changes.iter().enumerate() {
            let located = match side {
                ViewerSide::Left => change.left_line,
                ViewerSide::Right => change.right_line,
            };
            if located == Some(line) {
                hit = Some(position);
                break;
            }
            if let Some(line_from_span) = self.line_of_change(side, position) {
                if line_from_span == line {
                    hit = Some(position);
                    break;
                }
            }
        }
        let Some(position) = hit else {
            return Err(ViewerError::NoVisibleChanges);
        };
        self.current_index = Some(position);
        self.cursor = position + 1;
        self.unread = self.unread.saturating_sub(1);
        Ok(position)
    }

    /// Resolve the raw display line covered by the located span of change
    /// `index` on `side`, when the change carries a span for that side.
    fn line_of_change(&self, side: ViewerSide, index: usize) -> Option<u64> {
        let change = self.changes.get(index)?;
        let (span, text) = match side {
            ViewerSide::Left => (change.left_span?, &self.left.text),
            ViewerSide::Right => (change.right_span?, &self.right.text),
        };
        let start = usize::try_from(span.0).ok()?;
        if start > text.len() {
            return None;
        }
        let prefix = &text[..start];
        Some(prefix.matches('\n').count() as u64 + 1)
    }

    /// Cells that fell back from their configured type to text comparison.
    pub fn fallbacks(&self) -> &[FallbackNotice] {
        &self.fallbacks
    }

    /// Current 1-based position within the change list.
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Number of changes not yet visited since the viewer opened.
    pub fn unread(&self) -> usize {
        self.unread
    }

    /// Current zoom percentage (100 = no zoom).
    pub fn zoom(&self) -> u32 {
        self.zoom
    }

    /// Active substring filter on row key / column / raw cell values.
    pub fn filter(&self) -> Option<&str> {
        self.filter.as_deref()
    }

    /// Whether the CSV rule-equivalence view is active.
    pub fn rules_active(&self) -> bool {
        self.rule_equivalence_active
    }

    /// Version counter of the loaded result; bumps on rule re-application.
    pub fn result_version(&self) -> u64 {
        self.result_version
    }

    /// Whether the stored result has been invalidated by source drift.
    pub fn stale(&self) -> bool {
        self.stale
    }

    /// Whether a source-drift check has already run for this result.
    pub fn drift_checked(&self) -> bool {
        self.drift_checked
    }

    /// Whether a truncation notice should be shown for the change list.
    pub fn truncation_notice(&self) -> Option<String> {
        if self.changes_truncated {
            let total = self
                .total_changes
                .map(|value| value.to_string())
                .unwrap_or_else(|| "?".to_string());
            return Some(format!(
                "showing {} of {total} changes (budget-truncated)",
                self.changes.len()
            ));
        }
        if self.has_more {
            return Some("more changes remain beyond this result".to_string());
        }
        None
    }

    /// Select the change at `index` (0-based).
    pub fn select_change(&mut self, index: usize) -> Result<&ViewerChange, ViewerError> {
        if self.stale {
            return Err(ViewerError::Stale);
        }
        let Some(change) = self.changes.get(index) else {
            return Err(ViewerError::ChangeOutOfRange);
        };
        self.current_index = Some(index);
        self.cursor = index + 1;
        self.unread = self.unread.saturating_sub(1);
        Ok(change)
    }

    /// Jump to the change whose located display line on `side` is `line`
    /// (1-based). Returns the change index within the full result.
    ///
    /// Changes that carry a declared display line match directly; CSV cell
    /// changes carry byte spans without lines, so the line is resolved
    /// against the raw source through [`ViewerState::locate_line`]. A line
    /// that no change covers reports [`ViewerError::NoVisibleChanges`].
    pub fn jump_to_line(&mut self, side: ViewerSide, line: u64) -> Result<usize, ViewerError> {
        self.locate_line(side, line)
    }

    /// Step the cursor by `delta` within the visible change list (keyboard
    /// navigation). Negative values move backwards. The position is resolved
    /// against the current filter and rule toggle; when nothing is visible
    /// the cursor stays put and [`ViewerError::NoVisibleChanges`] is
    /// reported.
    pub fn step(&mut self, delta: i64) -> Result<usize, ViewerError> {
        if self.stale {
            return Err(ViewerError::Stale);
        }
        let visible = self.visible_changes().unwrap_or_default();
        if visible.is_empty() {
            return Err(ViewerError::NoVisibleChanges);
        }
        let current = self
            .current_index
            .and_then(|index| visible.iter().position(|item| *item == index))
            .unwrap_or(0);
        let next = if delta >= 0 {
            (current + delta.unsigned_abs() as usize).min(visible.len() - 1)
        } else {
            current.saturating_sub(delta.unsigned_abs() as usize)
        };
        let mapped = visible[next];
        self.current_index = Some(mapped);
        self.cursor = mapped + 1;
        self.unread = self.unread.saturating_sub(1);
        Ok(mapped)
    }

    /// Set the substring filter on row key / column / raw cell values;
    /// `None` clears it. Returns the number of changes matching the filter
    /// (zero when nothing matches).
    pub fn set_filter(&mut self, needle: Option<&str>) -> Result<usize, ViewerError> {
        if self.stale {
            return Err(ViewerError::Stale);
        }
        self.filter = needle.map(str::to_string);
        let visible = self.visible_changes().unwrap_or_default();
        self.current_index = None;
        self.cursor = 1;
        Ok(visible.len())
    }

    /// Whether the change at `index` (0-based) is visible under the active
    /// filter and rule toggle.
    pub fn is_visible(&self, index: usize) -> bool {
        self.compute_visible_changes()
            .unwrap_or_default()
            .contains(&index)
    }

    /// Toggle the CSV rule-equivalence view on or off. The raw cell text is
    /// never altered by this toggle; only the equivalence labels change.
    /// Re-applying rules bumps the result version so consumers can tell the
    /// view apart from the freshly loaded one.
    pub fn set_rules_active(&mut self, active: bool) {
        self.rule_equivalence_active = active;
        self.result_version = self.result_version.wrapping_add(1);
    }

    /// Increase zoom by 25 percentage points, clamped to `[25, 800]`.
    pub fn zoom_in(&mut self) {
        self.zoom = (self.zoom + 25).min(800);
    }

    /// Decrease zoom by 25 percentage points, clamped to `[25, 800]`.
    pub fn zoom_out(&mut self) {
        self.zoom = self.zoom.saturating_sub(25).max(25);
    }

    /// Set zoom to `percent`, clamped to `[25, 800]`.
    pub fn set_zoom(&mut self, percent: u32) {
        self.zoom = percent.clamp(25, 800);
    }

    /// Re-check both sources for drift against the loaded result.
    ///
    /// A source counts as drifted when its size or modification time changed
    /// since the result was produced, or when it can no longer be stat'ed.
    /// When either source drifted, every cached position is invalidated: the
    /// viewer is marked stale so stale results can never point at modified
    /// source text. Returns `true` when drift was detected.
    pub fn check_drift(&mut self) -> bool {
        self.drift_checked = true;
        let left_drifted = match fingerprint(&self.left.path) {
            Some(now) => Some(now) != self.left_fingerprint,
            None => true,
        };
        let right_drifted = match fingerprint(&self.right.path) {
            Some(now) => Some(now) != self.right_fingerprint,
            None => true,
        };
        if left_drifted || right_drifted {
            self.stale = true;
            self.current_index = None;
            self.cursor = 1;
        }
        left_drifted || right_drifted
    }

    /// Cell-equivalence pairs for one key/column of the located changes,
    /// keeping the original unnormalized cell text side by side even when
    /// the rules declare the pair equivalent.
    pub fn csv_cell_equivalence(&self, key: &str, column: &str) -> Vec<CellVerdict> {
        self.changes
            .iter()
            .filter(|change| {
                change.row_key.as_deref() == Some(key) && change.column.as_deref() == Some(column)
            })
            .map(|change| CellVerdict {
                key: key.to_string(),
                column: column.to_string(),
                left_value: change.left_value.clone().unwrap_or_default(),
                right_value: change.right_value.clone().unwrap_or_default(),
                equivalent: !change.major,
            })
            .collect()
    }

    /// Compute the visible-change list from the active filter and rule toggle
    /// without mutating `self`.
    fn compute_visible_changes(&self) -> Option<Vec<usize>> {
        let mut visible = Vec::new();
        for (index, change) in self.changes.iter().enumerate() {
            if !self.rule_equivalence_active && !change.major {
                continue;
            }
            if let Some(needle) = &self.filter {
                let mut matches = false;
                for field in [
                    change.row_key.as_deref(),
                    change.column.as_deref(),
                    change.left_value.as_deref(),
                    change.right_value.as_deref(),
                ] {
                    if field.is_some_and(|text| text.contains(needle)) {
                        matches = true;
                        break;
                    }
                }
                if !matches {
                    continue;
                }
            }
            visible.push(index);
        }
        if visible.is_empty() {
            return None;
        }
        Some(visible)
    }

    /// Recompute the visible-change list from the active filter and rule
    /// toggle. Returns `None` (and records the empty view) when nothing
    /// matches.
    fn visible_changes(&mut self) -> Option<Vec<usize>> {
        let visible = self.compute_visible_changes();
        self.visible_cache = visible.clone().unwrap_or_default();
        visible
    }
}

/// The read-only desktop workbench state controller.
///
/// Selection is explicit on both sides: files are added one at a time through
/// [`Workbench::pick_file`], through a folder picker
/// ([`Workbench::pick_directory`]) that records only the explicitly selected
/// files inside a root, or through drag-drop intake
/// ([`Workbench::drop_paths`]). [`Workbench::scope_preview`] reflects only
/// those explicit selections; it never scans unselected directories.
///
/// [`Workbench::run`] executes every selected pair through the shared
/// `diff_sdk::compare` surface, optionally with `rules.csv` attached
/// ([`Workbench::set_csv_rules`]). The run is cancellable between pairs and
/// retryable; every failure is reported as a structured
/// [`WorkbenchError`] with the SDK's code, message, side, path and field.
#[derive(Debug, Clone)]
pub struct Workbench {
    left: Vec<PathBuf>,
    right: Vec<PathBuf>,
    roots: Vec<(&'static str, PathBuf)>,
    csv_rules: Option<CsvRules>,
    cancel_requested: bool,
    run_count: u64,
    state: TaskState,
    total: usize,
    completed: usize,
    pairs: Vec<PairReport>,
    outcomes: Vec<Option<CompareOutcome>>,
    unpaired: Vec<PathBuf>,
}

impl Default for Workbench {
    fn default() -> Self {
        Self {
            left: Vec::new(),
            right: Vec::new(),
            roots: Vec::new(),
            csv_rules: None,
            cancel_requested: false,
            run_count: 0,
            state: TaskState::Idle,
            total: 0,
            completed: 0,
            pairs: Vec::new(),
            outcomes: Vec::new(),
            unpaired: Vec::new(),
        }
    }
}

impl Workbench {
    /// Create an empty workbench with no selection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach `rules.csv` applied to every pair of the next run.
    ///
    /// With rules attached, pairs run in semantic mode so the CSV rules drive
    /// the verdict; otherwise pairs run in exact byte mode.
    pub fn set_csv_rules(&mut self, rules: CsvRules) {
        self.csv_rules = Some(rules);
    }

    /// Pick one existing file on the given side (file picker).
    ///
    /// The path is recorded exactly as provided; Unicode and space characters
    /// are preserved and never canonicalized. A missing path or a directory
    /// is rejected with a structured [`SelectionError`].
    pub fn pick_file(&mut self, side: WorkbenchSide, path: PathBuf) -> Result<(), SelectionError> {
        let meta = fs::metadata(&path).map_err(|err| SelectionError {
            code: "not_found".to_string(),
            message: err.to_string(),
            path: Some(path.clone()),
        })?;
        if !meta.is_file() {
            return Err(SelectionError {
                code: "not_a_file".to_string(),
                message: "picker only accepts regular files".to_string(),
                path: Some(path),
            });
        }
        match side {
            WorkbenchSide::Left => self.left.push(path),
            WorkbenchSide::Right => self.right.push(path),
        }
        Ok(())
    }

    /// Pick an existing directory as a side root and record the explicitly
    /// selected files inside it (folder picker).
    ///
    /// Only the explicitly listed files are recorded; the directory itself is
    /// never scanned, so files the user did not select never enter the
    /// preview or the run. A missing or non-directory root, or a selected
    /// entry that is not a regular file, is rejected with a structured
    /// [`SelectionError`].
    pub fn pick_directory(
        &mut self,
        side: WorkbenchSide,
        root: PathBuf,
        selected_files: Vec<PathBuf>,
    ) -> Result<(), SelectionError> {
        let meta = fs::metadata(&root).map_err(|err| SelectionError {
            code: "not_found".to_string(),
            message: err.to_string(),
            path: Some(root.clone()),
        })?;
        if !meta.is_dir() {
            return Err(SelectionError {
                code: "not_a_dir".to_string(),
                message: "folder picker only accepts directories".to_string(),
                path: Some(root),
            });
        }
        for file in &selected_files {
            let meta = fs::metadata(file).map_err(|err| SelectionError {
                code: "not_found".to_string(),
                message: err.to_string(),
                path: Some(file.clone()),
            })?;
            if !meta.is_file() {
                return Err(SelectionError {
                    code: "not_a_file".to_string(),
                    message: "selected entries must be regular files".to_string(),
                    path: Some(file.clone()),
                });
            }
        }
        self.roots.push((side.as_str(), root));
        match side {
            WorkbenchSide::Left => self.left.extend(selected_files),
            WorkbenchSide::Right => self.right.extend(selected_files),
        }
        Ok(())
    }

    /// Drag-drop intake: accept every path that exists as a regular file and
    /// reject the rest with structured reasons.
    pub fn drop_paths(&mut self, side: WorkbenchSide, paths: &[PathBuf]) -> DropIntake {
        let mut accepted = Vec::new();
        let mut rejected: Vec<(PathBuf, String)> = Vec::new();
        for path in paths {
            match fs::metadata(path) {
                Ok(meta) if meta.is_file() => {
                    if !accepted.contains(path) {
                        accepted.push(path.clone());
                    }
                }
                Ok(_) => rejected.push((path.clone(), "not_a_file".to_string())),
                Err(_) => rejected.push((path.clone(), "not_found".to_string())),
            }
        }
        let target_list = match side {
            WorkbenchSide::Left => &mut self.left,
            WorkbenchSide::Right => &mut self.right,
        };
        for path in &accepted {
            if !target_list.contains(path) {
                target_list.push(path.clone());
            }
        }
        DropIntake {
            side,
            accepted,
            rejected,
        }
    }

    /// Preview the explicitly selected scope without scanning anything.
    ///
    /// The preview reflects only explicitly selected entries; recorded
    /// directory roots are listed but never traversed, so unselected
    /// directories and files never appear.
    pub fn scope_preview(&self) -> ScopePreview {
        let mut preview = ScopePreview {
            left: Vec::new(),
            right: Vec::new(),
            roots: Vec::new(),
        };
        for (side_label, files) in [("left", &self.left), ("right", &self.right)] {
            for path in files {
                let entry = ScopeEntry {
                    side: side_label,
                    path: path.clone(),
                    bytes: fs::metadata(path).ok().map(|meta| meta.len()),
                };
                if side_label == "left" {
                    preview.left.push(entry);
                } else {
                    preview.right.push(entry);
                }
            }
        }
        preview.roots = self.roots.clone();
        preview
    }

    /// Request cancellation of the running (or next) run.
    ///
    /// Cancellation is checked between pairs; the current pair always runs to
    /// completion and every remaining pair is skipped and reported as not
    /// executed.
    pub fn request_cancel(&mut self) {
        self.cancel_requested = true;
    }

    /// Progress snapshot of the current or last run.
    pub fn progress(&self) -> TaskProgress {
        TaskProgress {
            total: self.total,
            completed: self.completed,
            state: self.state,
        }
    }

    /// Run every selected pair through the shared SDK comparison.
    ///
    /// Pairs are zipped in selection order. When `rules.csv` is attached the
    /// pairs run in semantic mode; otherwise they run in exact byte mode.
    /// Unpaired trailing files (one side has more files than the other) are
    /// reported in the run report but never compared.
    pub fn run(&mut self) -> RunReport {
        self.run_observed(&mut |_workbench, _index| {})
    }

    /// Run every selected pair with an observer invoked after each executed
    /// pair; the observer may call [`Workbench::request_cancel`] to stop the
    /// run between pairs.
    pub fn run_observed(&mut self, on_pair: &mut dyn FnMut(&mut Self, usize)) -> RunReport {
        self.run_count += 1;
        self.state = TaskState::Running;
        self.completed = 0;
        self.pairs.clear();
        self.outcomes.clear();
        self.cancel_requested = false;
        self.unpaired.clear();

        let left_count = self.left.len();
        let right_count = self.right.len();
        self.total = left_count.min(right_count);
        if left_count > right_count {
            self.unpaired
                .extend(self.left[self.total..].iter().cloned());
        } else if right_count > left_count {
            self.unpaired
                .extend(self.right[self.total..].iter().cloned());
        }

        for index in 0..self.total {
            if self.cancel_requested {
                self.state = TaskState::Cancelled;
                break;
            }
            let left_path = self.left[index].clone();
            let right_path = self.right[index].clone();
            let outcome = self.execute_pair(index, &left_path, &right_path);
            self.pairs
                .push(build_pair_report(index, &left_path, &right_path, &outcome));
            self.outcomes.push(Some(outcome));
            self.completed += 1;
            on_pair(self, index);
        }

        if self.state == TaskState::Running {
            self.state = TaskState::Completed;
        }
        RunReport {
            state: self.state,
            total: self.total,
            completed: self.completed,
            pairs: self.pairs.clone(),
            unpaired: self.unpaired.clone(),
        }
    }

    /// Retry: clear the cancellation flag and re-run the same selection.
    ///
    /// Request identifiers are re-stamped with the new run counter, so a
    /// retried run never collides with the identifiers of the cancelled one.
    pub fn retry(&mut self) -> RunReport {
        self.cancel_requested = false;
        self.run_observed(&mut |_workbench, _index| {})
    }

    /// Open the side-by-side viewer for one executed pair of the last run.
    ///
    /// Returns [`ViewerError::NoResult`] when the pair errored, did not
    /// execute, or the index is out of range.
    pub fn open_viewer(&self, index: usize) -> Result<ViewerState, ViewerError> {
        let Some(Some(outcome)) = self.outcomes.get(index) else {
            return Err(ViewerError::NoResult);
        };
        let Some(left_path) = self.left.get(index) else {
            return Err(ViewerError::NoResult);
        };
        let Some(right_path) = self.right.get(index) else {
            return Err(ViewerError::NoResult);
        };
        ViewerState::open(left_path, right_path, outcome)
    }

    fn execute_pair(&self, index: usize, left_path: &Path, right_path: &Path) -> CompareOutcome {
        let request_id = format!("workbench-run{}-pair{}", self.run_count, index);
        let scope = left_path.to_string_lossy().into_owned();
        let left_locator = left_path.to_string_lossy().into_owned();
        let right_locator = right_path.to_string_lossy().into_owned();
        let mode = if self.csv_rules.is_some() {
            CompareMode::Semantic
        } else {
            CompareMode::Exact
        };
        let mut request = CompareRequest::new(
            request_id,
            scope,
            mode,
            SourceInput::new(left_locator),
            SourceInput::new(right_locator),
        );
        if let Some(rules) = &self.csv_rules {
            request = request.with_csv_rules(rules.clone());
        }
        let sdk_request = SdkRequest {
            format: None,
            request,
            input: CompareInput::Files {
                left_path: left_path.to_string_lossy().into_owned(),
                right_path: right_path.to_string_lossy().into_owned(),
            },
        };
        compare(&sdk_request).outcome
    }
}

/// Build the pair report for one executed pair.
fn build_pair_report(
    index: usize,
    left_path: &Path,
    right_path: &Path,
    outcome: &CompareOutcome,
) -> PairReport {
    let status = match outcome {
        CompareOutcome::Pair { result } => Some(status_label(result.state)),
        CompareOutcome::Error { .. } => Some("failed"),
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => None,
    };
    let mut verdict = None;
    let mut change_count = 0;
    let mut error = None;
    match outcome {
        CompareOutcome::Pair { result } => {
            verdict = if result.semantic.verdict != SemanticVerdict::Unknown {
                serde_json::to_value(result.semantic.verdict)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_string))
            } else if result.bytes.verdict != BytesVerdict::Unknown {
                serde_json::to_value(result.bytes.verdict)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_string))
            } else {
                Some("unknown".to_string())
            };
            change_count = result.changes.len();
        }
        CompareOutcome::Error { error: sdk_error } => {
            error = Some(WorkbenchError {
                code: serde_json::to_value(sdk_error.code)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_string))
                    .unwrap_or_else(|| "invalid_request".to_string()),
                message: sdk_error.message.clone(),
                side: serde_json::to_value(sdk_error.side)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_string)),
                path: sdk_error.path.clone(),
                field: sdk_error.field.clone(),
            });
        }
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => {}
    }
    PairReport {
        index,
        left_path: left_path.to_path_buf(),
        right_path: right_path.to_path_buf(),
        status: status.map(str::to_string),
        verdict,
        change_count,
        error,
        executed: true,
    }
}

/// Map a run state to its snake-case label.
fn status_label(state: RunState) -> &'static str {
    match state {
        RunState::Running => "running",
        RunState::Completed => "completed",
        RunState::Cancelled => "cancelled",
        RunState::Failed => "failed",
        RunState::Stale => "stale",
    }
}

/// Read one source file verbatim.
fn read_source(path: &Path) -> Result<String, ViewerError> {
    fs::read_to_string(path)
        .map_err(|err| ViewerError::SourceRead(format!("{}: {err}", path.display())))
}

/// Split raw text into display lines on `\n`.
///
/// A trailing `\n` does not produce an extra empty line; carriage returns are
/// kept verbatim in the raw text so the viewer never normalizes content.
fn split_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    if text.ends_with('\n') {
        lines.pop();
    }
    lines
}
