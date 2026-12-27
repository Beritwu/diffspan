//! Consumer scenarios for the read-only desktop workbench state controller.
//!
//! Coverage:
//!
//! * consumer: `workbench_shell_runs_offline_respects_selection_and_matches_sdk_on_cjk_empty_cancel`
//!   drives the whole shell — file picker, folder picker, drag-drop intake,
//!   selected-scope preview, deterministic task runner with progress,
//!   cancellation and retry — over Unicode/space paths, empty directories
//!   and unreadable inputs, and cross-checks every pair verdict against the
//!   shared `diff_sdk::compare` surface.
//! * failure: `workbench_viewer_keeps_raw_values_handles_navigation_and_invalidates_stale_locs`
//!   verifies the side-by-side viewer keeps raw unnormalized CSV cell text
//!   under `rules.csv` equivalence, handles zoom/keyboard navigation,
//!   filtering, rule toggles, position jumps, unread indicators and
//!   truncation notices, and that source-drift invalidation stops stale
//!   results from pointing at modified source text.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::desktop_workbench_readonly::*;
use diff_sdk::{
    compare, CompareInput, CompareMode, CompareOutcome, CompareRequest, CsvRules, SdkRequest,
    SourceInput,
};

/// Temporary directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    /// Create a fresh unique temporary directory.
    fn new(label: &str) -> Self {
        let unique = format!(
            "workbench-readonly-{}-{}-{}",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0)
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("temp dir must be creatable");
        Self(path)
    }

    /// Root path of the temporary directory.
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Write one UTF-8 file, creating parent directories as needed.
fn write_file(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent directory must be creatable");
    }
    fs::write(path, text).expect("file must be writable");
}

/// Cross-check one pair through the shared SDK surface in the same mode the
/// workbench runner uses, and return the semantic verdict label.
fn sdk_verdict_label(left: &Path, right: &Path, csv: bool) -> Option<String> {
    let mode = if csv {
        CompareMode::Semantic
    } else {
        CompareMode::Exact
    };
    let mut request = CompareRequest::new(
        "cross-check",
        left.to_string_lossy().into_owned(),
        mode,
        SourceInput::new(left.to_string_lossy().into_owned()),
        SourceInput::new(right.to_string_lossy().into_owned()),
    );
    if csv {
        request = request.with_csv_rules(CsvRules::decimal_score("id", "score", "0.05"));
    }
    let response = compare(&SdkRequest {
        format: None,
        request,
        input: CompareInput::Files {
            left_path: left.to_string_lossy().into_owned(),
            right_path: right.to_string_lossy().into_owned(),
        },
    });
    match response.outcome {
        CompareOutcome::Pair { result } => {
            let semantic = serde_json::to_value(result.semantic.verdict)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string));
            if semantic.as_deref().is_some_and(|label| label != "unknown") {
                semantic
            } else {
                serde_json::to_value(result.bytes.verdict)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_string))
            }
        }
        _ => None,
    }
}

/// Consumer: the shell runs offline, respects the explicit selection, and
/// matches the shared SDK surface on CJK/space paths, empty directories and
/// cancellation.
#[test]
fn workbench_shell_runs_offline_respects_selection_and_matches_sdk_on_cjk_empty_cancel() {
    let temp = TempDir::new("shell");
    let root = temp.path();

    // Unicode + space paths on both sides.
    let left_dir = root.join("左 侧");
    let right_dir = root.join("right side");
    fs::create_dir_all(&left_dir).unwrap();
    fs::create_dir_all(&right_dir).unwrap();
    let l1 = left_dir.join("数据 报告.txt");
    let r1 = right_dir.join("数据 报告.txt");
    write_file(&l1, "alpha\nbeta\n");
    write_file(&r1, "alpha\ngamma\n");

    // Empty directory pair (zero-byte files).
    let empty_left = root.join("empty left");
    let empty_right = root.join("empty right");
    fs::create_dir_all(&empty_left).unwrap();
    fs::create_dir_all(&empty_right).unwrap();
    let le = empty_left.join("空 文件.txt");
    let re = empty_right.join("空 文件.txt");
    write_file(&le, "");
    write_file(&re, "");

    // Unreadable input: a directory selected as a file must be rejected.
    let missing = root.join("not here.txt");

    let mut workbench = Workbench::new();
    workbench
        .pick_file(WorkbenchSide::Left, l1.clone())
        .expect("CJK/space path must be pickable");
    workbench
        .pick_file(WorkbenchSide::Right, r1.clone())
        .expect("CJK/space path must be pickable");
    workbench
        .pick_directory(WorkbenchSide::Left, empty_left.clone(), vec![le.clone()])
        .expect("folder picker must accept the directory");
    workbench
        .pick_directory(WorkbenchSide::Right, empty_right.clone(), vec![re.clone()])
        .expect("folder picker must accept the directory");

    // Rejections: missing file and directory-as-file.
    let error = workbench
        .pick_file(WorkbenchSide::Left, missing.clone())
        .expect_err("missing file must be rejected");
    assert_eq!(error.code, "not_found");
    let error = workbench
        .pick_file(WorkbenchSide::Left, left_dir.clone())
        .expect_err("directory must be rejected by the file picker");
    assert_eq!(error.code, "not_a_file");

    // Drag-drop intake accepts files, rejects the missing and directory paths.
    let intake = workbench.drop_paths(
        WorkbenchSide::Right,
        &[r1.clone(), missing.clone(), left_dir.clone()],
    );
    assert_eq!(intake.side, WorkbenchSide::Right);
    assert_eq!(intake.accepted, vec![r1.clone()]);
    assert_eq!(intake.rejected.len(), 2);

    // Scope preview reflects exactly the explicit selection; the unselected
    // sibling file inside a recorded root never appears.
    let unselected = right_dir.join("unselected extra.txt");
    write_file(&unselected, "ignored\n");
    let preview = workbench.scope_preview();
    assert_eq!(preview.left.len(), 2);
    assert_eq!(preview.right.len(), 2);
    assert_eq!(preview.roots.len(), 2);
    assert!(preview
        .left
        .iter()
        .any(|entry| entry.path == l1 && entry.bytes == Some(11)));
    assert!(!preview
        .left
        .iter()
        .any(|entry| entry.path.starts_with(&left_dir) && entry.path != l1));
    assert!(!preview.right.iter().any(|entry| entry.path == unselected));

    // Full run over the explicit selection: both pairs execute.
    let report = workbench.run();
    assert_eq!(report.state, TaskState::Completed);
    assert_eq!(report.total, 2);
    assert_eq!(report.completed, 2);
    assert_eq!(report.pairs.len(), 2);
    assert!(report.unpaired.is_empty());
    assert_eq!(report.pairs[0].status.as_deref(), Some("completed"));
    assert_eq!(report.pairs[0].verdict.as_deref(), Some("different"));
    assert_eq!(report.pairs[0].change_count, 1);
    assert!(report.pairs[0].executed);
    assert_eq!(report.pairs[1].status.as_deref(), Some("completed"));
    assert_eq!(report.pairs[1].verdict.as_deref(), Some("same"));
    assert_eq!(report.pairs[1].change_count, 0);

    // Cross-check both pairs against the shared SDK surface.
    assert_eq!(
        report.pairs[0].verdict.as_deref(),
        sdk_verdict_label(&l1, &r1, false).as_deref(),
        "workbench verdict must match the shared SDK surface (exact mode)"
    );
    assert_eq!(
        report.pairs[1].verdict.as_deref(),
        sdk_verdict_label(&le, &re, false).as_deref(),
        "empty pair verdict must match the shared SDK surface"
    );

    // Progress reflects the completed run.
    let progress = workbench.progress();
    assert_eq!(progress.state, TaskState::Completed);
    assert_eq!(progress.total, 2);
    assert_eq!(progress.completed, 2);

    // Cancellation between pairs: the first pair runs, the second is skipped.
    // The observer borrows the index so the cancellation is decided from run
    // state, not from the observer's own counter.
    let mut cancelled = Workbench::new();
    cancelled
        .pick_file(WorkbenchSide::Left, l1.clone())
        .unwrap();
    cancelled
        .pick_file(WorkbenchSide::Left, le.clone())
        .unwrap();
    cancelled
        .pick_file(WorkbenchSide::Right, r1.clone())
        .unwrap();
    cancelled
        .pick_file(WorkbenchSide::Right, re.clone())
        .unwrap();
    let cancel_report = cancelled.run_observed(&mut |workbench, index| {
        if index == 0 {
            workbench.request_cancel();
        }
    });
    assert_eq!(cancel_report.state, TaskState::Cancelled);
    assert_eq!(cancel_report.total, 2);
    assert_eq!(cancel_report.completed, 1);
    assert_eq!(cancel_report.pairs.len(), 1);
    assert!(cancel_report.pairs[0].executed);
    assert_eq!(
        cancelled.progress().state,
        TaskState::Cancelled,
        "progress must reflect the cancelled run"
    );

    // Retry clears the cancellation flag and completes the full selection.
    let retry = cancelled.retry();
    assert_eq!(retry.state, TaskState::Completed);
    assert_eq!(retry.completed, 2);
    assert_eq!(retry.pairs.len(), 2);

    // Unreadable input at run time: a pair whose right side vanished between
    // selection and execution reports a structured read_error.
    let mut broken = Workbench::new();
    let vanishing = root.join("vanishes.txt");
    write_file(&vanishing, "gone soon\n");
    broken.pick_file(WorkbenchSide::Left, l1.clone()).unwrap();
    broken
        .pick_file(WorkbenchSide::Right, vanishing.clone())
        .unwrap();
    fs::remove_file(&vanishing).unwrap();
    let broken_report = broken.run();
    assert_eq!(broken_report.pairs.len(), 1);
    let error = broken_report.pairs[0]
        .error
        .as_ref()
        .expect("vanished right side must produce a structured error");
    assert_eq!(error.code, "read_error");
    assert_eq!(error.side.as_deref(), Some("right"));
    assert_eq!(
        error.path.as_deref(),
        Some(vanishing.to_string_lossy().as_ref())
    );
    assert!(broken_report.pairs[0].verdict.is_none());
}

/// Failure/consumer: the viewer keeps raw unnormalized values under
/// `rules.csv` equivalence, handles navigation, filtering, rule toggles,
/// position jumps, unread indicators and truncation notices, and
/// source-drift invalidation stops stale results from pointing at modified
/// source text.
#[test]
fn workbench_viewer_keeps_raw_values_handles_navigation_and_invalidates_stale_locs() {
    let temp = TempDir::new("viewer");
    let root = temp.path();

    // CSV pair whose only difference is inside the decimal tolerance, so the
    // rules declare it equivalent while the raw cells stay different.
    let left_csv = root.join("left 数据.csv");
    let right_csv = root.join("right 数据.csv");
    write_file(&left_csv, "id,score\n1,10.00\n2,20.00\n");
    write_file(&right_csv, "id,score\n1,10.0\n2,20.04\n");

    let mut workbench = Workbench::new();
    workbench.set_csv_rules(CsvRules::decimal_score("id", "score", "0.05"));
    workbench
        .pick_file(WorkbenchSide::Left, left_csv.clone())
        .unwrap();
    workbench
        .pick_file(WorkbenchSide::Right, right_csv.clone())
        .unwrap();
    let report = workbench.run();
    assert_eq!(report.state, TaskState::Completed);
    assert_eq!(report.pairs[0].verdict.as_deref(), Some("equivalent"));
    assert!(report.pairs[0].change_count >= 2);

    let mut viewer = workbench.open_viewer(0).expect("viewer must open");

    // Raw values are retained side by side, unnormalized, even though the
    // verdict is equivalent.
    assert_eq!(
        viewer.raw_text(ViewerSide::Left),
        "id,score\n1,10.00\n2,20.00\n"
    );
    assert_eq!(
        viewer.raw_text(ViewerSide::Right),
        "id,score\n1,10.0\n2,20.04\n"
    );
    let cells = viewer.csv_cell_equivalence("1", "score");
    assert_eq!(cells.len(), 1);
    assert_eq!(cells[0].left_value, "10.00");
    assert_eq!(cells[0].right_value, "10.0");
    assert!(cells[0].equivalent, "tolerance-equivalent cells stay Minor");
    let cells2 = viewer.csv_cell_equivalence("2", "score");
    assert_eq!(cells2.len(), 1);
    assert_eq!(cells2[0].left_value, "20.00");
    assert_eq!(cells2[0].right_value, "20.04");
    assert!(cells2[0].equivalent);

    // Unread indicator starts at the full change count and decreases as the
    // user navigates.
    let change_count = viewer.changes().len();
    assert!(change_count >= 2);
    assert_eq!(viewer.unread(), change_count);
    assert_eq!(viewer.total_changes(), Some(change_count as u64));
    assert!(!viewer.changes_truncated());
    assert!(
        viewer.truncation_notice().is_none(),
        "an untruncated result carries no truncation notice"
    );

    // Keyboard navigation: step forward and backward through the changes.
    let first = viewer.step(1).expect("step forward");
    assert_eq!(first, 1);
    assert_eq!(viewer.cursor(), 2);
    assert_eq!(viewer.unread(), change_count - 1);
    let back = viewer.step(-1).expect("step backward");
    assert_eq!(back, 0);

    // Selection and position jump.
    let selected = viewer.select_change(0).expect("select first change");
    assert_eq!(selected.kind, "changed");
    assert_eq!(viewer.current_index(), Some(0));
    // CSV changes carry byte spans without display lines; the position jump
    // resolves the span to the raw line it covers (line 2 = first record).
    let jumped = viewer
        .locate_line(ViewerSide::Left, 2)
        .expect("line 2 must locate a change");
    assert_eq!(viewer.current_index(), Some(jumped));
    let error = viewer
        .locate_line(ViewerSide::Left, 99)
        .expect_err("out-of-range line must be rejected");
    assert!(matches!(error, ViewerError::LineOutOfRange));

    // Filtering on raw cell values; a filter matching nothing reports zero.
    let visible = viewer
        .set_filter(Some("10.00"))
        .expect("filter must match the raw left cell");
    assert_eq!(visible, 1);
    assert_eq!(viewer.filter(), Some("10.00"));
    let empty = viewer
        .set_filter(Some("no-such-cell"))
        .expect("a no-match filter still reports its (empty) view");
    assert_eq!(empty, 0);
    assert!(!viewer.is_visible(0), "nothing is visible under the filter");
    viewer.set_filter(None).expect("clearing filter");
    assert_eq!(viewer.filter(), None);
    assert!(viewer.is_visible(0));

    // Rule toggle: deactivating rule equivalence hides minor (equivalent)
    // changes and bumps the result version.
    let version_before = viewer.result_version();
    viewer.set_rules_active(false);
    assert!(!viewer.rules_active());
    assert_eq!(viewer.result_version(), version_before + 1);
    // Raw values never change with the toggle.
    assert_eq!(
        viewer.csv_cell_equivalence("1", "score")[0].left_value,
        "10.00"
    );
    viewer.set_rules_active(true);
    assert!(viewer.rules_active());

    // Zoom clamping.
    assert_eq!(viewer.zoom(), 100);
    viewer.zoom_in();
    assert_eq!(viewer.zoom(), 125);
    viewer.set_zoom(5);
    assert_eq!(viewer.zoom(), 25, "zoom must clamp to the lower bound");
    viewer.set_zoom(5000);
    assert_eq!(viewer.zoom(), 800, "zoom must clamp to the upper bound");
    viewer.zoom_out();
    assert_eq!(viewer.zoom(), 775);

    // No drift yet: the viewer stays usable.
    assert!(!viewer.check_drift());
    assert!(!viewer.stale());
    assert!(viewer.drift_checked());

    // Failure: modify the right source; drift invalidates every cached
    // position so stale results never point at modified source text.
    write_file(&right_csv, "id,score\n1,10.0\n2,99.00\n");
    assert!(viewer.check_drift(), "drift must be detected");
    assert!(viewer.stale());
    let error = viewer
        .select_change(0)
        .expect_err("stale viewer must refuse selection");
    assert!(matches!(error, ViewerError::Stale));
    let error = viewer
        .step(1)
        .expect_err("stale viewer must refuse navigation");
    assert!(matches!(error, ViewerError::Stale));
    let error = viewer
        .locate_line(ViewerSide::Right, 3)
        .expect_err("stale viewer must refuse position jumps");
    assert!(matches!(error, ViewerError::Stale));
    // The raw snapshot taken at open time is untouched by the on-disk edit:
    // the stale viewer still shows the text the result was computed from.
    assert_eq!(
        viewer.raw_text(ViewerSide::Right),
        "id,score\n1,10.0\n2,20.04\n"
    );
    assert_eq!(viewer.source(ViewerSide::Right).line_count(), 3);

    // An errored pair has no viewer result (delete file after picking so runtime read fails).
    let mut broken = Workbench::new();
    let missing_left = root.join("missing-left.txt");
    write_file(&missing_left, "temp\n");
    broken
        .pick_file(WorkbenchSide::Left, missing_left.clone())
        .unwrap();
    broken
        .pick_file(WorkbenchSide::Right, right_csv.clone())
        .unwrap();
    std::fs::remove_file(&missing_left).unwrap();
    let broken_report = broken.run();
    assert_eq!(broken_report.pairs.len(), 1);
    let error = broken_report.pairs[0]
        .error
        .as_ref()
        .expect("missing left side must produce a structured error");
    assert_eq!(error.code, "read_error");
    assert_eq!(error.side.as_deref(), Some("left"));
    assert!(
        matches!(broken.open_viewer(0), Err(ViewerError::NoResult)),
        "an errored pair must not open a viewer"
    );
}
