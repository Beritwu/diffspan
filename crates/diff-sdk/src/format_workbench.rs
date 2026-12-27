//! Stage 2 Item 10: multi-format SDK parameter passthrough workbench.
//!
//! This module exposes the richer structured capabilities of the
//! `diff-formats` adapters (`image`, `xlsx`, `sqlite_snapshot`,
//! `parquet_scan`) and the `tree_three_way_merge` conflict planner to
//! `diff-sdk` callers:
//!
//! * [`compare_images_workbench`]: tolerance-aware pixel comparison with an
//!   optional region of interest and the exact changed bounding box.
//! * [`compare_xlsx_workbench`]: multi-sheet workbook comparison with sheet
//!   filtering, key-column row alignment, explicit cell-change categories and
//!   `workbookPr/@date1904` date-system detection.
//! * [`compare_sqlite_workbench`] / [`compare_parquet_workbench`]: schema and
//!   projected column diffing over SQLite snapshots and Apache Parquet files.
//! * [`compare_with_workbench_options`]: additive wrapper around
//!   [`crate::compare`] that dispatches specialized workbench reports with
//!   caller-supplied options.
//! * [`resolve_three_way_merge_items`]: per-conflict resolution with explicit
//!   skip/unchosen tracking so a skipped conflict never claims full
//!   resolution.
//!
//! Everything here is read-only and pure safe Rust. No input bytes are
//! mutated and every decoder enforces explicit size budgets.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use diff_formats::image::{compare_images, decode_image, ImageBudget, ImageDiffOptions};
use diff_formats::parquet_scan::compare_parquet_bytes;
use diff_formats::xlsx::{
    compare_parsed_workbooks, format_cell_ref, read_workbook, CellDiffKind, Sheet, SheetOrigin,
    Workbook, XlsxLimits, XlsxSide,
};

use crate::tree_three_way_merge::{
    build_merge_plan, compute_three_way_conflict_graph, ConflictGraph, MergePlan, Resolution,
    TreeSnapshot,
};
use crate::types::{CompareInput, SdkRequest};
use crate::CompareResponse;

// ---------------------------------------------------------------------------
// Shared re-exported vocabulary
// ---------------------------------------------------------------------------

/// Region of interest / changed bounding box in image coordinates.
///
/// Re-exported from `diff_formats::image::ImageRegion` so SDK callers reuse
/// the exact upstream rectangle type (`x`, `y`, `width`, `height`,
/// top-left origin).
pub use diff_formats::image::ImageRegion as ImageRoi;

/// Excel serial-date epoch system.
///
/// Re-exported from `diff_formats::sheet_rules::DateEpochSystem`; `Epoch1900`
/// is the Windows Excel default and `Epoch1904` is enabled by
/// `workbookPr/@date1904`.
pub use diff_formats::sheet_rules::DateEpochSystem as ExcelDateSystem;

// ---------------------------------------------------------------------------
// 1. Image workbench
// ---------------------------------------------------------------------------

/// Structured report produced by [`compare_images_workbench`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageWorkbenchReport {
    /// Decoded `(width, height)` of the left image.
    pub left_dimensions: (u32, u32),
    /// Decoded `(width, height)` of the right image.
    pub right_dimensions: (u32, u32),
    /// Number of compared pixels whose channels differ at all (`delta > 0`)
    /// inside the compared overlap / region of interest.
    pub differing_pixels: usize,
    /// Number of pixels actually compared inside the overlap / region of
    /// interest (excludes out-of-bounds region pixels and uncovered area).
    pub total_compared_pixels: usize,
    /// Largest per-channel absolute delta observed across recorded changes,
    /// or `0` when the compared pixels are identical.
    pub max_channel_delta: u8,
    /// True when no change exceeds `tolerance` and no pixel was uncovered
    /// (size mismatch or out-of-bounds ROI).
    pub equivalent_within_tolerance: bool,
    /// Tight bounding box covering every differing pixel (`delta > 0`) inside
    /// the compared overlap / ROI, or `None` when no pixel differs.
    pub changed_bbox: Option<ImageRoi>,
    /// Pixels that could not be compared (size mismatch or ROI escaping an
    /// image extent).
    pub uncovered_pixels: u64,
    /// Non-fatal observations reported by the upstream comparator (for
    /// example a color-space mismatch between inputs).
    pub warnings: Vec<String>,
}

/// Compare two encoded images with a channel `tolerance` and optional `roi`.
///
/// Supported encodings are exactly those accepted by `diff_formats::image`:
/// PNG, baseline/extended JPEG, QOI, binary PPM (`P6`) and uncompressed BMP.
/// The report includes both decoded dimensions, the exact changed bounding
/// box and channel-delta statistics.
///
/// Semantics:
/// * Pixels whose maximum per-channel delta exceeds `tolerance` are major and
///   break equivalence.
/// * Pixels whose nonzero delta is within `tolerance` are still counted in
///   `differing_pixels`, `max_channel_delta` and `changed_bbox`, but do not
///   break equivalence.
/// * Pixels outside the overlap (size mismatch) or outside an image when an
///   ROI is supplied are counted as `uncovered_pixels` and break equivalence.
///
/// # Errors
///
/// Returns a human-readable error string when either input is malformed,
/// unsupported or exceeds the default decoding budget.
pub fn compare_images_workbench(
    left_bytes: &[u8],
    right_bytes: &[u8],
    tolerance: u8,
    roi: Option<ImageRoi>,
) -> Result<ImageWorkbenchReport, String> {
    let budget = ImageBudget::default();
    let left = decode_image(left_bytes, &budget).map_err(|err| format!("left image: {err}"))?;
    let right = decode_image(right_bytes, &budget).map_err(|err| format!("right image: {err}"))?;

    let options = ImageDiffOptions {
        region: roi,
        channel_tolerance: tolerance,
        ignore_alpha: false,
        budget,
    };
    let report = compare_images(left_bytes, right_bytes, &options)
        .map_err(|err| format!("image diff: {err}"))?;

    let compared_width = left.width.min(right.width);
    let compared_height = left.height.min(right.height);
    let (x0, x1, y0, y1) = match roi {
        Some(region) => {
            let start_x = region.x.min(compared_width);
            let start_y = region.y.min(compared_height);
            let end_x = region
                .x
                .saturating_add(region.width)
                .min(compared_width)
                .max(start_x);
            let end_y = region
                .y
                .saturating_add(region.height)
                .min(compared_height)
                .max(start_y);
            (start_x, end_x, start_y, end_y)
        }
        None => (0, compared_width, 0, compared_height),
    };
    let total_compared_pixels = (u64::from(x1 - x0) * u64::from(y1 - y0)) as usize;

    let mut max_channel_delta = 0u8;
    let mut bbox: Option<(u32, u32, u32, u32)> = None; // min_x, min_y, max_x, max_y
    let mut differing_pixels = 0usize;
    for change in &report.changes {
        if change.max_channel_delta == 0 {
            continue;
        }
        differing_pixels += 1;
        if change.max_channel_delta > max_channel_delta {
            max_channel_delta = change.max_channel_delta;
        }
        bbox = Some(match bbox {
            Some((min_x, min_y, max_x, max_y)) => (
                min_x.min(change.x),
                min_y.min(change.y),
                max_x.max(change.x),
                max_y.max(change.y),
            ),
            None => (change.x, change.y, change.x, change.y),
        });
    }
    let changed_bbox = bbox.map(|(min_x, min_y, max_x, max_y)| ImageRoi {
        x: min_x,
        y: min_y,
        width: max_x - min_x + 1,
        height: max_y - min_y + 1,
    });

    Ok(ImageWorkbenchReport {
        left_dimensions: (left.width, left.height),
        right_dimensions: (right.width, right.height),
        differing_pixels,
        total_compared_pixels,
        max_channel_delta,
        equivalent_within_tolerance: report.equivalent,
        changed_bbox,
        uncovered_pixels: report.uncovered_pixels,
        warnings: report.warnings,
    })
}

// ---------------------------------------------------------------------------
// 5. Three-way merge per-item choice and skip
// ---------------------------------------------------------------------------

/// Per-conflict decision used by [`resolve_three_way_merge_items`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeConflictChoice {
    /// Take the left side of the conflict.
    TakeLeft,
    /// Take the right side of the conflict.
    TakeRight,
    /// Keep both sides; the right variant receives the explicit `.right`
    /// suffix (mapped to `Resolution::KeepBoth`).
    KeepBothRenamed,
    /// Explicitly skip this conflict: no plan step is emitted and the path is
    /// listed in `skipped_conflicts`.
    Skip,
}

/// Result of [`resolve_three_way_merge_items`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreeWayMergeResolution {
    /// Conflict graph computed for the three snapshots.
    pub graph: ConflictGraph,
    /// Ordered merge plan honoring every non-skipped choice.
    pub plan: MergePlan,
    /// Conflict paths explicitly marked [`MergeConflictChoice::Skip`], sorted
    /// by path.
    pub skipped_conflicts: Vec<String>,
    /// Conflict paths with no caller choice supplied, sorted by path.
    pub unresolved_conflicts: Vec<String>,
    /// True only when every detected conflict has a non-skipped choice and
    /// the graph contains no conflicts at all skipped or unchosen.
    pub all_conflicts_resolved: bool,
}

impl ThreeWayMergeResolution {
    /// Borrow the merge plan honoring every non-skipped choice.
    pub fn merge_plan(&self) -> &MergePlan {
        &self.plan
    }
}

/// Resolve a three-way merge with per-conflict choices and explicit skips.
///
/// The conflict graph is computed by
/// `tree_three_way_merge::compute_three_way_conflict_graph`; every
/// non-skipped choice is translated to the upstream `Resolution` enum and
/// applied through `tree_three_way_merge::build_merge_plan`. Skipped conflicts
/// are omitted from the resolution map, therefore produce no plan step, and
/// are reported verbatim in `skipped_conflicts`.
///
/// `all_conflicts_resolved` is `true` only when the conflict graph is empty or
/// every detected conflict has a `TakeLeft`, `TakeRight` or `KeepBothRenamed`
/// choice; any skipped or unchosen conflict keeps it `false`.
pub fn resolve_three_way_merge_items(
    base: &TreeSnapshot,
    left: &TreeSnapshot,
    right: &TreeSnapshot,
    item_choices: &BTreeMap<String, MergeConflictChoice>,
) -> ThreeWayMergeResolution {
    let graph = compute_three_way_conflict_graph(base, left, right);
    let mut resolutions: BTreeMap<String, Resolution> = BTreeMap::new();
    let mut skipped_conflicts: Vec<String> = Vec::new();
    let mut unresolved_conflicts: Vec<String> = Vec::new();

    for conflict in &graph.conflicts {
        match item_choices.get(&conflict.path) {
            Some(MergeConflictChoice::TakeLeft) => {
                resolutions.insert(conflict.path.clone(), Resolution::TakeLeft);
            }
            Some(MergeConflictChoice::TakeRight) => {
                resolutions.insert(conflict.path.clone(), Resolution::TakeRight);
            }
            Some(MergeConflictChoice::KeepBothRenamed) => {
                resolutions.insert(conflict.path.clone(), Resolution::KeepBoth);
            }
            Some(MergeConflictChoice::Skip) => {
                skipped_conflicts.push(conflict.path.clone());
            }
            None => {
                unresolved_conflicts.push(conflict.path.clone());
            }
        }
    }

    let plan = build_merge_plan(base, left, right, &graph, &resolutions);
    let all_conflicts_resolved = skipped_conflicts.is_empty() && unresolved_conflicts.is_empty();

    ThreeWayMergeResolution {
        graph,
        plan,
        skipped_conflicts,
        unresolved_conflicts,
        all_conflicts_resolved,
    }
}

// ---------------------------------------------------------------------------
// 2. Excel `.xlsx` workbench
// ---------------------------------------------------------------------------

/// Explicit category of one reported workbook cell change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CellChangeKind {
    /// The stored value (or cell type) changed.
    ValueChanged,
    /// The formula text changed while both cached values are present and
    /// identical.
    FormulaOnlySameCachedValue,
    /// A formula cell whose cached value is missing or differs in a way the
    /// headless engine cannot confirm equal.
    UncoveredFormula,
    /// The cell exists only on the right side (added).
    Added,
    /// The cell exists only on the left side (removed).
    Removed,
}

/// One structured workbook cell change for desktop UI tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XlsxCellChange {
    /// Sheet name the cell belongs to.
    pub sheet: String,
    /// 1-based row coordinate of the cell.
    pub row: usize,
    /// 1-based column coordinate of the cell.
    pub col: usize,
    /// A-1 reference of `(row, col)`.
    pub reference: String,
    /// Explicit category of the change.
    pub kind: CellChangeKind,
    /// Display value on the left side, when present.
    pub left_value: Option<String>,
    /// Display value on the right side, when present.
    pub right_value: Option<String>,
    /// Formula text on the left side, when present.
    pub left_formula: Option<String>,
    /// Formula text on the right side, when present.
    pub right_formula: Option<String>,
    /// Key-column value of the row when `key_column` alignment was applied
    /// and the row belongs to a keyed data row.
    pub row_key: Option<String>,
}

/// Structured report produced by [`compare_xlsx_workbench`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XlsxWorkbenchReport {
    /// Sheet names present in the left workbook, in workbook order.
    pub left_sheets: Vec<String>,
    /// Sheet names present in the right workbook, in workbook order.
    pub right_sheets: Vec<String>,
    /// Date epoch detected from the left workbook's `workbookPr/@date1904`.
    pub left_date_system: ExcelDateSystem,
    /// Date epoch detected from the right workbook's `workbookPr/@date1904`.
    pub right_date_system: ExcelDateSystem,
    /// True when `left_date_system != right_date_system`.
    pub date_system_mismatch: bool,
    /// Structured per-cell changes for the compared sheets.
    pub cell_changes: Vec<XlsxCellChange>,
    /// Sheet names that carry at least one uncovered formula.
    pub uncovered_formula_sheets: Vec<String>,
    /// True only when no cell changes were found, no uncovered formulas exist
    /// and the date systems agree.
    pub equivalent: bool,
}

/// Compare two `.xlsx` workbooks with sheet filtering and optional row
/// alignment by a key column.
///
/// * `selected_sheets`: when `Some`, only sheets whose name exactly matches
///   one of the provided names take part in cell comparison. `left_sheets` /
///   `right_sheets` still list every sheet in each workbook.
/// * `key_column`: when `Some`, each matched sheet pair is aligned by the
///   header cell whose display value equals `key_column` before comparison:
///   rows with equal key values on both sides are paired even if row order
///   differs, keys present on only one side become `Added` / `Removed`, and
///   cell changes carry the row's key in `XlsxCellChange::row_key`. If the
///   key column cannot be located in both sheets, that sheet pair falls back
///   to exact coordinate comparison.
/// * Date systems are detected by reading `xl/workbook.xml` from each ZIP
///   container and inspecting the `workbookPr` element's `date1904`
///   attribute (`1`/`true` selects `Epoch1904`; absent or any other value
///   selects `Epoch1900`).
///
/// # Errors
///
/// Returns a human-readable error string when either archive is malformed,
/// exceeds `XlsxLimits`, or its workbook XML cannot be inspected.
pub fn compare_xlsx_workbench(
    left_bytes: &[u8],
    right_bytes: &[u8],
    selected_sheets: Option<&[String]>,
    key_column: Option<&str>,
) -> Result<XlsxWorkbenchReport, String> {
    let limits = XlsxLimits::default();
    let left_wb = read_workbook(left_bytes, &limits, XlsxSide::Left)
        .map_err(|err| format!("left workbook: {err}"))?;
    let right_wb = read_workbook(right_bytes, &limits, XlsxSide::Right)
        .map_err(|err| format!("right workbook: {err}"))?;

    let left_sheets: Vec<String> = left_wb.sheets.iter().map(|s| s.name.clone()).collect();
    let right_sheets: Vec<String> = right_wb.sheets.iter().map(|s| s.name.clone()).collect();

    let left_date_system = detect_excel_date_system(left_bytes, "left")?;
    let right_date_system = detect_excel_date_system(right_bytes, "right")?;
    let date_system_mismatch = left_date_system != right_date_system;

    let filtered_left = filter_workbook_sheets(&left_wb, selected_sheets);
    let filtered_right = filter_workbook_sheets(&right_wb, selected_sheets);

    let (compared_left, compared_right, row_keys) = match key_column
        .map(str::trim)
        .filter(|column| !column.is_empty())
    {
        Some(column) => align_workbooks_by_key(&filtered_left, &filtered_right, column),
        None => (filtered_left, filtered_right, BTreeMap::new()),
    };

    let report = compare_parsed_workbooks(&compared_left, &compared_right);
    let mut cell_changes = Vec::with_capacity(report.cell_diffs.len());
    for diff in &report.cell_diffs {
        let normalized = normalized_sheet_name(&diff.sheet);
        let row_key = row_keys
            .get(&normalized)
            .and_then(|map| map.get(&diff.row))
            .cloned();
        cell_changes.push(XlsxCellChange {
            sheet: diff.sheet.clone(),
            row: diff.row,
            col: diff.col,
            reference: diff.reference.clone(),
            kind: map_cell_change_kind(diff.kind),
            left_value: diff.left_value.clone(),
            right_value: diff.right_value.clone(),
            left_formula: diff.left_formula.clone(),
            right_formula: diff.right_formula.clone(),
            row_key,
        });
    }

    let uncovered_formula_sheets = report.uncovered_formula_sheets.clone();
    let equivalent =
        cell_changes.is_empty() && uncovered_formula_sheets.is_empty() && !date_system_mismatch;

    Ok(XlsxWorkbenchReport {
        left_sheets,
        right_sheets,
        left_date_system,
        right_date_system,
        date_system_mismatch,
        cell_changes,
        uncovered_formula_sheets,
        equivalent,
    })
}

fn map_cell_change_kind(kind: CellDiffKind) -> CellChangeKind {
    match kind {
        CellDiffKind::LeftOnly => CellChangeKind::Removed,
        CellDiffKind::RightOnly => CellChangeKind::Added,
        CellDiffKind::ValueChanged => CellChangeKind::ValueChanged,
        CellDiffKind::FormulaOnlyChange => CellChangeKind::FormulaOnlySameCachedValue,
        CellDiffKind::UncoveredFormula => CellChangeKind::UncoveredFormula,
    }
}

fn normalized_sheet_name(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn filter_workbook_sheets(workbook: &Workbook, selected: Option<&[String]>) -> Workbook {
    let sheets = match selected {
        Some(selected) => workbook
            .sheets
            .iter()
            .filter(|sheet| selected.contains(&sheet.name))
            .cloned()
            .collect(),
        None => workbook.sheets.clone(),
    };
    Workbook {
        sheets,
        shared_strings: workbook.shared_strings.clone(),
        member_names: workbook.member_names.clone(),
    }
}

type RowKeyMap = BTreeMap<String, BTreeMap<usize, String>>;

fn align_workbooks_by_key(
    left: &Workbook,
    right: &Workbook,
    key_column: &str,
) -> (Workbook, Workbook, RowKeyMap) {
    let mut left_sheets = left.sheets.clone();
    let mut right_sheets = right.sheets.clone();
    let mut row_keys: RowKeyMap = BTreeMap::new();
    let right_names: Vec<String> = right
        .sheets
        .iter()
        .map(|sheet| normalized_sheet_name(&sheet.name))
        .collect();

    for (left_index, left_sheet) in left.sheets.iter().enumerate() {
        let normalized = normalized_sheet_name(&left_sheet.name);
        let Some(right_index) = right_names.iter().position(|name| name == &normalized) else {
            continue;
        };
        let right_sheet = &right.sheets[right_index];
        let Some((left_header_row, left_key_col)) = find_header_cell(left_sheet, key_column) else {
            continue;
        };
        let Some((right_header_row, right_key_col)) = find_header_cell(right_sheet, key_column)
        else {
            continue;
        };

        let left_rows = sheet_data_rows(left_sheet, left_header_row, left_key_col);
        let right_rows = sheet_data_rows(right_sheet, right_header_row, right_key_col);
        let left_occurrences = key_occurrences(&left_rows);
        let right_occurrences = key_occurrences(&right_rows);

        let mut canonical_keys: BTreeSet<(String, usize)> = BTreeSet::new();
        canonical_keys.extend(left_occurrences.values().cloned());
        canonical_keys.extend(right_occurrences.values().cloned());

        let base_row = left_header_row.max(right_header_row) + 1;
        let mut canonical: BTreeMap<(String, usize), usize> = BTreeMap::new();
        let mut labels: BTreeMap<usize, String> = BTreeMap::new();
        for (offset, key) in canonical_keys.into_iter().enumerate() {
            let canonical_row = base_row + offset;
            labels.insert(canonical_row, key.0.clone());
            canonical.insert(key, canonical_row);
        }

        left_sheets[left_index] =
            remap_sheet(left_sheet, left_header_row, &left_occurrences, &canonical);
        right_sheets[right_index] = remap_sheet(
            right_sheet,
            right_header_row,
            &right_occurrences,
            &canonical,
        );
        row_keys.insert(normalized, labels);
    }

    (
        Workbook {
            sheets: left_sheets,
            shared_strings: left.shared_strings.clone(),
            member_names: left.member_names.clone(),
        },
        Workbook {
            sheets: right_sheets,
            shared_strings: right.shared_strings.clone(),
            member_names: right.member_names.clone(),
        },
        row_keys,
    )
}

fn find_header_cell(sheet: &Sheet, key_column: &str) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for cell in &sheet.cells {
        let matches = cell
            .display_value()
            .is_some_and(|value| value.trim() == key_column);
        if matches && best.is_none_or(|(row, _)| cell.row < row) {
            best = Some((cell.row, cell.col));
        }
    }
    best
}

fn sheet_data_rows(sheet: &Sheet, header_row: usize, key_col: usize) -> BTreeMap<usize, String> {
    let mut rows: BTreeMap<usize, String> = BTreeMap::new();
    for cell in &sheet.cells {
        if cell.row > header_row {
            rows.entry(cell.row).or_default();
        }
    }
    for cell in &sheet.cells {
        if cell.row > header_row && cell.col == key_col {
            rows.insert(cell.row, cell.display_value().unwrap_or_default());
        }
    }
    rows
}

fn key_occurrences(rows: &BTreeMap<usize, String>) -> BTreeMap<usize, (String, usize)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut occurrences = BTreeMap::new();
    for (&row, key) in rows {
        let occurrence = counts.entry(key.clone()).or_insert(0);
        occurrences.insert(row, (key.clone(), *occurrence));
        *occurrence += 1;
    }
    occurrences
}

fn remap_sheet(
    sheet: &Sheet,
    header_row: usize,
    occurrences: &BTreeMap<usize, (String, usize)>,
    canonical: &BTreeMap<(String, usize), usize>,
) -> Sheet {
    let mut cells = Vec::with_capacity(sheet.cells.len());
    for cell in &sheet.cells {
        let mut cloned = cell.clone();
        if cell.row > header_row {
            if let Some(key) = occurrences.get(&cell.row) {
                if let Some(&new_row) = canonical.get(key) {
                    cloned.row = new_row;
                    cloned.reference = format_cell_ref(new_row, cloned.col);
                }
            }
        }
        cells.push(cloned);
    }
    let origin = cells
        .iter()
        .map(|cell| (cell.row, cell.col))
        .min()
        .map(|(row, col)| SheetOrigin { row, col });
    Sheet {
        name: sheet.name.clone(),
        sheet_id: sheet.sheet_id,
        position: sheet.position,
        cells,
        dimension: None,
        origin,
    }
}

// ---------------------------------------------------------------------------
// Bounded `xl/workbook.xml` extraction delegated to `diff_formats::archive`
// ---------------------------------------------------------------------------

const MAX_WORKBOOK_XML_BYTES: usize = 4 * 1024 * 1024;

fn detect_excel_date_system(bytes: &[u8], side: &str) -> Result<ExcelDateSystem, String> {
    let workbook_xml = diff_formats::archive::extract_zip_member_bounded(
        bytes,
        "xl/workbook.xml",
        MAX_WORKBOOK_XML_BYTES,
    )
    .map_err(|err| format!("{side} workbook xml extraction: {err}"))?;
    let root = diff_formats::xml::parse_xml(&workbook_xml)
        .map_err(|err| format!("{side} workbook.xml parse: {err}"))?;
    Ok(match find_date1904_flag(&root) {
        Some(true) => ExcelDateSystem::Epoch1904,
        _ => ExcelDateSystem::Epoch1900,
    })
}

fn find_date1904_flag(element: &diff_formats::xml::XmlElement) -> Option<bool> {
    if element.local_name == "workbookPr" {
        for attribute in &element.attributes {
            if attribute.local_name == "date1904" {
                let value = attribute.value.trim().to_ascii_lowercase();
                return Some(value == "1" || value == "true");
            }
        }
    }
    for child in &element.children {
        if let Some(flag) = find_date1904_flag(child) {
            return Some(flag);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 3a. Shared tabular report types
// ---------------------------------------------------------------------------

/// One structured row/column difference in a tabular snapshot comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabularRowDiff {
    /// Key identifying the row (primary-key values joined by `,` for SQLite;
    /// decoded partition/key label for Parquet).
    pub row_key: String,
    /// Column name the difference refers to.
    pub column: String,
    /// Left-side value rendered as text; `NULL` denotes SQL `null`, and an
    /// empty string means the row/column is absent on that side.
    pub left_value: String,
    /// Right-side value rendered as text; `NULL` denotes SQL `null`, and an
    /// empty string means the row/column is absent on that side.
    pub right_value: String,
}

/// Schema and row diff report shared by the SQLite and Parquet workbenches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabularSnapshotReport {
    /// Column names declared by the left snapshot/table, in schema order.
    pub schema_cols_left: Vec<String>,
    /// Column names declared by the right snapshot/table, in schema order.
    pub schema_cols_right: Vec<String>,
    /// Columns present only on the right side.
    pub added_columns: Vec<String>,
    /// Columns present only on the left side.
    pub removed_columns: Vec<String>,
    /// Columns present on both sides, in left schema order.
    pub common_columns: Vec<String>,
    /// Structured row/column differences (filtered to `projected_columns`
    /// when provided).
    pub row_diffs: Vec<TabularRowDiff>,
    /// True only when the schema columns agree, no projected row differences
    /// were found, row counts agree and (for Parquet) partition sets agree.
    pub equivalent: bool,
}

// ---------------------------------------------------------------------------
// 3b. SQLite snapshot workbench
// ---------------------------------------------------------------------------

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

#[derive(Debug, Clone)]
struct SqliteTableSchema {
    columns: Vec<String>,
    pk: Vec<String>,
    rowid_alias_col: Option<usize>,
}

#[derive(Debug, Clone)]
struct SqliteTable {
    columns: Vec<String>,
    pk: Vec<String>,
    rows: Vec<Vec<Option<String>>>,
}

fn sqlite_header(bytes: &[u8]) -> Result<(usize, usize), String> {
    if bytes.len() < 100 || &bytes[0..16] != SQLITE_MAGIC {
        return Err("invalid SQLite snapshot header".to_string());
    }
    let raw_page_size = u16::from_be_bytes([bytes[16], bytes[17]]);
    let page_size = if raw_page_size == 1 {
        65_536
    } else {
        usize::from(raw_page_size)
    };
    if page_size < 512 || !page_size.is_power_of_two() || page_size > 65_536 {
        return Err("invalid SQLite page size".to_string());
    }
    let reserved = usize::from(bytes[20]);
    let usable_size = page_size
        .checked_sub(reserved)
        .filter(|&value| value >= 480)
        .ok_or_else(|| "invalid SQLite usable page size".to_string())?;
    let db_pages = u32::from_be_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
    let expected_bytes = if db_pages == 0 {
        page_size
    } else {
        (db_pages as usize).saturating_mul(page_size)
    };
    if bytes.len() < expected_bytes {
        return Err(format!(
            "truncated SQLite snapshot: expected {expected_bytes} bytes, got {}",
            bytes.len()
        ));
    }
    Ok((page_size, usable_size))
}

fn sqlite_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    for index in 0..9usize {
        let byte = *bytes
            .get(*pos)
            .ok_or_else(|| "SQLite varint runs past end".to_string())?;
        *pos += 1;
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        if index == 8 {
            return Err("SQLite varint longer than 9 bytes".to_string());
        }
    }
    Ok(value)
}

fn sqlite_take<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    len: usize,
    context: &str,
) -> Result<&'a [u8], String> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| format!("SQLite {context} length overflow"))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| format!("SQLite {context} past end"))?;
    *pos = end;
    Ok(slice)
}

fn sqlite_parse_record(payload: &[u8]) -> Result<Vec<Option<String>>, String> {
    let mut pos = 0usize;
    let header_size = sqlite_varint(payload, &mut pos)? as usize;
    if header_size < pos || header_size > payload.len() {
        return Err("SQLite record header size out of range".to_string());
    }
    let mut types = Vec::new();
    while pos < header_size {
        types.push(sqlite_varint(payload, &mut pos)?);
    }
    if pos != header_size {
        return Err("SQLite record serial types overrun header".to_string());
    }
    let mut values = Vec::with_capacity(types.len());
    for serial_type in types {
        let value = match serial_type {
            0 => None,
            1 => {
                let raw = sqlite_take(payload, &mut pos, 1, "int8 cell")?;
                Some(i64::from(raw[0] as i8).to_string())
            }
            2 => {
                let raw = sqlite_take(payload, &mut pos, 2, "int16 cell")?;
                Some(i64::from(i16::from_be_bytes([raw[0], raw[1]])).to_string())
            }
            3 => {
                let raw = sqlite_take(payload, &mut pos, 3, "int24 cell")?;
                let value =
                    (i64::from(raw[0] as i8) << 16) | (i64::from(raw[1]) << 8) | i64::from(raw[2]);
                Some(value.to_string())
            }
            4 => {
                let raw = sqlite_take(payload, &mut pos, 4, "int32 cell")?;
                Some(i64::from(i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])).to_string())
            }
            5 => {
                let raw = sqlite_take(payload, &mut pos, 6, "int48 cell")?;
                let high = i64::from(i16::from_be_bytes([raw[0], raw[1]]));
                let low = i64::from(u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]));
                Some(((high << 32) | low).to_string())
            }
            6 => {
                let raw = sqlite_take(payload, &mut pos, 8, "int64 cell")?;
                Some(
                    i64::from_be_bytes([
                        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                    ])
                    .to_string(),
                )
            }
            7 => {
                let raw = sqlite_take(payload, &mut pos, 8, "real cell")?;
                let value = f64::from_be_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ]);
                let normalized = if value == 0.0 { 0.0 } else { value };
                Some(normalized.to_string())
            }
            8 => Some("0".to_string()),
            9 => Some("1".to_string()),
            serial if serial >= 12 && serial.is_multiple_of(2) => {
                let len = usize::try_from((serial - 12) / 2)
                    .map_err(|_| "SQLite blob length overflow".to_string())?;
                let raw = sqlite_take(payload, &mut pos, len, "blob cell")?;
                Some(sqlite_format_blob(raw))
            }
            serial if serial >= 13 && !serial.is_multiple_of(2) => {
                let len = usize::try_from((serial - 13) / 2)
                    .map_err(|_| "SQLite text length overflow".to_string())?;
                let raw = sqlite_take(payload, &mut pos, len, "text cell")?;
                let text = std::str::from_utf8(raw)
                    .map_err(|_| "invalid UTF-8 in SQLite text cell".to_string())?;
                Some(text.to_string())
            }
            other => {
                return Err(format!("unsupported SQLite record serial type {other}"));
            }
        };
        values.push(value);
    }
    Ok(values)
}

fn sqlite_format_blob(raw: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(3 + raw.len() * 2);
    out.push_str("X'");
    for byte in raw {
        let _ = write!(&mut out, "{byte:02X}");
    }
    out.push('\'');
    out
}

fn sqlite_assemble_payload(
    bytes: &[u8],
    page_size: usize,
    usable_size: usize,
    page_end: usize,
    mut pos: usize,
    payload_len: usize,
) -> Result<Vec<u8>, String> {
    let max_local = usable_size.saturating_sub(35);
    let min_local = ((usable_size.saturating_sub(12)) * 32 / 255).saturating_sub(23);
    let local_len = if payload_len <= max_local {
        payload_len
    } else {
        let denominator = usable_size.saturating_sub(4);
        if denominator == 0 {
            return Err("SQLite usable page size too small".to_string());
        }
        let candidate = min_local + ((payload_len - min_local) % denominator);
        if candidate <= max_local {
            candidate
        } else {
            min_local
        }
    };
    let local_end = pos
        .checked_add(local_len)
        .ok_or_else(|| "SQLite cell payload length overflow".to_string())?;
    if local_end > page_end || local_end > bytes.len() {
        return Err("SQLite cell payload past page end".to_string());
    }
    let mut payload = Vec::with_capacity(payload_len);
    payload.extend_from_slice(&bytes[pos..local_end]);
    pos = local_end;

    if local_len < payload_len {
        let pointer_start = pos;
        let pointer = sqlite_take(bytes, &mut pos, 4, "overflow pointer")?;
        if pointer_start + 4 > page_end {
            return Err("SQLite overflow pointer past page end".to_string());
        }
        let mut overflow_page =
            u32::from_be_bytes([pointer[0], pointer[1], pointer[2], pointer[3]]);
        let mut visited = BTreeSet::new();
        while payload.len() < payload_len {
            if overflow_page == 0 {
                return Err("SQLite overflow chain terminated early".to_string());
            }
            if !visited.insert(overflow_page) {
                return Err("SQLite overflow page cycle".to_string());
            }
            let page_index = usize::try_from(overflow_page - 1)
                .map_err(|_| "SQLite overflow page number overflow".to_string())?;
            let overflow_start = page_index
                .checked_mul(page_size)
                .ok_or_else(|| "SQLite overflow offset overflow".to_string())?;
            let overflow_end = overflow_start
                .checked_add(usable_size)
                .ok_or_else(|| "SQLite overflow page end overflow".to_string())?;
            if overflow_end > bytes.len() || usable_size <= 4 {
                return Err(format!(
                    "SQLite overflow page {overflow_page} outside snapshot"
                ));
            }
            let next = u32::from_be_bytes([
                bytes[overflow_start],
                bytes[overflow_start + 1],
                bytes[overflow_start + 2],
                bytes[overflow_start + 3],
            ]);
            let take = (payload_len - payload.len()).min(usable_size - 4);
            payload.extend_from_slice(&bytes[overflow_start + 4..overflow_start + 4 + take]);
            overflow_page = next;
        }
    }
    Ok(payload)
}

fn sqlite_collect_rows(
    bytes: &[u8],
    page_no: u32,
    page_size: usize,
    usable_size: usize,
    visited: &mut BTreeSet<u32>,
    out: &mut Vec<(i64, Vec<Option<String>>)>,
) -> Result<(), String> {
    if page_no == 0 {
        return Err("invalid SQLite B-tree page 0".to_string());
    }
    if !visited.insert(page_no) {
        return Err(format!("SQLite B-tree cycle at page {page_no}"));
    }
    let page_index =
        usize::try_from(page_no - 1).map_err(|_| "SQLite page number overflow".to_string())?;
    let page_start = page_index
        .checked_mul(page_size)
        .ok_or_else(|| "SQLite page offset overflow".to_string())?;
    let page_end = page_start
        .checked_add(usable_size)
        .ok_or_else(|| "SQLite page end overflow".to_string())?;
    if page_start
        .checked_add(page_size)
        .is_none_or(|end| end > bytes.len())
    {
        return Err(format!("SQLite B-tree page {page_no} outside snapshot"));
    }
    let btree_offset = page_start + if page_no == 1 { 100 } else { 0 };
    let header = bytes
        .get(btree_offset..btree_offset + 8)
        .ok_or_else(|| "SQLite page header past end".to_string())?;
    let page_type = header[0];
    let cell_count = usize::from(u16::from_be_bytes([header[3], header[4]]));

    match page_type {
        0x05 => {
            if btree_offset + 12 > page_end {
                return Err("SQLite interior page header past end".to_string());
            }
            let right_most = read_u32_be(bytes, btree_offset + 8, "interior right-most pointer")?;
            for index in 0..cell_count {
                let pointer_offset = btree_offset + 12 + 2 * index;
                if pointer_offset + 2 > page_end {
                    return Err("SQLite interior cell pointer past end".to_string());
                }
                let pointer = read_u16_be(bytes, pointer_offset, "interior cell pointer")? as usize;
                let cell_offset = page_start + pointer;
                if cell_offset + 4 > page_end {
                    return Err("SQLite interior cell child pointer past end".to_string());
                }
                let left_child = read_u32_be(bytes, cell_offset, "interior left child")?;
                let mut key_pos = cell_offset + 4;
                let _ = sqlite_varint(bytes, &mut key_pos)?;
                sqlite_collect_rows(bytes, left_child, page_size, usable_size, visited, out)?;
            }
            sqlite_collect_rows(bytes, right_most, page_size, usable_size, visited, out)?;
        }
        0x0D => {
            for index in 0..cell_count {
                let pointer_offset = btree_offset + 8 + 2 * index;
                if pointer_offset + 2 > page_end {
                    return Err("SQLite leaf cell pointer past end".to_string());
                }
                let pointer = read_u16_be(bytes, pointer_offset, "leaf cell pointer")? as usize;
                let mut pos = page_start + pointer;
                if pos >= page_end {
                    return Err("SQLite leaf cell offset past page end".to_string());
                }
                let payload_len = sqlite_varint(bytes, &mut pos)? as usize;
                let rowid = sqlite_varint(bytes, &mut pos)? as i64;
                let payload = sqlite_assemble_payload(
                    bytes,
                    page_size,
                    usable_size,
                    page_end,
                    pos,
                    payload_len,
                )?;
                out.push((rowid, sqlite_parse_record(&payload)?));
            }
        }
        other => {
            return Err(format!(
                "SQLite expected table B-tree page 0x05 or 0x0D, found {other:#04X}"
            ));
        }
    }
    Ok(())
}

fn read_u16_be(bytes: &[u8], offset: usize, context: &str) -> Result<u16, String> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| format!("SQLite {context} past end"))?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(bytes: &[u8], offset: usize, context: &str) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| format!("SQLite {context} past end"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn sqlite_split_top(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    for (index, character) in input.char_indices() {
        match character {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&input[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < input.len() {
        parts.push(&input[start..]);
    }
    parts
}

fn sqlite_clean_ident(token: &str) -> String {
    let trimmed = token.trim();
    let first = trimmed.split_whitespace().next().unwrap_or("");
    let without_open = first.strip_prefix('[').unwrap_or(first);
    let without_close = without_open.strip_suffix(']').unwrap_or(without_open);
    without_close
        .trim_matches(|character| character == '"' || character == '`')
        .to_string()
}

fn sqlite_extract_leading_ident(input: &str) -> (String, &str) {
    let trimmed = input.trim_start();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.char_indices().peekable();
        while let Some((index, character)) = chars.next() {
            if character == '"' {
                if matches!(chars.peek(), Some((_, '"'))) {
                    chars.next();
                    out.push('"');
                } else {
                    return (out, &rest[index + 1..]);
                }
            } else {
                out.push(character);
            }
        }
        return (out, "");
    }
    if let Some(rest) = trimmed.strip_prefix('`') {
        if let Some(end) = rest.find('`') {
            return (rest[..end].to_string(), &rest[end + 1..]);
        }
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return (rest[..end].to_string(), &rest[end + 1..]);
        }
    }
    let end = trimmed
        .find(|character: char| character.is_whitespace() || character == '(')
        .unwrap_or(trimmed.len());
    (trimmed[..end].to_string(), &trimmed[end..])
}

fn sqlite_has_primary_key_clause(rest: &str) -> bool {
    let words: Vec<String> = rest
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .filter(|word| !word.is_empty())
        .map(|word| word.to_ascii_uppercase())
        .collect();
    words
        .windows(2)
        .any(|pair| pair[0] == "PRIMARY" && pair[1] == "KEY")
}

fn sqlite_declared_column_type(rest: &str) -> String {
    let mut parts = Vec::new();
    for token in rest.split_whitespace() {
        let bare = token.split('(').next().unwrap_or(token);
        let upper = bare.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "PRIMARY"
                | "NOT"
                | "NULL"
                | "UNIQUE"
                | "CHECK"
                | "DEFAULT"
                | "COLLATE"
                | "REFERENCES"
                | "GENERATED"
                | "AS"
                | "CONSTRAINT"
                | "AUTOINCREMENT"
        ) {
            break;
        }
        parts.push(upper);
    }
    parts.join(" ")
}

fn sqlite_parse_create_table(sql: &str) -> Option<SqliteTableSchema> {
    let open = sql.find('(')?;
    let bytes = sql.as_bytes();
    let mut depth = 0i32;
    let mut close = None;
    for (index, &byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(index);
                    break;
                }
            }
            _ => {}
        }
    }
    let close_index = close?;
    let inner = &sql[open + 1..close_index];
    let tail_words: Vec<String> = sql[close_index + 1..]
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .filter(|word| !word.is_empty())
        .map(|word| word.to_ascii_uppercase())
        .collect();
    let without_rowid = tail_words
        .windows(2)
        .any(|pair| pair[0] == "WITHOUT" && pair[1] == "ROWID");

    let mut columns = Vec::new();
    let mut column_types = Vec::new();
    let mut pk = Vec::new();
    for part in sqlite_split_top(inner) {
        let trimmed = part.trim();
        let upper = trimmed.to_ascii_uppercase();
        let is_table_pk = upper.starts_with("PRIMARY KEY")
            || (upper.starts_with("CONSTRAINT") && sqlite_has_primary_key_clause(trimmed));
        if is_table_pk {
            if let (Some(left_paren), Some(right_paren)) = (trimmed.find('('), trimmed.rfind(')')) {
                if left_paren < right_paren {
                    for name in trimmed[left_paren + 1..right_paren].split(',') {
                        let cleaned = sqlite_clean_ident(name);
                        if !cleaned.is_empty() && !pk.contains(&cleaned) {
                            pk.push(cleaned);
                        }
                    }
                }
            }
        } else if !upper.starts_with("CONSTRAINT")
            && !upper.starts_with("UNIQUE")
            && !upper.starts_with("CHECK")
            && !upper.starts_with("FOREIGN")
        {
            let (name, rest) = sqlite_extract_leading_ident(trimmed);
            if !name.is_empty() {
                if sqlite_has_primary_key_clause(rest) && !pk.contains(&name) {
                    pk.push(name.clone());
                }
                column_types.push(sqlite_declared_column_type(rest));
                columns.push(name);
            }
        }
    }

    let rowid_alias_col = if !without_rowid && pk.len() == 1 {
        columns
            .iter()
            .position(|column| column == &pk[0])
            .filter(|&index| {
                column_types
                    .get(index)
                    .is_some_and(|kind| kind == "INTEGER")
            })
    } else {
        None
    };

    Some(SqliteTableSchema {
        columns,
        pk,
        rowid_alias_col,
    })
}

fn read_sqlite_table(bytes: &[u8], table_name: &str) -> Result<SqliteTable, String> {
    let (page_size, usable_size) = sqlite_header(bytes)?;
    let mut schema_rows = Vec::new();
    let mut schema_visited = BTreeSet::new();
    sqlite_collect_rows(
        bytes,
        1,
        page_size,
        usable_size,
        &mut schema_visited,
        &mut schema_rows,
    )?;
    let mut picked: Option<(u32, SqliteTableSchema)> = None;
    for (_, row) in &schema_rows {
        let cells: Vec<String> = row
            .iter()
            .map(|value| value.clone().unwrap_or_default())
            .collect();
        if cells.len() < 5 || cells[0] != "table" {
            continue;
        }
        if !table_name.is_empty() && cells[1] != table_name {
            continue;
        }
        if table_name.is_empty() && cells[1].starts_with("sqlite_") {
            continue;
        }
        let schema = sqlite_parse_create_table(&cells[4])
            .ok_or_else(|| "unparseable SQLite CREATE TABLE statement".to_string())?;
        let root = cells[3]
            .parse::<u32>()
            .map_err(|_| "invalid SQLite schema rootpage".to_string())?;
        picked = Some((root, schema));
        break;
    }
    let (root, schema) =
        picked.ok_or_else(|| format!("SQLite table `{table_name}` not found in snapshot"))?;
    if root == 0 {
        return Err("SQLite schema row has no rootpage".to_string());
    }
    let mut data_rows = Vec::new();
    let mut data_visited = BTreeSet::new();
    sqlite_collect_rows(
        bytes,
        root,
        page_size,
        usable_size,
        &mut data_visited,
        &mut data_rows,
    )?;
    let rows = data_rows
        .iter()
        .map(|(rowid, row)| {
            (0..schema.columns.len())
                .map(
                    |index| match row.get(index).and_then(|value| value.as_ref()) {
                        Some(value) => Some(value.clone()),
                        None if schema.rowid_alias_col == Some(index) => Some(rowid.to_string()),
                        None => None,
                    },
                )
                .collect()
        })
        .collect();
    Ok(SqliteTable {
        columns: schema.columns,
        pk: schema.pk,
        rows,
    })
}

/// Compare one table across two serialized SQLite3 snapshots.
///
/// Both snapshots are parsed read-only (header validation, `sqlite_schema`
/// leaf/interior B-tree traversal, overflow chains and record serial types).
/// The report lists both schemas, computes `added_columns` / `removed_columns`
/// / `common_columns`, groups rows by the table's primary-key columns, and
/// emits structured [`TabularRowDiff`] records. When `projected_columns` is
/// supplied, only differences in those common columns are emitted; a
/// non-projected difference therefore does not prevent `equivalent` from being
/// `true`.
///
/// SQL `null` renders as `"NULL"`; an empty string in a side's value means
/// the row or column is absent on that side.
///
/// # Errors
///
/// Returns a human-readable error string when either snapshot is malformed,
/// the table is missing, or the server page structure is corrupt.
pub fn compare_sqlite_workbench(
    left_bytes: &[u8],
    right_bytes: &[u8],
    table_name: &str,
    projected_columns: Option<&[String]>,
) -> Result<TabularSnapshotReport, String> {
    let left = read_sqlite_table(left_bytes, table_name)?;
    let right = read_sqlite_table(right_bytes, table_name)?;
    Ok(compare_sqlite_tables(&left, &right, projected_columns))
}

fn compare_sqlite_tables(
    left: &SqliteTable,
    right: &SqliteTable,
    projected_columns: Option<&[String]>,
) -> TabularSnapshotReport {
    let added_columns: Vec<String> = right
        .columns
        .iter()
        .filter(|column| !left.columns.contains(column))
        .cloned()
        .collect();
    let removed_columns: Vec<String> = left
        .columns
        .iter()
        .filter(|column| !right.columns.contains(column))
        .cloned()
        .collect();
    let common_columns: Vec<String> = left
        .columns
        .iter()
        .filter(|column| right.columns.contains(column))
        .cloned()
        .collect();

    let mut key_columns: Vec<String> = left
        .pk
        .iter()
        .filter(|column| right.columns.contains(column))
        .cloned()
        .collect();
    if key_columns.is_empty() {
        key_columns = right
            .pk
            .iter()
            .filter(|column| left.columns.contains(column))
            .cloned()
            .collect();
    }
    if key_columns.is_empty() {
        key_columns = common_columns.clone();
    }

    let left_grouped = group_sqlite_rows(left, &key_columns);
    let right_grouped = group_sqlite_rows(right, &key_columns);
    let compare_columns = select_projected_columns(&common_columns, projected_columns);

    let mut row_diffs = Vec::new();
    let mut keys: BTreeSet<String> = BTreeSet::new();
    keys.extend(left_grouped.keys().cloned());
    keys.extend(right_grouped.keys().cloned());
    for key in keys {
        let left_rows = left_grouped.get(&key).cloned().unwrap_or_default();
        let right_rows = right_grouped.get(&key).cloned().unwrap_or_default();
        let paired = left_rows.len().min(right_rows.len());
        for (left_row, right_row) in left_rows.iter().zip(right_rows.iter()) {
            for column in &compare_columns {
                let left_index = left.columns.iter().position(|name| name == column);
                let right_index = right.columns.iter().position(|name| name == column);
                let left_cell = left_index
                    .and_then(|idx| left_row.get(idx))
                    .cloned()
                    .unwrap_or(None);
                let right_cell = right_index
                    .and_then(|idx| right_row.get(idx))
                    .cloned()
                    .unwrap_or(None);
                if left_cell != right_cell {
                    row_diffs.push(TabularRowDiff {
                        row_key: key.clone(),
                        column: column.clone(),
                        left_value: sqlite_display_cell(&left_cell),
                        right_value: sqlite_display_cell(&right_cell),
                    });
                }
            }
        }
        for left_row in left_rows.iter().skip(paired) {
            for column in &compare_columns {
                let left_cell = left
                    .columns
                    .iter()
                    .position(|name| name == column)
                    .and_then(|idx| left_row.get(idx))
                    .cloned()
                    .unwrap_or(None);
                row_diffs.push(TabularRowDiff {
                    row_key: key.clone(),
                    column: column.clone(),
                    left_value: sqlite_display_cell(&left_cell),
                    right_value: String::new(),
                });
            }
        }
        for right_row in right_rows.iter().skip(paired) {
            for column in &compare_columns {
                let right_cell = right
                    .columns
                    .iter()
                    .position(|name| name == column)
                    .and_then(|idx| right_row.get(idx))
                    .cloned()
                    .unwrap_or(None);
                row_diffs.push(TabularRowDiff {
                    row_key: key.clone(),
                    column: column.clone(),
                    left_value: String::new(),
                    right_value: sqlite_display_cell(&right_cell),
                });
            }
        }
    }

    let equivalent = added_columns.is_empty()
        && removed_columns.is_empty()
        && row_diffs.is_empty()
        && left.rows.len() == right.rows.len();

    TabularSnapshotReport {
        schema_cols_left: left.columns.clone(),
        schema_cols_right: right.columns.clone(),
        added_columns,
        removed_columns,
        common_columns,
        row_diffs,
        equivalent,
    }
}

fn group_sqlite_rows(
    table: &SqliteTable,
    key_columns: &[String],
) -> BTreeMap<String, Vec<Vec<Option<String>>>> {
    let key_indices: Vec<usize> = key_columns
        .iter()
        .filter_map(|column| table.columns.iter().position(|name| name == column))
        .collect();
    let use_keys = !key_columns.is_empty() && key_indices.len() == key_columns.len();
    let mut grouped: BTreeMap<String, Vec<Vec<Option<String>>>> = BTreeMap::new();
    for row in &table.rows {
        let key = if use_keys {
            key_indices
                .iter()
                .map(|&index| {
                    let cell = row.get(index).cloned().unwrap_or(None);
                    sqlite_display_cell(&cell)
                })
                .collect::<Vec<_>>()
                .join(",")
        } else {
            String::new()
        };
        grouped.entry(key).or_default().push(row.clone());
    }
    for rows in grouped.values_mut() {
        rows.sort();
    }
    grouped
}

fn sqlite_display_cell(cell: &Option<String>) -> String {
    match cell {
        Some(value) => value.clone(),
        None => "NULL".to_string(),
    }
}

fn select_projected_columns(
    common_columns: &[String],
    projected_columns: Option<&[String]>,
) -> Vec<String> {
    match projected_columns {
        Some(projected) => {
            let mut seen = BTreeSet::new();
            let mut selected = Vec::new();
            for column in projected {
                if common_columns.contains(column) && seen.insert(column.clone()) {
                    selected.push(column.clone());
                }
            }
            selected
        }
        None => common_columns.to_vec(),
    }
}

// ---------------------------------------------------------------------------
// 3c. Parquet workbench
// ---------------------------------------------------------------------------

const PARQUET_MAGIC: &[u8; 4] = b"PAR1";
const PARQUET_MAX_DECODED_BYTES: usize = 64 * 1024 * 1024;
const PARQUET_PARTITION_KV_KEY: &str = "diffspan.partition_paths";

const THRIFT_STOP: u8 = 0;
const THRIFT_BOOL_TRUE: u8 = 1;
const THRIFT_BOOL_FALSE: u8 = 2;
const THRIFT_BYTE: u8 = 3;
const THRIFT_I16: u8 = 4;
const THRIFT_I32: u8 = 5;
const THRIFT_I64: u8 = 6;
const THRIFT_DOUBLE: u8 = 7;
const THRIFT_BINARY: u8 = 8;
const THRIFT_LIST: u8 = 9;
const THRIFT_SET: u8 = 10;
const THRIFT_MAP: u8 = 11;
const THRIFT_STRUCT: u8 = 12;
const THRIFT_UUID: u8 = 13;

struct CompactReader<'a> {
    buffer: &'a [u8],
    pos: usize,
}

impl<'a> CompactReader<'a> {
    fn new(buffer: &'a [u8]) -> Self {
        Self { buffer, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let byte = *self
            .buffer
            .get(self.pos)
            .ok_or_else(|| "truncated parquet thrift metadata".to_string())?;
        self.pos += 1;
        Ok(byte)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "parquet thrift payload length overflow".to_string())?;
        let slice = self
            .buffer
            .get(self.pos..end)
            .ok_or_else(|| "parquet thrift payload past end".to_string())?;
        self.pos = end;
        Ok(slice)
    }

    fn read_uvarint(&mut self) -> Result<u64, String> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.read_u8()?;
            if shift >= 64 || (shift == 63 && byte > 1) {
                return Err("parquet thrift varint overflow".to_string());
            }
            result |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn read_i32(&mut self) -> Result<i32, String> {
        let raw = self.read_uvarint()?;
        let value = u32::try_from(raw).map_err(|_| "parquet thrift i32 overflow".to_string())?;
        Ok(((value >> 1) as i32) ^ -((value & 1) as i32))
    }

    fn read_i64(&mut self) -> Result<i64, String> {
        let value = self.read_uvarint()?;
        Ok(((value >> 1) as i64) ^ -((value & 1) as i64))
    }

    fn read_binary(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_uvarint()?;
        let len = usize::try_from(len)
            .map_err(|_| "parquet thrift binary length overflow".to_string())?;
        self.take(len)
    }

    fn read_string(&mut self) -> Result<String, String> {
        let raw = self.read_binary()?;
        String::from_utf8(raw.to_vec())
            .map_err(|_| "invalid UTF-8 in parquet thrift metadata".to_string())
    }

    fn read_field_header(&mut self, last_field: &mut i16) -> Result<Option<(i16, u8)>, String> {
        let byte = self.read_u8()?;
        let type_id = byte & 0x0f;
        if type_id == THRIFT_STOP {
            return Ok(None);
        }
        let delta = (byte >> 4) & 0x0f;
        let field_id = if delta != 0 {
            last_field
                .checked_add(i16::from(delta))
                .ok_or_else(|| "parquet thrift field id overflow".to_string())?
        } else {
            let raw = self.read_i32()?;
            i16::try_from(raw)
                .map_err(|_| "parquet thrift field id outside i16 range".to_string())?
        };
        *last_field = field_id;
        Ok(Some((field_id, type_id)))
    }

    fn read_list_header(&mut self) -> Result<(u8, usize), String> {
        let byte = self.read_u8()?;
        let element_type = byte & 0x0f;
        let size_nibble = (byte >> 4) & 0x0f;
        let len = if size_nibble == 15 {
            let raw = self.read_uvarint()?;
            usize::try_from(raw).map_err(|_| "parquet thrift list length overflow".to_string())?
        } else {
            usize::from(size_nibble)
        };
        Ok((element_type, len))
    }

    fn skip_collection_element(&mut self, element_type: u8, depth: usize) -> Result<(), String> {
        if element_type == THRIFT_BOOL_TRUE || element_type == THRIFT_BOOL_FALSE {
            self.read_u8()?;
            Ok(())
        } else {
            self.skip_field(element_type, depth)
        }
    }

    fn skip_field(&mut self, type_id: u8, depth: usize) -> Result<(), String> {
        if depth > 64 {
            return Err("parquet thrift nesting too deep".to_string());
        }
        match type_id {
            THRIFT_BOOL_TRUE | THRIFT_BOOL_FALSE => Ok(()),
            THRIFT_BYTE => {
                self.read_u8()?;
                Ok(())
            }
            THRIFT_I16 | THRIFT_I32 | THRIFT_I64 => {
                self.read_uvarint()?;
                Ok(())
            }
            THRIFT_DOUBLE => {
                self.take(8)?;
                Ok(())
            }
            THRIFT_BINARY => {
                self.read_binary()?;
                Ok(())
            }
            THRIFT_UUID => {
                self.take(16)?;
                Ok(())
            }
            THRIFT_STRUCT => {
                let mut last = 0i16;
                while let Some((_, nested_type)) = self.read_field_header(&mut last)? {
                    self.skip_field(nested_type, depth + 1)?;
                }
                Ok(())
            }
            THRIFT_LIST | THRIFT_SET => {
                let (element_type, len) = self.read_list_header()?;
                if len > 1_000_000 {
                    return Err("parquet thrift collection length too large".to_string());
                }
                for _ in 0..len {
                    self.skip_collection_element(element_type, depth + 1)?;
                }
                Ok(())
            }
            THRIFT_MAP => {
                let raw_len = self.read_uvarint()?;
                let len = usize::try_from(raw_len)
                    .map_err(|_| "parquet thrift map length overflow".to_string())?;
                if len == 0 {
                    return Ok(());
                }
                if len > 1_000_000 {
                    return Err("parquet thrift map length too large".to_string());
                }
                let types = self.read_u8()?;
                let key_type = (types >> 4) & 0x0f;
                let value_type = types & 0x0f;
                for _ in 0..len {
                    self.skip_collection_element(key_type, depth + 1)?;
                    self.skip_collection_element(value_type, depth + 1)?;
                }
                Ok(())
            }
            other => Err(format!("unsupported parquet thrift type {other}")),
        }
    }
}

struct ParquetSchemaElement {
    name: String,
    num_children: Option<i32>,
}

struct ParquetFileMeta {
    columns: Vec<String>,
    row_count: usize,
    partitions: Vec<String>,
}

fn read_parquet_schema_element(
    reader: &mut CompactReader<'_>,
) -> Result<ParquetSchemaElement, String> {
    let mut last = 0i16;
    let mut name: Option<String> = None;
    let mut num_children: Option<i32> = None;
    while let Some((field_id, type_id)) = reader.read_field_header(&mut last)? {
        match (field_id, type_id) {
            (4, THRIFT_BINARY) => name = Some(reader.read_string()?),
            (5, THRIFT_I32) => num_children = Some(reader.read_i32()?),
            _ => reader.skip_field(type_id, 0)?,
        }
    }
    Ok(ParquetSchemaElement {
        name: name.ok_or_else(|| "parquet schema element missing name".to_string())?,
        num_children,
    })
}

fn read_parquet_schema_list(
    reader: &mut CompactReader<'_>,
) -> Result<Vec<ParquetSchemaElement>, String> {
    let (element_type, len) = reader.read_list_header()?;
    if element_type != THRIFT_STRUCT {
        return Err("parquet schema list is not a struct list".to_string());
    }
    if len > 4096 {
        return Err("parquet schema has too many elements".to_string());
    }
    let mut elements = Vec::with_capacity(len.min(256));
    for _ in 0..len {
        elements.push(read_parquet_schema_element(reader)?);
    }
    Ok(elements)
}

fn read_parquet_key_value(
    reader: &mut CompactReader<'_>,
) -> Result<(String, Option<String>), String> {
    let mut last = 0i16;
    let mut key: Option<String> = None;
    let mut value: Option<String> = None;
    while let Some((field_id, type_id)) = reader.read_field_header(&mut last)? {
        match (field_id, type_id) {
            (1, THRIFT_BINARY) => key = Some(reader.read_string()?),
            (2, THRIFT_BINARY) => value = Some(reader.read_string()?),
            _ => reader.skip_field(type_id, 0)?,
        }
    }
    Ok((
        key.ok_or_else(|| "parquet key_value_metadata entry missing key".to_string())?,
        value,
    ))
}

fn read_parquet_key_values(
    reader: &mut CompactReader<'_>,
) -> Result<Vec<(String, Option<String>)>, String> {
    let (element_type, len) = reader.read_list_header()?;
    if element_type != THRIFT_STRUCT {
        return Err("parquet key_value_metadata is not a struct list".to_string());
    }
    if len > 1024 {
        return Err("parquet key_value_metadata has too many entries".to_string());
    }
    let mut entries = Vec::with_capacity(len.min(64));
    for _ in 0..len {
        entries.push(read_parquet_key_value(reader)?);
    }
    Ok(entries)
}

fn visit_parquet_schema(
    elements: &[ParquetSchemaElement],
    index: &mut usize,
    prefix: &[String],
    columns: &mut Vec<String>,
) -> Result<(), String> {
    let element = elements
        .get(*index)
        .ok_or_else(|| "parquet schema element list truncated".to_string())?;
    *index += 1;
    let mut path = prefix.to_vec();
    path.push(element.name.clone());
    if let Some(children) = element.num_children {
        if children < 0 {
            return Err("parquet schema node has negative child count".to_string());
        }
        for _ in 0..children {
            visit_parquet_schema(elements, index, &path, columns)?;
        }
    } else {
        columns.push(path.join("."));
    }
    Ok(())
}

fn flatten_parquet_columns(elements: &[ParquetSchemaElement]) -> Result<Vec<String>, String> {
    let root = elements
        .first()
        .ok_or_else(|| "parquet schema is empty".to_string())?;
    let child_count = root
        .num_children
        .ok_or_else(|| "parquet schema root missing num_children".to_string())?;
    if child_count < 0 {
        return Err("parquet schema root has negative child count".to_string());
    }
    let mut index = 1usize;
    let mut columns = Vec::new();
    for _ in 0..child_count {
        visit_parquet_schema(elements, &mut index, &[], &mut columns)?;
    }
    if index != elements.len() {
        return Err("parquet schema element count mismatch".to_string());
    }
    Ok(columns)
}

fn read_parquet_file_meta(bytes: &[u8]) -> Result<ParquetFileMeta, String> {
    if bytes.len() < 12
        || &bytes[..4] != PARQUET_MAGIC
        || &bytes[bytes.len() - 4..] != PARQUET_MAGIC
    {
        return Err("invalid parquet magic (expected PAR1 at both ends)".to_string());
    }
    let footer_len_pos = bytes.len() - 8;
    let footer_len = u32::from_le_bytes([
        bytes[footer_len_pos],
        bytes[footer_len_pos + 1],
        bytes[footer_len_pos + 2],
        bytes[footer_len_pos + 3],
    ]) as usize;
    let footer_start = footer_len_pos
        .checked_sub(footer_len)
        .ok_or_else(|| "parquet footer length exceeds file".to_string())?;
    if footer_start < 4 {
        return Err("parquet footer overlaps leading magic".to_string());
    }
    let mut reader = CompactReader::new(&bytes[footer_start..footer_len_pos]);
    let mut last = 0i16;
    let mut schema: Vec<ParquetSchemaElement> = Vec::new();
    let mut num_rows: Option<i64> = None;
    let mut key_values: Vec<(String, Option<String>)> = Vec::new();
    while let Some((field_id, type_id)) = reader.read_field_header(&mut last)? {
        match (field_id, type_id) {
            (2, THRIFT_LIST) => schema = read_parquet_schema_list(&mut reader)?,
            (3, THRIFT_I64) => num_rows = Some(reader.read_i64()?),
            (5, THRIFT_LIST) => key_values = read_parquet_key_values(&mut reader)?,
            _ => reader.skip_field(type_id, 0)?,
        }
    }
    if reader.pos != reader.buffer.len() {
        return Err("trailing bytes after parquet footer metadata".to_string());
    }
    let num_rows = num_rows.ok_or_else(|| "parquet footer missing num_rows".to_string())?;
    if num_rows < 0 {
        return Err("parquet footer has negative num_rows".to_string());
    }
    let columns = flatten_parquet_columns(&schema)?;
    let row_count = usize::try_from(num_rows)
        .map_err(|_| "parquet row count exceeds platform range".to_string())?;
    let mut partitions: Vec<String> = key_values
        .iter()
        .find(|(key, _)| key == PARQUET_PARTITION_KV_KEY)
        .and_then(|(_, value)| value.as_deref())
        .and_then(|text| serde_json::from_str::<Vec<Option<String>>>(text).ok())
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect();
    partitions.sort();
    partitions.dedup();
    Ok(ParquetFileMeta {
        columns,
        row_count,
        partitions,
    })
}

fn parquet_repr_display(repr: &str) -> String {
    if repr == "n" {
        return "NULL".to_string();
    }
    for prefix in ['u', 'i', 'U', 'z', 'f', 'F', 'b', 'D', 'd'] {
        if let Some(rest) = repr.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    if let Some(rest) = repr.strip_prefix('x') {
        return format!("hex:{rest}");
    }
    repr.to_string()
}

fn parquet_row_to_values(row_repr: &str, columns: &[String]) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for (index, part) in row_repr.split('\u{1f}').enumerate() {
        if let Some(column) = columns.get(index) {
            values.insert(column.clone(), parquet_repr_display(part));
        }
    }
    values
}

fn format_parquet_key(key: &str) -> String {
    match key.split_once('#') {
        Some((partition, rest)) => {
            let decoded: Vec<String> = rest.split('\u{1f}').map(parquet_repr_display).collect();
            let joined = decoded.join(",");
            if partition.is_empty() {
                joined
            } else {
                format!("{partition}:{joined}")
            }
        }
        None => key.to_string(),
    }
}

fn select_parquet_columns(
    left_columns: &[String],
    right_columns: &[String],
    projected_columns: Option<&[String]>,
) -> Vec<String> {
    let mut union: Vec<String> = left_columns.to_vec();
    for column in right_columns {
        if !union.contains(column) {
            union.push(column.clone());
        }
    }
    match projected_columns {
        Some(projected) => {
            let mut seen = BTreeSet::new();
            let mut selected = Vec::new();
            for column in projected {
                if union.contains(column) && seen.insert(column.clone()) {
                    selected.push(column.clone());
                }
            }
            selected
        }
        None => union,
    }
}

/// Compare two Apache Parquet files with optional column projection.
///
/// Schema columns and row counts are read from the Thrift `FileMetaData`
/// footer; full row comparison (including partition identity and codec
/// handling) is delegated to `diff_formats::parquet_scan::compare_parquet_bytes`
/// under a 64 MiB decoded-byte budget. Partition paths are read from the
/// standard `diffspan.partition_paths` key-value metadata entry.
///
/// When `projected_columns` is supplied, only differences in those columns are
/// emitted; differences confined to non-projected columns are filtered out.
/// Schema differences (`added_columns`, `removed_columns`) are always reported
/// from the full schema. `equivalent` requires empty schema diffs, empty
/// projected row diffs, equal row counts and equal partition sets.
///
/// # Errors
///
/// Returns a human-readable error string when either file is malformed,
/// exceeds the decoded-byte budget, or uses an unsupported compression codec.
pub fn compare_parquet_workbench(
    left_bytes: &[u8],
    right_bytes: &[u8],
    projected_columns: Option<&[String]>,
) -> Result<TabularSnapshotReport, String> {
    let left_meta = read_parquet_file_meta(left_bytes)?;
    let right_meta = read_parquet_file_meta(right_bytes)?;

    let added_columns: Vec<String> = right_meta
        .columns
        .iter()
        .filter(|column| !left_meta.columns.contains(column))
        .cloned()
        .collect();
    let removed_columns: Vec<String> = left_meta
        .columns
        .iter()
        .filter(|column| !right_meta.columns.contains(column))
        .cloned()
        .collect();
    let common_columns: Vec<String> = left_meta
        .columns
        .iter()
        .filter(|column| right_meta.columns.contains(column))
        .cloned()
        .collect();

    let key_columns: Vec<String> = common_columns
        .iter()
        .find(|column| column.eq_ignore_ascii_case("id"))
        .or_else(|| common_columns.first())
        .cloned()
        .into_iter()
        .collect();

    let compare_report = compare_parquet_bytes(
        left_bytes,
        right_bytes,
        &key_columns,
        PARQUET_MAX_DECODED_BYTES,
    )
    .map_err(|err| format!("parquet comparison error: {err:?}"))?;

    let mut groups: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    for (key, left_row, right_row) in &compare_report.row_diffs {
        let group = groups.entry(key.clone()).or_default();
        if !left_row.is_empty() {
            group.0.push(left_row.clone());
        }
        if !right_row.is_empty() {
            group.1.push(right_row.clone());
        }
    }

    let selected_columns =
        select_parquet_columns(&left_meta.columns, &right_meta.columns, projected_columns);
    let mut row_diffs = Vec::new();
    for (key, (mut left_rows, mut right_rows)) in groups {
        left_rows.sort();
        right_rows.sort();
        let row_key = format_parquet_key(&key);
        let paired = left_rows.len().min(right_rows.len());
        for (left_row, right_row) in left_rows.iter().zip(right_rows.iter()) {
            let left_values = parquet_row_to_values(left_row, &left_meta.columns);
            let right_values = parquet_row_to_values(right_row, &right_meta.columns);
            for column in &selected_columns {
                let left_value = left_values.get(column);
                let right_value = right_values.get(column);
                if left_value.is_none() && right_value.is_none() {
                    continue;
                }
                let left_text = left_value.cloned().unwrap_or_default();
                let right_text = right_value.cloned().unwrap_or_default();
                if left_text != right_text {
                    row_diffs.push(TabularRowDiff {
                        row_key: row_key.clone(),
                        column: column.clone(),
                        left_value: left_text,
                        right_value: right_text,
                    });
                }
            }
        }
        for left_row in left_rows.iter().skip(paired) {
            let values = parquet_row_to_values(left_row, &left_meta.columns);
            for column in &selected_columns {
                if let Some(value) = values.get(column) {
                    row_diffs.push(TabularRowDiff {
                        row_key: row_key.clone(),
                        column: column.clone(),
                        left_value: value.clone(),
                        right_value: String::new(),
                    });
                }
            }
        }
        for right_row in right_rows.iter().skip(paired) {
            let values = parquet_row_to_values(right_row, &right_meta.columns);
            for column in &selected_columns {
                if let Some(value) = values.get(column) {
                    row_diffs.push(TabularRowDiff {
                        row_key: row_key.clone(),
                        column: column.clone(),
                        left_value: String::new(),
                        right_value: value.clone(),
                    });
                }
            }
        }
    }

    let equivalent = added_columns.is_empty()
        && removed_columns.is_empty()
        && row_diffs.is_empty()
        && left_meta.row_count == right_meta.row_count
        && left_meta.partitions == right_meta.partitions;

    Ok(TabularSnapshotReport {
        schema_cols_left: left_meta.columns,
        schema_cols_right: right_meta.columns,
        added_columns,
        removed_columns,
        common_columns,
        row_diffs,
        equivalent,
    })
}

// ---------------------------------------------------------------------------
// 4. Unified options entrypoint
// ---------------------------------------------------------------------------

/// Caller-supplied workbench parameters for specialized multi-format dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WorkbenchFormatOptions {
    /// Per-channel tolerance for image comparison (`0` means exact).
    #[serde(default, alias = "tolerance")]
    pub image_tolerance: u8,
    /// Optional image region of interest in top-left coordinates.
    #[serde(default, alias = "roi")]
    pub image_roi: Option<ImageRoi>,
    /// Optional exact sheet-name filter for workbook comparison.
    #[serde(default, alias = "selected_sheets", alias = "sheets")]
    pub xlsx_selected_sheets: Option<Vec<String>>,
    /// Optional header name of the key column used to align workbook rows.
    #[serde(default, alias = "key_column")]
    pub xlsx_key_column: Option<String>,
    /// Optional SQLite table name; when `None` the first user table of the
    /// left snapshot is used.
    #[serde(default, alias = "table_name")]
    pub sqlite_table_name: Option<String>,
    /// Optional column projection for SQLite and Parquet row diffs.
    #[serde(default, alias = "projected")]
    pub projected_columns: Option<Vec<String>>,
}

/// Specialized report produced for a recognized workbench format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum WorkbenchReport {
    /// Image workbench report.
    Image(ImageWorkbenchReport),
    /// Excel workbook workbench report.
    Xlsx(XlsxWorkbenchReport),
    /// SQLite snapshot workbench report.
    Sqlite(TabularSnapshotReport),
    /// Parquet workbench report.
    Parquet(TabularSnapshotReport),
}

/// Result of [`compare_with_workbench_options`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkbenchCompareResult {
    /// Standard protocol response produced by `crate::compare(request)`.
    pub response: CompareResponse,
    /// Specialized format identifier (`image`, `xlsx`, `sqlite`, `parquet`)
    /// when the request was recognized for specialized dispatch.
    pub specialized_format: Option<String>,
    /// Specialized workbench report, when dispatch succeeded.
    pub report: Option<WorkbenchReport>,
    /// Specialized workbench error message, when dispatch failed. The
    /// standard `response` is still produced and remains authoritative.
    pub error: Option<String>,
}

impl WorkbenchCompareResult {
    /// Borrow the standard protocol response produced by [`crate::compare`].
    pub fn base_response(&self) -> &CompareResponse {
        &self.response
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkbenchDispatchFormat {
    Image,
    Xlsx,
    Sqlite,
    Parquet,
}

impl WorkbenchDispatchFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Xlsx => "xlsx",
            Self::Sqlite => "sqlite",
            Self::Parquet => "parquet",
        }
    }
}

fn resolve_workbench_format(request: &SdkRequest) -> Option<WorkbenchDispatchFormat> {
    if let Some(explicit) = request.format.as_deref() {
        return match explicit {
            "image" => Some(WorkbenchDispatchFormat::Image),
            "xlsx" => Some(WorkbenchDispatchFormat::Xlsx),
            "sqlite" => Some(WorkbenchDispatchFormat::Sqlite),
            "parquet" => Some(WorkbenchDispatchFormat::Parquet),
            _ => None,
        };
    }
    let scope = request.request.scope.to_ascii_lowercase();
    if scope.ends_with(".xlsx") {
        Some(WorkbenchDispatchFormat::Xlsx)
    } else if scope.ends_with(".parquet") {
        Some(WorkbenchDispatchFormat::Parquet)
    } else if scope.ends_with(".sqlite") || scope.ends_with(".sqlite3") {
        Some(WorkbenchDispatchFormat::Sqlite)
    } else if [".png", ".jpg", ".jpeg", ".bmp", ".ppm", ".qoi"]
        .iter()
        .any(|extension| scope.ends_with(extension))
    {
        Some(WorkbenchDispatchFormat::Image)
    } else {
        None
    }
}

fn request_input_bytes(request: &SdkRequest) -> Result<(Vec<u8>, Vec<u8>), String> {
    match &request.input {
        CompareInput::Inline { left, right } => {
            let left_bytes = left
                .decode()
                .map_err(|err| format!("failed to decode left input: {}", err.message))?;
            let right_bytes = right
                .decode()
                .map_err(|err| format!("failed to decode right input: {}", err.message))?;
            Ok((left_bytes, right_bytes))
        }
        CompareInput::Files {
            left_path,
            right_path,
        } => {
            let budget = request.request.limits.read_bytes;
            let left_bytes = read_request_input_file(left_path, "left", budget)?;
            let right_bytes = read_request_input_file(right_path, "right", budget)?;
            Ok((left_bytes, right_bytes))
        }
        CompareInput::LocalDirectory { .. } => Err(
            "specialized workbench dispatch is not available for local_directory inputs"
                .to_string(),
        ),
    }
}

fn read_request_input_file(path: &str, side: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|err| format!("failed to stat {side} input `{path}`: {err}"))?;
    if metadata.len() > max_bytes {
        return Err(format!(
            "{side} input `{path}` is {} bytes, which exceeds the read_bytes budget of {max_bytes} bytes",
            metadata.len()
        ));
    }
    std::fs::read(path).map_err(|err| format!("failed to read {side} input `{path}`: {err}"))
}

/// Compare one SDK request and enrich specialized formats with workbench
/// parameters.
///
/// The standard protocol response is always produced by forwarding `request`
/// verbatim to [`crate::compare`]. Independently, when the request targets
/// `image`, `xlsx`, `sqlite` or `parquet` (explicit `format` or scope file
/// extension), the decoded inline/file inputs are dispatched to the matching
/// workbench function with `options`. Specialized failures are reported in
/// `error` without altering the standard `response`.
///
/// For SQLite requests without `options.sqlite_table_name`, the first user
/// table name of the left snapshot is resolved automatically.
pub fn compare_with_workbench_options(
    request: &SdkRequest,
    options: &WorkbenchFormatOptions,
) -> WorkbenchCompareResult {
    let response = crate::compare(request);
    let Some(format) = resolve_workbench_format(request) else {
        return WorkbenchCompareResult {
            response,
            specialized_format: None,
            report: None,
            error: None,
        };
    };
    let specialized_format = Some(format.as_str().to_string());
    let (left_bytes, right_bytes) = match request_input_bytes(request) {
        Ok(bytes) => bytes,
        Err(error) => {
            return WorkbenchCompareResult {
                response,
                specialized_format,
                report: None,
                error: Some(error),
            };
        }
    };
    let outcome: Result<WorkbenchReport, String> = match format {
        WorkbenchDispatchFormat::Image => compare_images_workbench(
            &left_bytes,
            &right_bytes,
            options.image_tolerance,
            options.image_roi,
        )
        .map(WorkbenchReport::Image),
        WorkbenchDispatchFormat::Xlsx => compare_xlsx_workbench(
            &left_bytes,
            &right_bytes,
            options.xlsx_selected_sheets.as_deref(),
            options.xlsx_key_column.as_deref(),
        )
        .map(WorkbenchReport::Xlsx),
        WorkbenchDispatchFormat::Sqlite => {
            let discovered_table =
                diff_formats::sqlite_snapshot::first_sqlite_table_name(&left_bytes)
                    .unwrap_or_default();
            let table_name = options
                .sqlite_table_name
                .as_deref()
                .unwrap_or(discovered_table.as_str());
            compare_sqlite_workbench(
                &left_bytes,
                &right_bytes,
                table_name,
                options.projected_columns.as_deref(),
            )
            .map(WorkbenchReport::Sqlite)
        }
        WorkbenchDispatchFormat::Parquet => compare_parquet_workbench(
            &left_bytes,
            &right_bytes,
            options.projected_columns.as_deref(),
        )
        .map(WorkbenchReport::Parquet),
    };
    match outcome {
        Ok(report) => WorkbenchCompareResult {
            response,
            specialized_format,
            report: Some(report),
            error: None,
        },
        Err(error) => WorkbenchCompareResult {
            response,
            specialized_format,
            report: None,
            error: Some(error),
        },
    }
}

/// Alias for [`compare_with_workbench_options`] delegating with identical
/// semantics and return type.
pub fn compare_with_options(
    request: &SdkRequest,
    options: &WorkbenchFormatOptions,
) -> WorkbenchCompareResult {
    compare_with_workbench_options(request, options)
}
