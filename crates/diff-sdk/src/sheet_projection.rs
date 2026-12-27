//! Sheet projection facade: reconciliation, external sorting, in-place cell editing,
//! and CI verdict/proof assembly over the projection loaders.
#![forbid(unsafe_code)]
#![warn(missing_docs)]
use crate::ci_verdict_report::{
    compute_verdict, CiRunInput, EphemeralExecution, ItemReport, ItemVerdict, RawChildCheck,
};
use crate::proof_bundle::{assemble_proof_bundle, export_masked_view, MaskingPolicy, ProofBundle};
pub use crate::sheet_projection_loaders::{
    detect_source_format, load_projection_from_bytes, load_projection_from_path,
};
pub use crate::sheet_projection_text::decode_table_text;
pub use crate::sheet_projection_types::*;
use ca_table::detect::{detect_format, DetectOptions};
use ca_table::parse::{parse, FieldSyntax, FirstLineContains, ParseOptions};
use ca_table::regional::Regional;
use ca_table::write::cell_write;
use ca_table::Unknown;
use diff_core::compound_csv::{parse_dec, BigRat};
use diff_core::ContentRevision;
use diff_formats::xlsx::format_cell_ref;
pub use diff_formats::xlsx_write::{
    edit_xlsx_cell_in_place, XlsxCellEditResult, XlsxCellWriteKind, XlsxWriteError,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn io_error(err: impl std::fmt::Display) -> SheetProjectionError {
    SheetProjectionError::Io(err.to_string())
}

fn index_rows<'a>(
    projection: &'a SheetProjection,
    key_columns: &[String],
) -> (BTreeMap<String, &'a ProjectedRow>, Vec<String>) {
    let mut rows = BTreeMap::new();
    let mut duplicates = BTreeSet::new();
    for row in &projection.rows {
        let key = key_columns
            .iter()
            .map(|column| {
                row.cells
                    .get(column)
                    .and_then(ProjectedCell::as_comparable_str)
                    .unwrap_or("")
            })
            .collect::<Vec<_>>()
            .join("\u{1f}");
        if rows.insert(key.clone(), row).is_some() {
            duplicates.insert(key);
        }
    }
    (rows, duplicates.into_iter().collect())
}

fn duplicate_diff(key: &str, left_side: bool) -> ProjectedCellDiff {
    let (l, r, reason) = if left_side {
        (
            "duplicate_key",
            "present",
            "duplicate key in left projection",
        )
    } else {
        (
            "present",
            "duplicate_key",
            "duplicate key in right projection",
        )
    };
    ProjectedCellDiff {
        key: key.to_string(),
        column: "*".to_string(),
        left_kind: l.to_string(),
        right_kind: r.to_string(),
        left_value: None,
        right_value: None,
        reason: reason.to_string(),
    }
}

fn to_bigrat(text: &str, regional: &Regional) -> Option<BigRat> {
    parse_dec(&normalize_regional_number(text, regional)?)
}

fn kind_pair(left: &ProjectedCell, right: &ProjectedCell) -> String {
    format!(
        "{} vs {}",
        left.distinct_kind_label(),
        right.distinct_kind_label()
    )
}

fn compare_cells(
    left: &ProjectedCell,
    right: &ProjectedCell,
    treat_missing_as_null: bool,
    tolerance: Option<&BigRat>,
    left_regional: &Regional,
    right_regional: &Regional,
) -> Option<String> {
    match (left, right) {
        (ProjectedCell::Missing, ProjectedCell::Missing)
        | (ProjectedCell::Null, ProjectedCell::Null) => None,
        (ProjectedCell::Missing, ProjectedCell::Null)
        | (ProjectedCell::Null, ProjectedCell::Missing) => {
            if treat_missing_as_null {
                None
            } else {
                Some(kind_pair(left, right))
            }
        }
        (ProjectedCell::Text(a), ProjectedCell::Text(b)) => {
            if let (Some(ra), Some(rb)) =
                (to_bigrat(a, left_regional), to_bigrat(b, right_regional))
            {
                let equal =
                    tolerance.map_or_else(|| ra.eq_rat(&rb), |tol| ra.sub(&rb).abs().le(tol));
                if equal {
                    None
                } else if tolerance.is_some() {
                    Some("numeric difference exceeds tolerance".to_string())
                } else {
                    Some("numeric values differ".to_string())
                }
            } else if a != b {
                Some("text values differ".to_string())
            } else {
                None
            }
        }
        _ => Some(kind_pair(left, right)),
    }
}

fn is_workbook_format(format: TableSourceFormat) -> bool {
    matches!(
        format,
        TableSourceFormat::Xlsx
            | TableSourceFormat::Xls
            | TableSourceFormat::Xlsb
            | TableSourceFormat::Ods
    )
}

fn visibility_label(visibility: SheetVisibility) -> &'static str {
    match visibility {
        SheetVisibility::Visible => "visible",
        SheetVisibility::Hidden => "hidden",
        SheetVisibility::VeryHidden => "veryHidden",
    }
}

/// Reconcile two projections by key columns using exact `BigRat` numerics.
/// # Errors
/// [`SheetProjectionError::MissingColumn`] for empty/absent key columns;
/// [`SheetProjectionError::InvalidTolerance`] for a bad tolerance.
pub fn reconcile_projections(
    left: &SheetProjection,
    right: &SheetProjection,
    opts: &ProjectionDiffOptions,
) -> Result<ProjectionReconcileReport, SheetProjectionError> {
    if opts.key_columns.is_empty() {
        return Err(SheetProjectionError::MissingColumn(
            "key_columns".to_string(),
        ));
    }
    if let Some(column) = opts
        .key_columns
        .iter()
        .find(|c| !left.headers.contains(*c) || !right.headers.contains(*c))
    {
        return Err(SheetProjectionError::MissingColumn(column.clone()));
    }
    let tolerance = match &opts.numeric_tolerance {
        Some(raw) => Some(
            parse_dec(raw.trim())
                .ok_or_else(|| SheetProjectionError::InvalidTolerance(raw.clone()))?,
        ),
        None => None,
    };
    let (left_rows, left_dups) = index_rows(left, &opts.key_columns);
    let (right_rows, right_dups) = index_rows(right, &opts.key_columns);
    let mut cell_diffs: Vec<ProjectedCellDiff> = left_dups
        .iter()
        .map(|key| duplicate_diff(key, true))
        .chain(right_dups.iter().map(|key| duplicate_diff(key, false)))
        .collect();
    let key_set: BTreeSet<&str> = opts.key_columns.iter().map(String::as_str).collect();
    let columns: BTreeSet<&str> = left
        .headers
        .iter()
        .chain(right.headers.iter())
        .map(String::as_str)
        .filter(|column| !key_set.contains(column))
        .collect();
    let both_workbooks =
        is_workbook_format(left.source_format) && is_workbook_format(right.source_format);
    for (key, left_row) in &left_rows {
        let Some(right_row) = right_rows.get(key) else {
            continue;
        };
        for &column in &columns {
            let left_cell = left_row
                .cells
                .get(column)
                .unwrap_or(&ProjectedCell::Missing);
            let right_cell = right_row
                .cells
                .get(column)
                .unwrap_or(&ProjectedCell::Missing);
            let left_formula = left_row.formulas.get(column);
            let right_formula = right_row.formulas.get(column);
            if both_workbooks && left_formula != right_formula {
                let (left_kind, right_kind, reason, left_value, right_value) =
                    match (left_formula, right_formula) {
                        (Some(lf), Some(rf)) => (
                            "formula",
                            "formula",
                            "formula changed".to_string(),
                            Some(lf.to_string()),
                            Some(rf.to_string()),
                        ),
                        (Some(lf), None) => (
                            "formula",
                            "value",
                            "formula replaced by static value".to_string(),
                            Some(lf.to_string()),
                            right_cell.as_comparable_str().map(str::to_string),
                        ),
                        (None, Some(rf)) => (
                            "value",
                            "formula",
                            "static value replaced by formula".to_string(),
                            left_cell.as_comparable_str().map(str::to_string),
                            Some(rf.to_string()),
                        ),
                        (None, None) => unreachable!("formula mismatch requires a formula"),
                    };
                cell_diffs.push(ProjectedCellDiff {
                    key: key.clone(),
                    column: column.to_string(),
                    left_kind: left_kind.to_string(),
                    right_kind: right_kind.to_string(),
                    left_value,
                    right_value,
                    reason,
                });
                continue;
            }
            if let Some(reason) = compare_cells(
                left_cell,
                right_cell,
                opts.treat_missing_as_null,
                tolerance.as_ref(),
                &left.regional,
                &right.regional,
            ) {
                cell_diffs.push(ProjectedCellDiff {
                    key: key.clone(),
                    column: column.to_string(),
                    reason,
                    left_kind: left_cell.distinct_kind_label().to_string(),
                    right_kind: right_cell.distinct_kind_label().to_string(),
                    left_value: left_cell.as_comparable_str().map(str::to_string),
                    right_value: right_cell.as_comparable_str().map(str::to_string),
                });
            }
        }
    }
    if both_workbooks && left.visibility != right.visibility {
        let left_label = visibility_label(left.visibility);
        let right_label = visibility_label(right.visibility);
        cell_diffs.push(ProjectedCellDiff {
            key: String::new(),
            column: "__sheet_visibility__".to_string(),
            left_kind: left_label.to_string(),
            right_kind: right_label.to_string(),
            left_value: Some(left_label.to_string()),
            right_value: Some(right_label.to_string()),
            reason: format!("sheet visibility changed: {left_label} -> {right_label}"),
        });
    }
    let left_only_keys: Vec<String> = left_rows
        .keys()
        .filter(|key| !right_rows.contains_key(*key))
        .cloned()
        .collect();
    let right_only_keys: Vec<String> = right_rows
        .keys()
        .filter(|key| !left_rows.contains_key(*key))
        .cloned()
        .collect();
    let matched_rows = left_rows
        .keys()
        .filter(|k| right_rows.contains_key(*k))
        .count();
    let equivalent =
        left_only_keys.is_empty() && right_only_keys.is_empty() && cell_diffs.is_empty();
    Ok(ProjectionReconcileReport {
        left_format: left.source_format,
        right_format: right.source_format,
        key_columns: opts.key_columns.clone(),
        matched_rows,
        left_only_keys,
        right_only_keys,
        cell_diffs,
        equivalent,
    })
}

/// Externally sort a CSV file by key columns; returns sorted raw payloads (header
/// excluded), spill count, and peak temp bytes. Errors: [`SheetProjectionError`]
/// for empty keys, uncreatable `temp_dir`, I/O/parse failures, or spill budget.
pub fn external_sort_delimited_file(
    input_path: &Path,
    key_fields: &[String],
    in_memory_budget_bytes: usize,
    temp_budget_bytes: u64,
    temp_dir: &Path,
) -> Result<(Vec<String>, usize, u64), SheetProjectionError> {
    if key_fields.is_empty() {
        return Err(SheetProjectionError::Decode(
            "key_fields must not be empty".to_string(),
        ));
    }
    std::fs::create_dir_all(temp_dir).map_err(io_error)?;
    #[cfg(feature = "directory")]
    {
        let mut reader = std::fs::File::open(input_path).map_err(io_error)?;
        let budget = diff_local::stream_sort::SortBudget {
            read_chunk_bytes: 4096,
            max_line_bytes: 256 * 1024,
            max_in_memory_bytes: in_memory_budget_bytes,
            max_temp_bytes: temp_budget_bytes,
        };
        let (records, stats) = diff_local::stream_sort::external_merge_sort(
            &mut reader,
            diff_local::stream_sort::RecordFormat::Csv,
            key_fields,
            &budget,
            temp_dir,
        )
        .map_err(|err| SheetProjectionError::Io(format!("{err:?}")))?;
        Ok((
            records.into_iter().map(|r| r.payload).collect(),
            stats.spill_files_created,
            stats.temp_bytes_peak,
        ))
    }
    #[cfg(not(feature = "directory"))]
    {
        fallback::sort_delimited_fallback(
            input_path,
            key_fields,
            in_memory_budget_bytes,
            temp_budget_bytes,
            temp_dir,
        )
    }
}

#[cfg(not(feature = "directory"))]
mod fallback {
    use super::{io_error, SheetProjectionError};
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    use std::fs::{self, File};
    use std::io::{BufRead, BufReader};
    use std::path::{Path, PathBuf};

    type FallbackResult<T> = Result<T, SheetProjectionError>;

    fn split_fields(line: &str) -> Vec<String> {
        let mut reader = csv::ReaderBuilder::new()
            .has_headers(false)
            .flexible(true)
            .from_reader(line.as_bytes());
        reader
            .records()
            .next()
            .and_then(Result::ok)
            .map(|r| r.iter().map(str::to_string).collect())
            .unwrap_or_default()
    }

    fn spill_chunk(
        chunk: &mut Vec<(String, String, u64)>,
        temp_dir: &Path,
        budget: u64,
        peak: &mut u64,
        spills: &mut Vec<PathBuf>,
    ) -> FallbackResult<()> {
        chunk.sort_by(|a, b| (a.0.as_str(), a.2).cmp(&(b.0.as_str(), b.2)));
        let encoded: String = chunk
            .iter()
            .map(|item| serde_json::to_string(item).map(|text| text + "\n"))
            .collect::<Result<String, _>>()
            .map_err(io_error)?;
        *peak += encoded.len() as u64;
        if *peak > budget {
            return Err(SheetProjectionError::Io(format!(
                "temporary spill budget exceeded: {} > {budget}",
                *peak
            )));
        }
        let path = temp_dir.join(format!(
            "diffspan-sort-{}-{}.run",
            std::process::id(),
            spills.len()
        ));
        spills.push(path.clone());
        fs::write(path, encoded.as_bytes()).map_err(io_error)?;
        chunk.clear();
        Ok(())
    }

    fn read_run(reader: &mut BufReader<File>) -> FallbackResult<Option<(String, String, u64)>> {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(io_error)? == 0 {
            return Ok(None);
        }
        Ok(Some(
            serde_json::from_str(line.trim_end_matches(['\r', '\n'])).map_err(io_error)?,
        ))
    }

    pub(super) fn sort_delimited_fallback(
        input: &Path,
        keys: &[String],
        mem_budget: usize,
        temp_budget: u64,
        temp_dir: &Path,
    ) -> FallbackResult<(Vec<String>, usize, u64)> {
        let mut reader = BufReader::new(File::open(input).map_err(io_error)?);
        let (mut columns, mut chunk) = (None::<Vec<usize>>, Vec::<(String, String, u64)>::new());
        let (mut chunk_bytes, mut temp_peak, mut offset) = (0usize, 0u64, 0u64);
        let mut spills: Vec<PathBuf> = Vec::new();
        let sorted = (|| -> FallbackResult<Vec<String>> {
            let mut line = String::new();
            loop {
                line.clear();
                let read = reader.read_line(&mut line).map_err(io_error)?;
                if read == 0 {
                    break;
                }
                let start = offset;
                offset += read as u64;
                let record = line.strip_suffix('\n').unwrap_or(&line);
                let record = record.strip_suffix('\r').unwrap_or(record);
                if record.is_empty() {
                    continue;
                }
                let fields = split_fields(record);
                if columns.is_none() {
                    columns = Some(
                        keys.iter()
                            .map(|key| {
                                fields
                                    .iter()
                                    .position(|name| name == key)
                                    .unwrap_or(usize::MAX)
                            })
                            .collect(),
                    );
                    continue;
                }
                let mut key = String::new();
                for &i in columns.iter().flatten() {
                    let v = if i == usize::MAX {
                        ""
                    } else {
                        fields.get(i).map(String::as_str).unwrap_or("")
                    };
                    key.push_str(&format!("{}:{}|", v.len(), v));
                }
                chunk_bytes += key.len() + record.len() + 16;
                chunk.push((key, record.to_string(), start));
                if chunk_bytes > mem_budget {
                    spill_chunk(
                        &mut chunk,
                        temp_dir,
                        temp_budget,
                        &mut temp_peak,
                        &mut spills,
                    )?;
                    chunk_bytes = 0;
                }
            }
            if spills.is_empty() {
                chunk.sort_by(|a, b| (a.0.as_str(), a.2).cmp(&(b.0.as_str(), b.2)));
                return Ok(chunk.into_iter().map(|(_, payload, _)| payload).collect());
            }
            if !chunk.is_empty() {
                spill_chunk(
                    &mut chunk,
                    temp_dir,
                    temp_budget,
                    &mut temp_peak,
                    &mut spills,
                )?;
            }
            let mut readers: Vec<BufReader<File>> = spills
                .iter()
                .map(|p| File::open(p).map(BufReader::new).map_err(io_error))
                .collect::<FallbackResult<_>>()?;
            let mut heap: BinaryHeap<Reverse<(String, u64, usize, String)>> = BinaryHeap::new();
            for (source, reader) in readers.iter_mut().enumerate() {
                if let Some((key, payload, offset)) = read_run(reader)? {
                    heap.push(Reverse((key, offset, source, payload)));
                }
            }
            let mut out = Vec::new();
            while let Some(Reverse((_, _, source, payload))) = heap.pop() {
                out.push(payload);
                if let Some((key, payload, offset)) = read_run(&mut readers[source])? {
                    heap.push(Reverse((key, offset, source, payload)));
                }
            }
            Ok(out)
        })();
        for path in &spills {
            let _ = fs::remove_file(path);
        }
        let spill_count = spills.len();
        sorted.map(|payloads| (payloads, spill_count, temp_peak))
    }
}

/// Receipt describing a verified pre-write backup of a source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreWriteBackupReceipt {
    /// Path to the verified backup copy.
    pub backup_path: PathBuf,
    /// Path to the source file that was backed up.
    pub source_path: PathBuf,
    /// Content digest of the source bytes captured in the backup.
    pub original_digest: ContentRevision,
    /// Number of bytes captured in the backup.
    pub bytes: u64,
    /// Whether the backup was read back and verified against the original digest.
    pub verified: bool,
}

/// Result of an in-place spreadsheet cell edit together with its backup receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpreadsheetEditWithBackup {
    /// The backend-specific edit outcome.
    pub outcome: SpreadsheetEditOutcome,
    /// Receipt proving a verified pre-write backup was created.
    pub backup_receipt: PreWriteBackupReceipt,
}

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

fn check_regular_non_symlink(path: &Path) -> Result<fs::Metadata, SheetProjectionError> {
    let metadata = fs::symlink_metadata(path).map_err(|err| {
        SheetProjectionError::Write(format!("failed to inspect {}: {err}", path.display()))
    })?;
    if metadata.file_type().is_symlink() {
        return Err(SheetProjectionError::Write(format!(
            "refusing to write through symlink: {}",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(SheetProjectionError::Write(format!(
                "refusing to write through reparse point: {}",
                path.display()
            )));
        }
    }
    if !metadata.file_type().is_file() {
        return Err(SheetProjectionError::Write(format!(
            "refusing to write non-regular file: {}",
            path.display()
        )));
    }
    Ok(metadata)
}

/// Create and verify a pre-write backup of `file_path`.
///
/// The backup directory defaults to `.diffspan_prewrite_backups` next to the
/// source file when `backup_dir` is `None`.
///
/// # Errors
///
/// Returns [`SheetProjectionError::Write`] when the source is not a regular
/// non-symlink file, the backup directory is unsafe, or the backup cannot be
/// written and read back identically.
pub fn ensure_pre_write_backup(
    file_path: &Path,
    backup_dir: Option<&Path>,
) -> Result<PreWriteBackupReceipt, SheetProjectionError> {
    check_regular_non_symlink(file_path)?;
    let raw = fs::read(file_path).map_err(io_error)?;
    let original_digest = ContentRevision::of_bytes(&raw);

    let dir = backup_dir.map(PathBuf::from).unwrap_or_else(|| {
        file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(".diffspan_prewrite_backups")
    });

    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SheetProjectionError::Write(format!(
                    "backup directory is not a real directory: {}",
                    dir.display()
                )));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err(SheetProjectionError::Write(format!(
                        "backup directory is a reparse point: {}",
                        dir.display()
                    )));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(SheetProjectionError::Write(err.to_string())),
    }

    fs::create_dir_all(&dir).map_err(|err| SheetProjectionError::Write(err.to_string()))?;

    let file_name = file_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("sheet");
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    let pid = std::process::id();
    let backup_path = dir.join(format!("{file_name}.{unix_ms}.{pid}.{seq}.bak"));

    let mut backup_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&backup_path)
        .map_err(|err| SheetProjectionError::Write(err.to_string()))?;
    if let Err(err) = backup_file
        .write_all(&raw)
        .and_then(|()| backup_file.sync_all())
    {
        drop(backup_file);
        let _ = fs::remove_file(&backup_path);
        return Err(SheetProjectionError::Write(err.to_string()));
    }
    drop(backup_file);

    let readback = match fs::read(&backup_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = fs::remove_file(&backup_path);
            return Err(SheetProjectionError::Write(err.to_string()));
        }
    };
    if readback != raw || ContentRevision::of_bytes(&readback) != original_digest {
        let _ = fs::remove_file(&backup_path);
        return Err(SheetProjectionError::Write(format!(
            "pre-write backup verification failed for {}",
            backup_path.display()
        )));
    }

    Ok(PreWriteBackupReceipt {
        backup_path,
        source_path: file_path.to_path_buf(),
        original_digest,
        bytes: raw.len() as u64,
        verified: true,
    })
}

/// Restore a source file from a verified pre-write backup receipt.
///
/// # Errors
///
/// Returns [`SheetProjectionError::Write`] when the receipt is unverified, the
/// backup digest does not match, the backup or source is unsafe, or the atomic
/// restore fails verification.
pub fn restore_from_pre_write_backup(
    receipt: &PreWriteBackupReceipt,
) -> Result<(), SheetProjectionError> {
    if !receipt.verified {
        return Err(SheetProjectionError::Write(
            "pre-write backup receipt is not verified".to_string(),
        ));
    }
    check_regular_non_symlink(&receipt.backup_path)?;
    let backup_bytes = fs::read(&receipt.backup_path).map_err(io_error)?;
    if ContentRevision::of_bytes(&backup_bytes) != receipt.original_digest {
        return Err(SheetProjectionError::Write(format!(
            "pre-write backup digest mismatch: {}",
            receipt.backup_path.display()
        )));
    }

    match fs::symlink_metadata(&receipt.source_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(SheetProjectionError::Write(format!(
                    "refusing to restore over non-regular file: {}",
                    receipt.source_path.display()
                )));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err(SheetProjectionError::Write(format!(
                        "refusing to restore over reparse point: {}",
                        receipt.source_path.display()
                    )));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(SheetProjectionError::Write(err.to_string())),
    }

    atomic_write_and_verify(&receipt.source_path, &backup_bytes)?;
    Ok(())
}

fn unique_sibling_path(file_path: &Path, suffix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    let pid = std::process::id();
    let base = file_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("sheet");
    let name = format!("{base}.{unix_ms}.{pid}.{seq}.{suffix}");
    match file_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

fn atomic_write_and_verify(
    file_path: &Path,
    output: &[u8],
) -> Result<ContentRevision, SheetProjectionError> {
    let existing = match fs::symlink_metadata(file_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(SheetProjectionError::Write(format!(
                    "refusing to replace non-regular file: {}",
                    file_path.display()
                )));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err(SheetProjectionError::Write(format!(
                        "refusing to replace reparse point: {}",
                        file_path.display()
                    )));
                }
            }
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(SheetProjectionError::Write(err.to_string())),
    };

    let expected = ContentRevision::of_bytes(output);
    let tmp_path = unique_sibling_path(file_path, "tmp");
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| SheetProjectionError::Write(err.to_string()))?;
    if let Err(err) = tmp_file
        .write_all(output)
        .and_then(|()| tmp_file.sync_all())
    {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SheetProjectionError::Write(err.to_string()));
    }
    drop(tmp_file);

    let bak_path = unique_sibling_path(file_path, "bak");
    let mut moved_original = false;
    if existing {
        if let Err(err) = fs::rename(file_path, &bak_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SheetProjectionError::Write(err.to_string()));
        }
        moved_original = true;
    }
    if let Err(err) = fs::rename(&tmp_path, file_path) {
        if moved_original {
            let _ = fs::rename(&bak_path, file_path);
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(SheetProjectionError::Write(err.to_string()));
    }

    let verified = match fs::read(file_path) {
        Ok(readback) => readback == output && ContentRevision::of_bytes(&readback) == expected,
        Err(_) => false,
    };
    if !verified {
        let _ = fs::remove_file(file_path);
        if moved_original {
            let _ = fs::rename(&bak_path, file_path);
        }
        return Err(SheetProjectionError::Write(format!(
            "post-write verification failed for {}",
            file_path.display()
        )));
    }
    if moved_original {
        let _ = fs::remove_file(&bak_path);
    }
    Ok(expected)
}

/// Splice one cell's byte range in a delimited or fixed-width file in place,
/// preserving every other byte, quoting, line ending, and a UTF-8 BOM.
/// # Errors
/// [`SheetProjectionError::Io`], [`Decode`](SheetProjectionError::Decode), or
/// [`Write`](SheetProjectionError::Write).
pub fn edit_single_cell_in_place(
    file_path: &Path,
    row: usize,
    column: usize,
    new_value: &str,
    syntax_override: Option<FieldSyntax>,
) -> Result<InPlaceEditResult, SheetProjectionError> {
    edit_single_cell_in_place_with_backup(file_path, None, row, column, new_value, syntax_override)
        .map(|(result, _)| result)
}

/// Splice one cell's byte range in place while creating a mandatory verified
/// pre-write backup and atomically replacing the source file.
///
/// # Errors
///
/// [`SheetProjectionError::Io`], [`Decode`](SheetProjectionError::Decode), or
/// [`Write`](SheetProjectionError::Write).
pub fn edit_single_cell_in_place_with_backup(
    file_path: &Path,
    backup_dir: Option<&Path>,
    row: usize,
    column: usize,
    new_value: &str,
    syntax_override: Option<FieldSyntax>,
) -> Result<(InPlaceEditResult, PreWriteBackupReceipt), SheetProjectionError> {
    check_regular_non_symlink(file_path)?;
    let raw = fs::read(file_path).map_err(io_error)?;
    let bom_len = if raw.starts_with(b"\xEF\xBB\xBF") {
        3
    } else {
        0
    };
    let body = std::str::from_utf8(&raw[bom_len..])
        .map_err(|err| SheetProjectionError::Decode(err.to_string()))?;
    let syntax =
        syntax_override.unwrap_or_else(|| detect_format(body, &DetectOptions::default()).syntax);
    let parse_opts = ParseOptions {
        syntax,
        first_line_contains: FirstLineContains::Detect,
        unknown: Unknown::new(),
    };
    let table =
        parse(body, &parse_opts).map_err(|err| SheetProjectionError::Decode(err.to_string()))?;
    let edit = cell_write(&table, &parse_opts, row, column, new_value)
        .map_err(|err| SheetProjectionError::Write(err.to_string()))?;
    let start = bom_len + edit.range.start;
    let end = bom_len + edit.range.end;
    let mut output = Vec::with_capacity(raw.len() - (end - start) + edit.text.len());
    output.extend_from_slice(&raw[..start]);
    output.extend_from_slice(edit.text.as_bytes());
    output.extend_from_slice(&raw[end..]);

    let backup_receipt = ensure_pre_write_backup(file_path, backup_dir)?;
    atomic_write_and_verify(file_path, &output)?;

    Ok((
        InPlaceEditResult {
            edited_range_start: start,
            edited_range_end: end,
            replacement_text: edit.text,
            bytes_before: raw.len(),
            bytes_after: output.len(),
        },
        backup_receipt,
    ))
}

/// Outcome returned by [`edit_spreadsheet_cell_in_place`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpreadsheetEditOutcome {
    /// Surgical OOXML `.xlsx`/`.xlsm` cell writeback result.
    Xlsx(XlsxCellEditResult),
    /// In-place byte-range edit result for a UTF-8 delimited text table.
    TextTable(InPlaceEditResult),
}

/// Dispatch an in-place single-cell edit to the appropriate format backend.
///
/// - `.xlsx` and `.xlsm` workbooks are edited surgically via
///   [`edit_xlsx_cell_in_place`]. When `cell_ref` is `None`, `(row, column)` must
///   both be supplied as **1-based** Excel coordinates (formatted via
///   `diff_formats::xlsx::format_cell_ref`).
/// - UTF-8 delimited text tables (`.csv`, `.tsv`, `.tab`, `.txt`) are edited via
///   [`edit_single_cell_in_place`]. `row` and `column` must both be supplied as
///   **0-based** data-row and column indices (header row excluded).
/// - Legacy/columnar binary formats (`.xls`, `.xlsb`, `.ods`, `.parquet`, `.pq`)
///   and other unsupported containers are rejected with
///   [`SheetProjectionError::Write`].
///
/// # Errors
///
/// Returns [`SheetProjectionError::Write`] for unsupported formats or missing
/// coordinates, and propagates backend errors from [`edit_xlsx_cell_in_place`] or
/// [`edit_single_cell_in_place`].
pub fn edit_spreadsheet_cell_in_place(
    file_path: &Path,
    sheet_name: Option<&str>,
    cell_ref: Option<&str>,
    row: Option<usize>,
    column: Option<usize>,
    new_value: &str,
    force_formula: bool,
) -> Result<SpreadsheetEditOutcome, SheetProjectionError> {
    edit_spreadsheet_cell_with_backup(
        file_path,
        None,
        sheet_name,
        cell_ref,
        row,
        column,
        new_value,
        force_formula,
    )
    .map(|result| result.outcome)
}

/// Dispatch an in-place single-cell edit while creating a mandatory verified
/// pre-write backup.
///
/// Format and coordinate validation happens before any backup is created, so
/// unsupported extensions fail without touching the filesystem.
///
/// # Errors
///
/// Returns [`SheetProjectionError::Write`] for unsupported formats, missing
/// coordinates, backup failures, or backend write errors, and propagates
/// backend decode/IO errors.
#[allow(clippy::too_many_arguments)]
pub fn edit_spreadsheet_cell_with_backup(
    file_path: &Path,
    backup_dir: Option<&Path>,
    sheet_name: Option<&str>,
    cell_ref: Option<&str>,
    row: Option<usize>,
    column: Option<usize>,
    new_value: &str,
    force_formula: bool,
) -> Result<SpreadsheetEditWithBackup, SheetProjectionError> {
    let ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "xlsx" | "xlsm" => {
            let owned_ref;
            let target_ref = if let Some(r) = cell_ref {
                r
            } else if let (Some(r), Some(c)) = (row, column) {
                if r == 0 || c == 0 {
                    return Err(SheetProjectionError::Write(
                        "xlsx row and column coordinates must be 1-based (>= 1)".to_string(),
                    ));
                }
                owned_ref = format_cell_ref(r, c);
                owned_ref.as_str()
            } else {
                return Err(SheetProjectionError::Write(
                    "xlsx edit requires either cell_ref or 1-based row and column".to_string(),
                ));
            };
            check_regular_non_symlink(file_path)?;
            let backup_receipt = ensure_pre_write_backup(file_path, backup_dir)?;
            let result =
                edit_xlsx_cell_in_place(file_path, sheet_name, target_ref, new_value, force_formula)
                    .map_err(|err| SheetProjectionError::Write(err.to_string()))?;
            Ok(SpreadsheetEditWithBackup {
                outcome: SpreadsheetEditOutcome::Xlsx(result),
                backup_receipt,
            })
        }
        "xls" | "xlsb" | "ods" | "parquet" | "pq" => Err(SheetProjectionError::Write(format!(
            "unsupported_writeback_format: in-place cell editing is not supported for .{ext} files"
        ))),
        "csv" | "tsv" | "tab" | "txt" => {
            let (Some(r), Some(c)) = (row, column) else {
                return Err(SheetProjectionError::Write(
                    "delimited text table edit requires 0-based row and column indices".to_string(),
                ));
            };
            let (result, backup_receipt) = edit_single_cell_in_place_with_backup(
                file_path,
                backup_dir,
                r,
                c,
                new_value,
                None,
            )?;
            Ok(SpreadsheetEditWithBackup {
                outcome: SpreadsheetEditOutcome::TextTable(result),
                backup_receipt,
            })
        }
        other => Err(SheetProjectionError::Write(format!(
            "unsupported_writeback_format: in-place cell editing is not supported for .{other} files"
        ))),
    }
}

/// Build a reconciliation CI verdict, sealed proof bundle, and masked view for
/// `report`; row-pairing and cell checks carry the report digest as evidence.
pub fn build_reconcile_verdict_and_proof(
    report: &ProjectionReconcileReport,
    proof_bundle: &ProofBundle,
    policy: &MaskingPolicy,
) -> SheetReconcileReceipt {
    let row_passed = report.left_only_keys.is_empty() && report.right_only_keys.is_empty();
    let cell_passed = report.cell_diffs.is_empty();
    let row_reason = if !row_passed {
        Some(format!(
            "left-only keys: {}, right-only keys: {}",
            report.left_only_keys.len(),
            report.right_only_keys.len()
        ))
    } else {
        None
    };
    let cell_reason = if cell_passed {
        None
    } else {
        Some(format!("{} cell differences", report.cell_diffs.len()))
    };
    let check = |id: &str, name: &str, passed: bool, reason: Option<String>| RawChildCheck {
        id: id.to_string(),
        name: name.to_string(),
        ran: true,
        passed,
        failure_reason: reason,
    };
    let digest = ContentRevision::of_bytes(&serde_json::to_vec(report).unwrap_or_default());
    let item = ItemReport {
        id: "sheet_projection_reconcile".to_string(),
        name: "sheet projection reconciliation".to_string(),
        verdict: if report.equivalent {
            ItemVerdict::Pass
        } else {
            ItemVerdict::Regression
        },
        checks: vec![
            check(
                "row_pairing",
                "row pairing by key columns",
                row_passed,
                row_reason,
            ),
            check(
                "cell_reconciliation",
                "cell reconciliation",
                cell_passed,
                cell_reason,
            ),
        ],
        effective_rules: None,
        result_digest: Some(digest.as_str().to_string()),
        ephemeral: EphemeralExecution::default(),
    };
    let verdict = compute_verdict(&CiRunInput {
        raw_child_exit: 0,
        raw_child_stdout: String::new(),
        raw_child_stderr: String::new(),
        child_failed: false,
        child_failure_reason: None,
        items: vec![item],
    });
    let sealed = assemble_proof_bundle(proof_bundle);
    let masked_view = export_masked_view(policy, &sealed);
    SheetReconcileReceipt {
        verdict,
        proof_bundle: sealed,
        masked_view,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn projection(regional: Regional, amount: &str) -> SheetProjection {
        let cells: BTreeMap<String, ProjectedCell> = BTreeMap::from([
            ("id".into(), ProjectedCell::Text("1".into())),
            ("amount".into(), ProjectedCell::Text(amount.into())),
        ]);
        let row = ProjectedRow {
            row_index: 0,
            source_locator: "row:0".into(),
            cells,
            formulas: BTreeMap::new(),
        };
        SheetProjection {
            source_format: TableSourceFormat::Csv,
            table_name: "sheet".into(),
            available_containers: vec!["sheet".into()],
            headers: vec!["id".into(), "amount".into()],
            regional,
            visibility: SheetVisibility::Visible,
            container_visibility: BTreeMap::new(),
            rows: vec![row],
        }
    }

    #[test]
    fn smoke_reconcile_big_integer_and_regional_decimal() {
        let huge = "123456789012345678901234567890";
        let opts = ProjectionDiffOptions {
            key_columns: vec!["id".into()],
            numeric_tolerance: None,
            treat_missing_as_null: false,
        };
        let left = projection(Regional::dot_decimal(), huge);
        let right = projection(Regional::comma_decimal(), huge);
        let report = reconcile_projections(&left, &right, &opts).unwrap();
        assert!(report.equivalent && report.matched_rows == 1);
        let left = projection(Regional::dot_decimal(), "1234.56");
        let right = projection(Regional::comma_decimal(), "1.234,56");
        assert!(
            reconcile_projections(&left, &right, &opts)
                .unwrap()
                .equivalent
        );
    }

    fn unique_test_dir(tag: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "diffspan_{tag}_{}_{}_{}",
            std::process::id(),
            millis,
            seq
        ))
    }

    fn write_minimal_xlsx(path: &std::path::Path) {
        use std::io::Write as _;
        let file = std::fs::File::create(path).unwrap();
        let mut archive = zip::ZipWriter::new(file);
        let entries = [
            (
                "[Content_Types].xml",
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>"#,
            ),
            (
                "_rels/.rels",
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#,
            ),
            (
                "xl/workbook.xml",
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>old</t></is></c></row></sheetData></worksheet>"#,
            ),
            (
                "xl/styles.xml",
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="1"><fill><patternFill patternType="none"/></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs></styleSheet>"#,
            ),
        ];
        for (name, body) in entries {
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            archive.start_file(name, options).unwrap();
            archive.write_all(body.as_bytes()).unwrap();
        }
        archive.finish().unwrap();
    }

    #[test]
    fn pre_write_backup_csv_and_xlsx_created_verified_and_restorable() {
        let root = unique_test_dir("prewrite_backup_ok");
        std::fs::create_dir_all(&root).unwrap();

        let csv = root.join("data.csv");
        let csv_before = b"id,value\n1,old\n".to_vec();
        std::fs::write(&csv, &csv_before).unwrap();
        let csv_edit = edit_spreadsheet_cell_with_backup(
            &csv,
            None,
            None,
            None,
            Some(0),
            Some(1),
            "new",
            false,
        )
        .unwrap();
        assert!(csv_edit.backup_receipt.verified);
        assert_eq!(csv_edit.backup_receipt.bytes, csv_before.len() as u64);
        assert_eq!(
            csv_edit.backup_receipt.original_digest,
            diff_core::ContentRevision::of_bytes(&csv_before)
        );
        assert_eq!(
            std::fs::read(&csv_edit.backup_receipt.backup_path).unwrap(),
            csv_before
        );
        assert_ne!(std::fs::read(&csv).unwrap(), csv_before);
        restore_from_pre_write_backup(&csv_edit.backup_receipt).unwrap();
        assert_eq!(std::fs::read(&csv).unwrap(), csv_before);

        let xlsx = root.join("book.xlsx");
        write_minimal_xlsx(&xlsx);
        let xlsx_before = std::fs::read(&xlsx).unwrap();
        let backup_dir = root.join("backups");
        let xlsx_edit = edit_spreadsheet_cell_with_backup(
            &xlsx,
            Some(&backup_dir),
            None,
            Some("A1"),
            None,
            None,
            "42",
            false,
        )
        .unwrap();
        assert!(xlsx_edit.backup_receipt.verified);
        assert_eq!(
            xlsx_edit.backup_receipt.original_digest,
            diff_core::ContentRevision::of_bytes(&xlsx_before)
        );
        assert_eq!(
            std::fs::read(&xlsx_edit.backup_receipt.backup_path).unwrap(),
            xlsx_before
        );
        assert_ne!(std::fs::read(&xlsx).unwrap(), xlsx_before);
        restore_from_pre_write_backup(&xlsx_edit.backup_receipt).unwrap();
        assert_eq!(std::fs::read(&xlsx).unwrap(), xlsx_before);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pre_write_backup_failure_leaves_source_untouched() {
        let root = unique_test_dir("prewrite_backup_fail");
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("data.csv");
        let original = b"id,value\n1,old\n".to_vec();
        std::fs::write(&source, &original).unwrap();
        let fake_backup_dir = root.join("not_a_dir");
        std::fs::write(&fake_backup_dir, b"regular file").unwrap();

        let err = edit_spreadsheet_cell_with_backup(
            &source,
            Some(&fake_backup_dir),
            None,
            None,
            Some(0),
            Some(1),
            "new",
            false,
        )
        .unwrap_err();
        assert!(matches!(err, SheetProjectionError::Write(_)));
        assert_eq!(std::fs::read(&source).unwrap(), original);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn edit_single_cell_rejects_directory_and_symlink() {
        let root = unique_test_dir("prewrite_reject");
        std::fs::create_dir_all(&root).unwrap();
        let dir = root.join("dir.csv");
        std::fs::create_dir_all(&dir).unwrap();
        let err = edit_single_cell_in_place(&dir, 0, 0, "x", None).unwrap_err();
        assert!(matches!(err, SheetProjectionError::Write(_)));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = root.join("target.csv");
            let original = b"id,value\n1,old\n".to_vec();
            std::fs::write(&target, &original).unwrap();
            let link = root.join("link.csv");
            symlink(&target, &link).unwrap();
            let err = edit_single_cell_in_place(&link, 0, 1, "new", None).unwrap_err();
            assert!(matches!(err, SheetProjectionError::Write(_)));
            assert_eq!(std::fs::read(&target).unwrap(), original);
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
