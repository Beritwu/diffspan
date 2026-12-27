//! Binary and unified sheet projection loaders for `.xlsx`, `.sqlite`, `.parquet`,
//! plus format detection and dispatch to the text/JSON/HTML/fixed-width loaders.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Cursor, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use ca_table::detect::{detect_format, DetectOptions};
use ca_table::parse::FieldSyntax;
use calamine::{Data, DataRef, Ods, Reader, SheetVisible, Xls, Xlsb, Xlsx};
use diff_formats::parquet_scan::read_parquet_table;
use zip::ZipArchive;
use diff_formats::sqlite_rusqlite::{
    list_tables_in_conn, open_sqlite_path_readonly, read_table_from_conn,
    validate_header_and_open_bytes,
};
use diff_formats::sqlite_snapshot::SnapshotError;
use rusqlite::Connection;

use crate::sheet_projection_text::{
    decode_table_text, load_csv_or_tsv, load_fixed_width, load_html_table, load_json_or_jsonl,
};
use crate::sheet_projection_types::{
    ProjectedCell, ProjectedRow, ProjectionLoadOptions, SheetProjection, SheetProjectionError,
    SheetVisibility, TableSourceFormat,
};

type LoadResult<T> = Result<T, SheetProjectionError>;
type ProjectionResult = LoadResult<SheetProjection>;
const ZIP_MAGIC: [&[u8]; 3] = [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"];
const OLE_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const SNIFF_PREFIX_BYTES: usize = 8 * 1024;
fn decode_error(message: impl Into<String>) -> SheetProjectionError {
    SheetProjectionError::Decode(message.into())
}
fn io_err(e: std::io::Error) -> SheetProjectionError {
    SheetProjectionError::Io(e.to_string())
}
fn sqlite_error(err: SnapshotError) -> SheetProjectionError {
    match err {
        SnapshotError::TableNotFound(name) => SheetProjectionError::MissingContainer(name),
        other => decode_error(format!("sqlite: {other:?}")),
    }
}
fn byte_limit(opts: &ProjectionLoadOptions) -> u64 {
    u64::try_from(opts.max_decoded_bytes).unwrap_or(u64::MAX)
}
fn check_size(size: usize, opts: &ProjectionLoadOptions) -> LoadResult<()> {
    if size <= opts.max_decoded_bytes {
        return Ok(());
    }
    Err(decode_error(format!(
        "input exceeds {} bytes",
        opts.max_decoded_bytes
    )))
}
fn projection(
    source_format: TableSourceFormat,
    table_name: String,
    available_containers: Vec<String>,
    opts: &ProjectionLoadOptions,
    headers: Vec<String>,
    rows: Vec<ProjectedRow>,
) -> SheetProjection {
    SheetProjection {
        source_format,
        table_name,
        available_containers,
        headers,
        regional: opts.regional.clone(),
        visibility: SheetVisibility::Visible,
        container_visibility: BTreeMap::new(),
        rows,
    }
}
fn extension_format(name_or_path: &str) -> Option<TableSourceFormat> {
    let ext = Path::new(name_or_path)
        .extension()?
        .to_str()?
        .to_ascii_lowercase();
    Some(match ext.as_str() {
        "xlsx" | "xlsm" | "xltx" | "xltm" => TableSourceFormat::Xlsx,
        "xls" => TableSourceFormat::Xls,
        "xlsb" => TableSourceFormat::Xlsb,
        "ods" => TableSourceFormat::Ods,
        "sqlite" | "sqlite3" | "db" => TableSourceFormat::Sqlite,
        "parquet" | "pq" => TableSourceFormat::Parquet,
        "tsv" | "tab" => TableSourceFormat::Tsv,
        "csv" => TableSourceFormat::Csv,
        "json" => TableSourceFormat::Json,
        "jsonl" | "ndjson" => TableSourceFormat::Jsonl,
        "html" | "htm" => TableSourceFormat::HtmlTable,
        "fixed" | "fw" => TableSourceFormat::FixedWidth,
        _ => return None,
    })
}
fn has_sqlite_extension(name_or_path: &str) -> bool {
    extension_format(name_or_path) == Some(TableSourceFormat::Sqlite)
}
fn sniff_text_format(text: &str, opts: &ProjectionLoadOptions) -> TableSourceFormat {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let low: String = trimmed
        .chars()
        .take(512)
        .collect::<String>()
        .to_ascii_lowercase();
    if low.contains("<table") || low.starts_with("<!doctype") || low.starts_with("<html") {
        return TableSourceFormat::HtmlTable;
    }
    if trimmed.starts_with('[') {
        return TableSourceFormat::Json;
    }
    if trimmed.starts_with('{') {
        let mut lines = trimmed.lines().filter(|line| !line.trim().is_empty());
        let jsonl = lines.next().is_some_and(|a| a.trim_end().ends_with('}'))
            && lines
                .next()
                .is_some_and(|b| b.trim_start().starts_with('{'));
        return if jsonl {
            TableSourceFormat::Jsonl
        } else {
            TableSourceFormat::Json
        };
    }
    if opts.fixed_widths.is_some() {
        return TableSourceFormat::FixedWidth;
    }
    match detect_format(text, &DetectOptions::default()).syntax {
        FieldSyntax::Fixed { .. } => TableSourceFormat::FixedWidth,
        FieldSyntax::Delimited { delimiters, .. } if delimiters.first() == Some(&'\t') => {
            TableSourceFormat::Tsv
        }
        _ => TableSourceFormat::Csv,
    }
}
fn decode_utf8_prefix(slice: &[u8]) -> Option<String> {
    match std::str::from_utf8(slice) {
        Ok(text) => Some(text.to_string()),
        Err(err) if err.valid_up_to() > 0 => std::str::from_utf8(&slice[..err.valid_up_to()])
            .ok()
            .map(str::to_string),
        Err(_) => None,
    }
}
fn decode_sniff_prefix(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF][..]) {
        let end = rest.len().min(SNIFF_PREFIX_BYTES);
        return decode_utf8_prefix(&rest[..end]);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE][..]) {
        let end = rest.len().min(SNIFF_PREFIX_BYTES) & !1;
        let units: Vec<u16> = rest[..end]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF][..]) {
        let end = rest.len().min(SNIFF_PREFIX_BYTES) & !1;
        let units: Vec<u16> = rest[..end]
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    let end = bytes.len().min(SNIFF_PREFIX_BYTES);
    let slice = &bytes[..end];
    if slice.contains(&0) {
        return None;
    }
    decode_utf8_prefix(slice)
}
fn looks_like_html(prefix: &str) -> bool {
    let trimmed = prefix.trim_start_matches('\u{feff}').trim_start();
    let lower = trimmed.to_ascii_lowercase();
    const SIGNATURES: [&str; 6] = ["<!doctype", "<html", "<table", "<thead", "<tbody", "<tr"];
    lower.lines().map(str::trim_start).any(|line| {
        SIGNATURES
            .iter()
            .any(|signature| line.starts_with(*signature))
    })
}
fn looks_like_tsv(prefix: &str) -> bool {
    let text = prefix.trim_start_matches('\u{feff}');
    if text.trim().is_empty() {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    if looks_like_html(text)
        || lower.trim_start().starts_with("<?xml")
        || lower.contains("<html")
        || lower.contains("<table")
        || lower.contains("</")
    {
        return false;
    }
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let Some(first) = lines.first() else {
        return false;
    };
    if !first.contains('\t') {
        return false;
    }
    let total_tabs: usize = lines.iter().map(|line| line.matches('\t').count()).sum();
    let total_commas: usize = lines.iter().map(|line| line.matches(',').count()).sum();
    let lines_with_tabs = lines.iter().filter(|line| line.contains('\t')).count();
    lines_with_tabs >= 2 || total_tabs >= total_commas
}
fn looks_like_csv(prefix: &str) -> bool {
    let text = prefix.trim_start_matches('\u{feff}');
    let Some(first) = text.lines().find(|line| !line.trim().is_empty()) else {
        return false;
    };
    first.contains(',') && !first.contains('\t')
}
fn sniff_disguised_spreadsheet(bytes: &[u8]) -> Option<TableSourceFormat> {
    let prefix = decode_sniff_prefix(bytes)?;
    if looks_like_html(&prefix) {
        return Some(TableSourceFormat::HtmlTable);
    }
    if looks_like_tsv(&prefix) {
        return Some(TableSourceFormat::Tsv);
    }
    if looks_like_csv(&prefix) {
        return Some(TableSourceFormat::Csv);
    }
    None
}
fn detect_zip_spreadsheet_format(name_or_path: &str, bytes: &[u8]) -> TableSourceFormat {
    let detected = catch_unwind(AssertUnwindSafe(|| {
        let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
            return None;
        };
        let mut has_content_xml = false;
        let mut has_mimetype = false;
        let mut has_workbook_xml = false;
        for index in 0..archive.len() {
            let Ok(entry) = archive.by_index(index) else {
                continue;
            };
            let Ok(raw_name) = entry.name() else {
                continue;
            };
            let name = raw_name.to_ascii_lowercase();
            if name == "xl/workbook.bin" {
                return Some(TableSourceFormat::Xlsb);
            }
            has_content_xml |= name == "content.xml";
            has_mimetype |= name == "mimetype";
            has_workbook_xml |= name == "xl/workbook.xml";
        }
        if has_content_xml && has_mimetype {
            let mut mime = Vec::new();
            if let Ok(mut entry) = archive.by_name("mimetype") {
                let mut buffer = [0u8; 256];
                let read = std::io::Read::read(&mut entry, &mut buffer).unwrap_or(0);
                mime.extend_from_slice(&buffer[..read]);
            }
            let mime_text = String::from_utf8_lossy(&mime).to_ascii_lowercase();
            if mime_text.is_empty() || mime_text.contains("opendocument.spreadsheet") {
                return Some(TableSourceFormat::Ods);
            }
        }
        if has_workbook_xml {
            return Some(TableSourceFormat::Xlsx);
        }
        None
    }));

    match detected {
        Ok(Some(format)) => format,
        _ => match extension_format(name_or_path) {
            Some(TableSourceFormat::Xlsb) => TableSourceFormat::Xlsb,
            Some(TableSourceFormat::Ods) => TableSourceFormat::Ods,
            _ => TableSourceFormat::Xlsx,
        },
    }
}

/// Detect the source format from a hint, binary magic, extension, or text sniffing.
pub fn detect_source_format(
    name_or_path: &str,
    bytes: &[u8],
    opts: &ProjectionLoadOptions,
) -> TableSourceFormat {
    if let Some(format) = opts.format_hint {
        return format;
    }
    if ZIP_MAGIC.iter().any(|magic| bytes.starts_with(magic)) {
        return detect_zip_spreadsheet_format(name_or_path, bytes);
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return TableSourceFormat::Sqlite;
    }
    if bytes.starts_with(b"PAR1") {
        return TableSourceFormat::Parquet;
    }
    if bytes.starts_with(OLE_MAGIC) {
        return TableSourceFormat::Xls;
    }
    if let Some(format) = extension_format(name_or_path) {
        if matches!(
            format,
            TableSourceFormat::Xlsx
                | TableSourceFormat::Xls
                | TableSourceFormat::Xlsb
                | TableSourceFormat::Ods
        ) {
            if let Some(sniffed) = sniff_disguised_spreadsheet(bytes) {
                return sniffed;
            }
        }
        return format;
    }
    match decode_table_text(bytes) {
        Ok(text) => sniff_text_format(&text, opts),
        Err(_) => TableSourceFormat::Csv,
    }
}
fn read_bounded(path: &Path, opts: &ProjectionLoadOptions) -> LoadResult<Vec<u8>> {
    let limit = byte_limit(opts).saturating_add(1);
    let mut limited = File::open(path).map_err(io_err)?.take(limit);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes).map_err(io_err)?;
    check_size(bytes.len(), opts)?;
    Ok(bytes)
}
/// Load a sheet projection from a path; SQLite paths use WAL-safe read-only staging.
pub fn load_projection_from_path(path: &Path, opts: &ProjectionLoadOptions) -> ProjectionResult {
    let path_text = path.to_string_lossy();
    let sqlite_path = opts.format_hint.map_or_else(
        || has_sqlite_extension(&path_text),
        |format| format == TableSourceFormat::Sqlite,
    );
    if sqlite_path {
        return load_sqlite_path(path, opts);
    }
    let bytes = read_bounded(path, opts)?;
    let name = path
        .file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy();
    load_projection_from_bytes(&name, &bytes, opts)
}
/// Load a sheet projection from bytes, selecting the loader by detected format.
pub fn load_projection_from_bytes(
    name: &str,
    bytes: &[u8],
    opts: &ProjectionLoadOptions,
) -> ProjectionResult {
    check_size(bytes.len(), opts)?;
    match detect_source_format(name, bytes, opts) {
        TableSourceFormat::Xlsx => load_xlsx(bytes, opts),
        TableSourceFormat::Xls => load_xls(bytes, opts),
        TableSourceFormat::Xlsb => load_xlsb(bytes, opts),
        TableSourceFormat::Ods => load_ods(bytes, opts),
        TableSourceFormat::Sqlite => load_sqlite_bytes(bytes, opts),
        TableSourceFormat::Parquet => load_parquet(name, bytes, opts),
        format @ (TableSourceFormat::Csv | TableSourceFormat::Tsv) => {
            load_csv_or_tsv(name, bytes, format, opts)
        }
        TableSourceFormat::Json => load_json_or_jsonl(name, bytes, false, opts),
        TableSourceFormat::Jsonl => load_json_or_jsonl(name, bytes, true, opts),
        TableSourceFormat::HtmlTable => load_html_table(name, bytes, opts),
        TableSourceFormat::FixedWidth => load_fixed_width(name, bytes, opts),
    }
}
fn float_text(value: f64) -> String {
    if value == 0.0 {
        "0".into()
    } else {
        value.to_string()
    }
}
fn xlsx_cell(value: &DataRef<'_>) -> ProjectedCell {
    match value {
        DataRef::Int(v) => ProjectedCell::Text(v.to_string()),
        DataRef::Float(v) => ProjectedCell::Text(float_text(*v)),
        DataRef::String(s) => ProjectedCell::Text(s.to_string()),
        DataRef::SharedString(s) => ProjectedCell::Text((*s).to_string()),
        DataRef::Bool(v) => ProjectedCell::Text(v.to_string()),
        DataRef::DateTimeIso(s) | DataRef::DurationIso(s) => ProjectedCell::Text(s.to_string()),
        DataRef::DateTime(dt) => ProjectedCell::Text(float_text(dt.as_f64())),
        DataRef::Error(e) => ProjectedCell::Text(format!("{e:?}")),
        DataRef::Empty => ProjectedCell::Null,
    }
}
fn data_cell(value: &Data) -> ProjectedCell {
    match value {
        Data::Int(v) => ProjectedCell::Text(v.to_string()),
        Data::Float(v) => ProjectedCell::Text(float_text(*v)),
        Data::String(s) => ProjectedCell::Text(s.clone()),
        Data::Bool(v) => ProjectedCell::Text(v.to_string()),
        Data::DateTimeIso(s) | Data::DurationIso(s) => ProjectedCell::Text(s.clone()),
        Data::DateTime(dt) => ProjectedCell::Text(float_text(dt.as_f64())),
        Data::Error(e) => ProjectedCell::Text(format!("{e:?}")),
        Data::Empty => ProjectedCell::Null,
    }
}
fn normalize_formula(formula: &str) -> String {
    let trimmed = formula.trim();
    trimmed
        .strip_prefix('=')
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}
fn map_sheet_visibility(visible: &SheetVisible) -> SheetVisibility {
    match visible {
        SheetVisible::Visible => SheetVisibility::Visible,
        SheetVisible::Hidden => SheetVisibility::Hidden,
        SheetVisible::VeryHidden => SheetVisibility::VeryHidden,
    }
}
fn load_xlsx(bytes: &[u8], opts: &ProjectionLoadOptions) -> ProjectionResult {
    catch_unwind(AssertUnwindSafe(|| read_xlsx_sheet(bytes, opts)))
        .unwrap_or_else(|_| Err(decode_error("xlsx reader panicked")))
}
fn read_calamine_sheet<'a, R>(
    workbook: &mut R,
    format: TableSourceFormat,
    label: &str,
    opts: &ProjectionLoadOptions,
) -> ProjectionResult
where
    R: Reader<Cursor<&'a [u8]>>,
{
    let names = workbook.sheet_names();
    if names.is_empty() {
        return Err(decode_error(format!("{label} workbook has no sheets")));
    }
    let target = match &opts.container_name {
        Some(wanted) => names
            .iter()
            .find(|name| name.as_str() == wanted.as_str())
            .cloned()
            .ok_or_else(|| SheetProjectionError::MissingContainer(wanted.clone()))?,
        None => names[0].clone(),
    };

    let mut visibility = SheetVisibility::Visible;
    let mut container_visibility = std::collections::BTreeMap::new();
    for sheet in workbook.sheets_metadata() {
        let visible = map_sheet_visibility(&sheet.visible);
        container_visibility.insert(sheet.name.clone(), visible);
        if sheet.name == target {
            visibility = visible;
        }
    }

    let range = workbook
        .worksheet_range(&target)
        .map_err(|err| decode_error(format!("{label} sheet {target}: {err:?}")))?;
    let (start_row, start_col) = range.start().unwrap_or((0, 0));
    let mut grid: std::collections::BTreeMap<(u32, u32), ProjectedCell> =
        std::collections::BTreeMap::new();
    for (r, c, value) in range.used_cells() {
        grid.insert(
            (start_row + r as u32, start_col + c as u32),
            data_cell(value),
        );
    }

    let mut formulas_by_row: std::collections::BTreeMap<(u32, u32), String> =
        std::collections::BTreeMap::new();
    if let Ok(formula_range) = workbook.worksheet_formula(&target) {
        let (formula_start_row, formula_start_col) = formula_range.start().unwrap_or((0, 0));
        for (r, c, formula) in formula_range.used_cells() {
            let normalized = normalize_formula(formula);
            if normalized.is_empty() {
                continue;
            }
            let pos = (
                formula_start_row + r as u32,
                formula_start_col + c as u32,
            );
            formulas_by_row.insert(pos, normalized);
            grid.entry(pos).or_insert(ProjectedCell::Null);
        }
    }

    let header_row = grid.keys().map(|(row, _)| *row).min().unwrap_or(0);
    let min_col = grid.keys().map(|(_, col)| *col).min().unwrap_or(0);
    let max_col = grid.keys().map(|(_, col)| *col).max();
    let headers: Vec<String> = max_col.map_or_else(Vec::new, |max_col| {
        (min_col..=max_col)
            .map(|col| match grid.get(&(header_row, col)) {
                Some(ProjectedCell::Text(text)) if !text.is_empty() => text.clone(),
                _ => format!("column_{}", col - min_col + 1),
            })
            .collect()
    });
    let mut row_numbers: Vec<u32> = grid
        .iter()
        .filter(|((row, col), cell)| {
            *row > header_row
                && (!matches!(cell, ProjectedCell::Null)
                    || formulas_by_row.contains_key(&(*row, *col)))
        })
        .map(|((row, _), _)| *row)
        .collect();
    row_numbers.dedup();
    let rows = row_numbers
        .into_iter()
        .enumerate()
        .map(|(row_index, row)| {
            let cells = headers
                .iter()
                .enumerate()
                .map(|(offset, header)| {
                    let col = min_col + offset as u32;
                    let cell = grid
                        .get(&(row, col))
                        .cloned()
                        .unwrap_or(ProjectedCell::Missing);
                    (header.clone(), cell)
                })
                .collect();
            let formulas = headers
                .iter()
                .enumerate()
                .filter_map(|(offset, header)| {
                    let col = min_col + offset as u32;
                    formulas_by_row
                        .get(&(row, col))
                        .map(|formula| (header.clone(), formula.clone()))
                })
                .collect();
            ProjectedRow {
                row_index,
                source_locator: format!("row:{row_index}"),
                cells,
                formulas,
            }
        })
        .collect();
    let mut out = projection(format, target, names, opts, headers, rows);
    out.visibility = visibility;
    out.container_visibility = container_visibility;
    Ok(out)
}
fn load_xls(bytes: &[u8], opts: &ProjectionLoadOptions) -> ProjectionResult {
    catch_unwind(AssertUnwindSafe(|| {
        let mut workbook = Xls::new(Cursor::new(bytes))
            .map_err(|err| decode_error(format!("xls open failed: {err:?}")))?;
        read_calamine_sheet(&mut workbook, TableSourceFormat::Xls, "xls", opts)
    }))
    .unwrap_or_else(|_| Err(decode_error("xls reader panicked")))
}
fn load_xlsb(bytes: &[u8], opts: &ProjectionLoadOptions) -> ProjectionResult {
    catch_unwind(AssertUnwindSafe(|| {
        let mut workbook = Xlsb::new(Cursor::new(bytes))
            .map_err(|err| decode_error(format!("xlsb open failed: {err:?}")))?;
        read_calamine_sheet(&mut workbook, TableSourceFormat::Xlsb, "xlsb", opts)
    }))
    .unwrap_or_else(|_| Err(decode_error("xlsb reader panicked")))
}
fn load_ods(bytes: &[u8], opts: &ProjectionLoadOptions) -> ProjectionResult {
    catch_unwind(AssertUnwindSafe(|| {
        let mut workbook = Ods::new(Cursor::new(bytes))
            .map_err(|err| decode_error(format!("ods open failed: {err:?}")))?;
        read_calamine_sheet(&mut workbook, TableSourceFormat::Ods, "ods", opts)
    }))
    .unwrap_or_else(|_| Err(decode_error("ods reader panicked")))
}
fn read_xlsx_sheet(bytes: &[u8], opts: &ProjectionLoadOptions) -> ProjectionResult {
    let mut workbook =
        Xlsx::new(Cursor::new(bytes)).map_err(|err| decode_error(format!("xlsx open: {err:?}")))?;
    let names = workbook.sheet_names();
    if names.is_empty() {
        return Err(decode_error("xlsx workbook has no sheets"));
    }
    let target = match &opts.container_name {
        Some(wanted) if names.iter().any(|name| name == wanted) => wanted.clone(),
        Some(wanted) => return Err(SheetProjectionError::MissingContainer(wanted.clone())),
        None => names[0].clone(),
    };
    let mut container_visibility = BTreeMap::new();
    let mut visibility = SheetVisibility::Visible;
    for sheet in workbook.sheets_metadata() {
        let mapped = map_sheet_visibility(&sheet.visible);
        if sheet.name == target {
            visibility = mapped;
        }
        container_visibility.insert(sheet.name.clone(), mapped);
    }
    let mut reader = workbook
        .worksheet_cells_reader(&target)
        .map_err(|err| decode_error(format!("xlsx sheet {target}: {err:?}")))?;
    let mut grid: BTreeMap<(u32, u32), ProjectedCell> = BTreeMap::new();
    let mut formulas_by_row: BTreeMap<(u32, u32), String> = BTreeMap::new();
    loop {
        let cell = match reader.next_cell_with_formula() {
            Ok(Some(cell)) => cell,
            Ok(None) => break,
            Err(err) => return Err(decode_error(format!("xlsx cell: {err:?}"))),
        };
        let pos = cell.pos;
        grid.insert(pos, xlsx_cell(&cell.value));
        if let Some(formula_text) = &cell.formula {
            let normalized = normalize_formula(formula_text);
            if !normalized.is_empty() {
                formulas_by_row.insert(pos, normalized);
            }
        }
    }
    let header_row = grid.keys().map(|(row, _)| *row).min().unwrap_or(0);
    let min_col = grid.keys().map(|(_, col)| *col).min().unwrap_or(0);
    let max_col = grid.keys().map(|(_, col)| *col).max();
    let headers: Vec<String> = max_col.map_or_else(Vec::new, |max_col| {
        (min_col..=max_col)
            .map(|col| match grid.get(&(header_row, col)) {
                Some(ProjectedCell::Text(text)) if !text.is_empty() => text.clone(),
                _ => format!("column_{}", col - min_col + 1),
            })
            .collect()
    });
    let mut row_numbers: Vec<u32> = grid
        .iter()
        .filter(|((row, col), cell)| {
            *row > header_row
                && (!matches!(cell, ProjectedCell::Null)
                    || formulas_by_row.contains_key(&(*row, *col)))
        })
        .map(|((row, _), _)| *row)
        .collect();
    row_numbers.dedup();
    let rows = row_numbers
        .into_iter()
        .enumerate()
        .map(|(row_index, row)| {
            let cells = headers
                .iter()
                .enumerate()
                .map(|(offset, header)| {
                    let col = min_col + offset as u32;
                    let cell = grid
                        .get(&(row, col))
                        .cloned()
                        .unwrap_or(ProjectedCell::Missing);
                    (header.clone(), cell)
                })
                .collect();
            let formulas = headers
                .iter()
                .enumerate()
                .filter_map(|(offset, header)| {
                    let col = min_col + offset as u32;
                    formulas_by_row
                        .get(&(row, col))
                        .map(|formula| (header.clone(), formula.clone()))
                })
                .collect();
            ProjectedRow {
                row_index,
                source_locator: format!("row:{row_index}"),
                cells,
                formulas,
            }
        })
        .collect();
    let mut out = projection(TableSourceFormat::Xlsx, target, names, opts, headers, rows);
    out.visibility = visibility;
    out.container_visibility = container_visibility;
    Ok(out)
}
fn rows_from_optional(headers: &[String], raw_rows: Vec<Vec<Option<String>>>) -> Vec<ProjectedRow> {
    raw_rows
        .into_iter()
        .enumerate()
        .map(|(row_index, row)| {
            let cells = headers
                .iter()
                .enumerate()
                .map(|(col, header)| {
                    let cell = match row.get(col).cloned() {
                        None => ProjectedCell::Missing,
                        Some(None) => ProjectedCell::Null,
                        Some(Some(text)) => ProjectedCell::Text(text),
                    };
                    (header.clone(), cell)
                })
                .collect();
            ProjectedRow {
                row_index,
                source_locator: format!("row:{row_index}"),
                cells,
                formulas: BTreeMap::new(),
            }
        })
        .collect()
}
fn load_sqlite_bytes(bytes: &[u8], opts: &ProjectionLoadOptions) -> ProjectionResult {
    let conn = validate_header_and_open_bytes(bytes).map_err(sqlite_error)?;
    load_sqlite_conn(&conn, opts)
}
fn load_sqlite_path(path: &Path, opts: &ProjectionLoadOptions) -> ProjectionResult {
    let meta = std::fs::symlink_metadata(path).map_err(io_err)?;
    if !meta.file_type().is_file() {
        return Err(SheetProjectionError::Io(format!(
            "not a file: {}",
            path.display()
        )));
    }
    if meta.len() > byte_limit(opts) {
        return Err(decode_error(format!(
            "input exceeds {} bytes",
            opts.max_decoded_bytes
        )));
    }
    let (conn, staging) = open_sqlite_path_readonly(path).map_err(sqlite_error)?;
    let result = load_sqlite_conn(&conn, opts);
    drop(conn);
    drop(staging);
    result
}
fn load_sqlite_conn(conn: &Connection, opts: &ProjectionLoadOptions) -> ProjectionResult {
    let available = list_tables_in_conn(conn).map_err(sqlite_error)?;
    let wanted = opts.container_name.as_deref();
    match wanted {
        Some(name) if !available.iter().any(|table| table.as_str() == name) => {
            return Err(SheetProjectionError::MissingContainer(name.to_string()));
        }
        None if available.is_empty() => return Err(decode_error("sqlite database has no tables")),
        _ => {}
    }
    let (table_name, headers, _pk, raw_rows) =
        read_table_from_conn(conn, wanted).map_err(sqlite_error)?;
    let rows = rows_from_optional(&headers, raw_rows);
    Ok(projection(
        TableSourceFormat::Sqlite,
        table_name,
        available,
        opts,
        headers,
        rows,
    ))
}
fn load_parquet(name: &str, bytes: &[u8], opts: &ProjectionLoadOptions) -> ProjectionResult {
    let table = read_parquet_table(bytes, opts.max_decoded_bytes)
        .map_err(|err| decode_error(format!("parquet: {err:?}")))?;
    let headers: Vec<String> = table
        .columns
        .into_iter()
        .map(|column| column.name)
        .collect();
    let rows = rows_from_optional(&headers, table.rows);
    Ok(projection(
        TableSourceFormat::Parquet,
        name.to_string(),
        vec![name.to_string()],
        opts,
        headers,
        rows,
    ))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_format_and_loads_json() {
        let opts = ProjectionLoadOptions::default();
        let json = br#"[{"id":1,"name":"alpha"},{"id":2,"name":"beta"}]"#;
        assert_eq!(
            detect_source_format("blob", json, &opts),
            TableSourceFormat::Json
        );
        assert_eq!(
            detect_source_format("rows.json", json, &opts),
            TableSourceFormat::Json
        );
        assert_eq!(
            detect_source_format("b", b"PK\x03\x04", &opts),
            TableSourceFormat::Xlsx
        );
        let loaded = load_projection_from_bytes("rows.json", json, &opts).unwrap();
        assert_eq!(loaded.headers, vec!["id".to_string(), "name".to_string()]);
        assert_eq!(loaded.rows[0].cells["id"], ProjectedCell::Text("1".into()));
    }

    #[test]
    fn sniffs_disguised_xls_html_tsv_ole_and_zip() {
        let opts = ProjectionLoadOptions::default();
        let html =
            b"<html><body><table><tr><th>id</th></tr><tr><td>1</td></tr></table></body></html>";
        assert_eq!(
            detect_source_format("report.xls", html, &opts),
            TableSourceFormat::HtmlTable
        );
        let tsv = b"id\tval\n1\t42\n";
        assert_eq!(
            detect_source_format("report.xls", tsv, &opts),
            TableSourceFormat::Tsv
        );
        let mut tsv_utf16le = vec![0xFF, 0xFE];
        for unit in "id\tval\n1\t42\n".encode_utf16() {
            tsv_utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(
            detect_source_format("report.xls", &tsv_utf16le, &opts),
            TableSourceFormat::Tsv
        );
        let mut tsv_utf16be = vec![0xFE, 0xFF];
        for unit in "id\tval\n1\t42\n".encode_utf16() {
            tsv_utf16be.extend_from_slice(&unit.to_be_bytes());
        }
        assert_eq!(
            detect_source_format("report.xls", &tsv_utf16be, &opts),
            TableSourceFormat::Tsv
        );
        let ole = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1rest";
        assert_eq!(
            detect_source_format("report.xls", ole, &opts),
            TableSourceFormat::Xls
        );
        assert_eq!(
            detect_source_format("report.xls", b"PK\x03\x04", &opts),
            TableSourceFormat::Xlsx
        );
        // Disguised text content with an `.xlsx` extension is still sniffed.
        assert_eq!(
            detect_source_format("report.xlsx", tsv, &opts),
            TableSourceFormat::Tsv
        );
        assert_eq!(
            detect_source_format("report.xlsx", html, &opts),
            TableSourceFormat::HtmlTable
        );
    }

    #[test]
    fn normalizes_formula_text_consistently() {
        assert_eq!(normalize_formula("  =SUM(A1:A2)  "), "SUM(A1:A2)");
        assert_eq!(normalize_formula("SUM(A1:A2)"), "SUM(A1:A2)");
        assert_eq!(normalize_formula(" = "), "");
        assert_eq!(normalize_formula("   "), "");
    }

    #[test]
    fn detects_and_loads_ods_sheets() {
        use super::{
            detect_source_format, load_projection_from_bytes, ProjectionLoadOptions,
            SheetProjectionError, TableSourceFormat,
        };
        use crate::sheet_projection::reconcile_projections;

        let opts = ProjectionLoadOptions::default();
        let v1 = ods_zip(&ods_content("10", "20"));
        let v2 = ods_zip(&ods_content("10.005", "20"));

        assert_eq!(
            detect_source_format("budget.ods", &v1, &opts),
            TableSourceFormat::Ods
        );
        assert_eq!(
            detect_source_format("blob", &v1, &opts),
            TableSourceFormat::Ods
        );

        let default = load_projection_from_bytes("budget.ods", &v1, &opts)
            .expect("default ODS projection should load");
        assert_eq!(default.table_name, "Summary");
        assert_eq!(default.source_format, TableSourceFormat::Ods);
        assert_eq!(default.available_containers, vec!["Summary", "Detail"]);

        let detail_opts = ProjectionLoadOptions {
            container_name: Some("Detail".into()),
            ..ProjectionLoadOptions::default()
        };
        let p1 = load_projection_from_bytes("budget.ods", &v1, &detail_opts)
            .expect("Detail ODS projection should load");
        let p2 = load_projection_from_bytes("budget.ods", &v2, &detail_opts)
            .expect("Detail ODS projection v2 should load");
        assert_eq!(p1.table_name, "Detail");
        assert!(p1.rows[0].formulas.get("doubled").is_some());

        let loose = reconcile_projections(&p1, &p2, &diff_options("0.01"))
            .expect("loose reconcile should succeed");
        assert!(loose.equivalent);
        assert_eq!(loose.matched_rows, 1);

        let tight = reconcile_projections(&p1, &p2, &diff_options("0.001"))
            .expect("tight reconcile should succeed");
        assert!(!tight.equivalent);
        assert!(!tight.cell_diffs.is_empty());

        let missing_opts = ProjectionLoadOptions {
            container_name: Some("Missing".into()),
            ..ProjectionLoadOptions::default()
        };
        let missing = load_projection_from_bytes("budget.ods", &v1, &missing_opts);
        assert!(matches!(
            missing,
            Err(SheetProjectionError::MissingContainer(ref name))
                if name.as_str() == "Missing"
        ));
    }

    #[test]
    fn detects_xlsb_and_rejects_corrupt_files() {
        use super::{detect_source_format, ProjectionLoadOptions, TableSourceFormat};

        let opts = ProjectionLoadOptions::default();
        let xlsb = zip_bytes(&[("xl/workbook.bin", &b"not-a-real-record-stream"[..])]);
        assert_eq!(
            detect_source_format("book.xlsb", &xlsb, &opts),
            TableSourceFormat::Xlsb
        );
        assert_eq!(
            detect_source_format("blob", &xlsb, &opts),
            TableSourceFormat::Xlsb
        );

        let mut corrupt_xls = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        corrupt_xls.extend_from_slice(b"garbage");
        assert_decode_error("broken.xls", &corrupt_xls);

        let corrupt_xlsb = zip_bytes(&[("xl/workbook.bin", &b"\x00\x01garbage"[..])]);
        assert_decode_error("broken.xlsb", &corrupt_xlsb);

        let corrupt_ods = ods_zip("<not-valid-xml");
        assert_decode_error("broken.ods", &corrupt_ods);
    }

    #[test]
    fn loads_and_reconciles_xlsm_sheets() {
        use super::{
            detect_source_format, load_projection_from_bytes, ProjectionLoadOptions,
            TableSourceFormat,
        };
        use crate::sheet_projection::reconcile_projections;

        let opts = ProjectionLoadOptions::default();
        let detail_opts = ProjectionLoadOptions {
            container_name: Some("Detail".into()),
            ..ProjectionLoadOptions::default()
        };
        let v1 = xlsm_zip("10", "20");
        let v2 = xlsm_zip("10.005", "20");

        assert_eq!(
            detect_source_format("report.xlsm", &v1, &opts),
            TableSourceFormat::Xlsx
        );

        let p1 = load_projection_from_bytes("report.xlsm", &v1, &detail_opts)
            .expect("Detail XLSM projection should load");
        let p2 = load_projection_from_bytes("report.xlsm", &v2, &detail_opts)
            .expect("Detail XLSM projection v2 should load");

        let loose = reconcile_projections(&p1, &p2, &diff_options("0.01"))
            .expect("loose reconcile should succeed");
        assert!(loose.equivalent);
        let tight = reconcile_projections(&p1, &p2, &diff_options("0.001"))
            .expect("tight reconcile should succeed");
        assert!(!tight.equivalent);
    }

    fn diff_options(tolerance: &str) -> crate::sheet_projection_types::ProjectionDiffOptions {
        use crate::sheet_projection_types::ProjectionDiffOptions;

        ProjectionDiffOptions {
            key_columns: vec!["id".into()],
            numeric_tolerance: Some(tolerance.into()),
            treat_missing_as_null: false,
        }
    }

    fn assert_decode_error(name: &str, bytes: &[u8]) {
        use super::{load_projection_from_bytes, ProjectionLoadOptions, SheetProjectionError};

        let opts = ProjectionLoadOptions::default();
        assert!(
            matches!(
                load_projection_from_bytes(name, bytes, &opts),
                Err(SheetProjectionError::Decode(_))
            ),
            "expected decode error for {name}"
        );
    }

    fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::{Cursor, Write};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            for &(name, bytes) in entries {
                let method = if name == "mimetype" {
                    CompressionMethod::Stored
                } else {
                    CompressionMethod::Deflated
                };
                writer
                    .start_file(
                        name,
                        SimpleFileOptions::default().compression_method(method),
                    )
                    .expect("start zip entry");
                writer.write_all(bytes).expect("write zip entry");
            }
            writer.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    fn ods_zip(content_xml: &str) -> Vec<u8> {
        const MIMETYPE: &[u8] = b"application/vnd.oasis.opendocument.spreadsheet";
        const MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2">
  <manifest:file-entry manifest:full-path="/" manifest:version="1.2" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/>
  <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>
</manifest:manifest>"#;
        let entries: [(&str, &[u8]); 3] = [
            ("mimetype", MIMETYPE),
            ("META-INF/manifest.xml", MANIFEST.as_bytes()),
            ("content.xml", content_xml.as_bytes()),
        ];
        zip_bytes(&entries)
    }

    fn ods_content(amount: &str, doubled: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content
  xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
  xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"
  xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
  xmlns:of="urn:oasis:names:tc:opendocument:xmlns:of:1.2"
  office:version="1.2">
  <office:body>
    <office:spreadsheet>
      <table:table table:name="Summary">
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>id</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>total</text:p></table:table-cell>
        </table:table-row>
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>S1</text:p></table:table-cell>
          <table:table-cell office:value-type="float" office:value="1"><text:p>1</text:p></table:table-cell>
        </table:table-row>
      </table:table>
      <table:table table:name="Detail">
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>id</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>amount</text:p></table:table-cell>
          <table:table-cell office:value-type="string"><text:p>doubled</text:p></table:table-cell>
        </table:table-row>
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>A1</text:p></table:table-cell>
          <table:table-cell office:value-type="float" office:value="{amount}"><text:p>{amount}</text:p></table:table-cell>
          <table:table-cell table:formula="of:=[.B2]*2" office:value-type="float" office:value="{doubled}"><text:p>{doubled}</text:p></table:table-cell>
        </table:table-row>
      </table:table>
    </office:spreadsheet>
  </office:body>
</office:document-content>"#,
            amount = amount,
            doubled = doubled,
        )
    }

    fn xlsm_zip(amount: &str, doubled: &str) -> Vec<u8> {
        const CONTENT_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;
        const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
        const WORKBOOK: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
  xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Summary" sheetId="1" r:id="rId1"/>
    <sheet name="Detail" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>"#;
        const WORKBOOK_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#;
        const SHEET1: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr"><is><t>id</t></is></c>
      <c r="B1" t="inlineStr"><is><t>total</t></is></c>
    </row>
    <row r="2">
      <c r="A2" t="inlineStr"><is><t>S1</t></is></c>
      <c r="B2"><v>1</v></c>
    </row>
  </sheetData>
</worksheet>"#;
        let sheet2 = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr"><is><t>id</t></is></c>
      <c r="B1" t="inlineStr"><is><t>amount</t></is></c>
      <c r="C1" t="inlineStr"><is><t>doubled</t></is></c>
    </row>
    <row r="2">
      <c r="A2" t="inlineStr"><is><t>A1</t></is></c>
      <c r="B2"><v>{amount}</v></c>
      <c r="C2"><v>{doubled}</v></c>
    </row>
  </sheetData>
</worksheet>"#,
            amount = amount,
            doubled = doubled,
        );
        let entries: [(&str, &[u8]); 6] = [
            ("[Content_Types].xml", CONTENT_TYPES.as_bytes()),
            ("_rels/.rels", ROOT_RELS.as_bytes()),
            ("xl/workbook.xml", WORKBOOK.as_bytes()),
            ("xl/_rels/workbook.xml.rels", WORKBOOK_RELS.as_bytes()),
            ("xl/worksheets/sheet1.xml", SHEET1.as_bytes()),
            ("xl/worksheets/sheet2.xml", sheet2.as_bytes()),
        ];
        zip_bytes(&entries)
    }
}
