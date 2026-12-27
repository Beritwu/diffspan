//! Text-based sheet loaders for CSV/TSV, JSON/JSONL, HTML tables, and fixed-width data.
//! Each loader maps raw source bytes into a format-neutral [`SheetProjection`],
//! preserving absent cells ([`ProjectedCell::Missing`]), empty cells
//! ([`ProjectedCell::Null`]), and text cells.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;

use ca_table::detect::{detect, DetectOptions};
use ca_table::parse::{parse, FieldSyntax, FirstLineContains, ParseOptions};
use ca_table::Unknown;
use diff_core::compound_csv::decode_csv_bytes;
use diff_formats::html_table::{extract_html_tables_bytes, HtmlTableOptions};
use diff_formats::json_pointer::{parse_json, RawJson};

use crate::sheet_projection_types::{
    ProjectedCell, ProjectedRow, ProjectionLoadOptions, SheetProjection, SheetProjectionError,
    SheetVisibility, TableSourceFormat,
};

fn decode_error(message: impl Into<String>) -> SheetProjectionError {
    SheetProjectionError::Decode(message.into())
}

/// Decode raw table bytes: UTF-8/UTF-16 BOM, strict UTF-8, or GB18030.
pub fn decode_table_text(bytes: &[u8]) -> Result<String, SheetProjectionError> {
    let text = decode_csv_bytes(bytes).map_err(SheetProjectionError::Decode)?;
    if text.contains('\0') {
        return Err(decode_error("binary input contains NUL"));
    }
    Ok(text)
}
fn check_size(size: usize, opts: &ProjectionLoadOptions) -> Result<(), SheetProjectionError> {
    if size <= opts.max_decoded_bytes {
        return Ok(());
    }
    Err(decode_error(format!(
        "input exceeds {} bytes",
        opts.max_decoded_bytes
    )))
}
fn text_cell(text: &str) -> ProjectedCell {
    if text.is_empty() {
        return ProjectedCell::Null;
    }
    ProjectedCell::Text(text.to_string())
}
fn projection(
    source_format: TableSourceFormat,
    name: &str,
    opts: &ProjectionLoadOptions,
    headers: Vec<String>,
    rows: Vec<ProjectedRow>,
) -> SheetProjection {
    SheetProjection {
        source_format,
        table_name: name.to_string(),
        available_containers: vec![name.to_string()],
        headers,
        regional: opts.regional.clone(),
        visibility: SheetVisibility::Visible,
        container_visibility: BTreeMap::new(),
        rows,
    }
}
fn build_rows(headers: &[String], rows: Vec<(String, Vec<ProjectedCell>)>) -> Vec<ProjectedRow> {
    rows.into_iter()
        .enumerate()
        .map(|(row_index, (source_locator, cells))| {
            let cells = headers.iter().cloned().zip(cells).collect();
            ProjectedRow {
                row_index,
                source_locator,
                cells,
                formulas: BTreeMap::new(),
            }
        })
        .collect()
}

/// Load CSV/TSV bytes as a [`SheetProjection`]; row 0 supplies the headers.
pub fn load_csv_or_tsv(
    name: &str,
    bytes: &[u8],
    format: TableSourceFormat,
    opts: &ProjectionLoadOptions,
) -> Result<SheetProjection, SheetProjectionError> {
    let text = decode_table_text(bytes)?;
    check_size(text.len(), opts)?;
    let first = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default();
    let delimiter = match format {
        TableSourceFormat::Tsv => b'\t',
        _ if opts.regional.decimal_separator == ',' && first.contains(';') => b';',
        _ => b',',
    };
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .delimiter(delimiter)
        .flexible(true)
        .from_reader(text.as_bytes());
    let mut records = reader.records();
    let parse_err = |err: csv::Error| decode_error(err.to_string());
    let headers: Vec<String> = match records.next() {
        Some(record) => record
            .map_err(parse_err)?
            .iter()
            .map(str::to_string)
            .collect(),
        None => Vec::new(),
    };
    let mut raw_rows: Vec<(String, Vec<ProjectedCell>)> = Vec::new();
    for record in records {
        let record = record.map_err(parse_err)?;
        let cells = (0..headers.len())
            .map(|col| record.get(col).map_or(ProjectedCell::Missing, text_cell))
            .collect();
        raw_rows.push((format!("row:{}", raw_rows.len()), cells));
    }
    let rows = build_rows(&headers, raw_rows);
    Ok(projection(format, name, opts, headers, rows))
}

/// Load JSON (one object or an array of objects) or JSONL as a [`SheetProjection`].
/// Headers are the union of keys in first-seen order; numbers keep raw lexemes.
pub fn load_json_or_jsonl(
    name: &str,
    bytes: &[u8],
    is_jsonl: bool,
    opts: &ProjectionLoadOptions,
) -> Result<SheetProjection, SheetProjectionError> {
    let text = decode_table_text(bytes)?;
    check_size(text.len(), opts)?;
    let mut objects: Vec<(String, Vec<(String, RawJson)>)> = Vec::new();
    if is_jsonl {
        for (index, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let line_no = index + 1;
            let parsed = parse_json(line, false)
                .map_err(|err| decode_error(format!("jsonl line {line_no}: {err}")))?;
            objects.push((format!("line:{line_no}"), as_object(parsed)?));
        }
    } else {
        let p =
            parse_json(&text, false).map_err(|err| decode_error(format!("json error: {err}")))?;
        match p {
            RawJson::Object(members) => objects.push(("row:0".into(), members)),
            RawJson::Array(items) => {
                for (index, item) in items.into_iter().enumerate() {
                    objects.push((format!("row:{index}"), as_object(item)?));
                }
            }
            _ => return Err(decode_error("json root must be an object or array")),
        }
    }
    let mut headers = Vec::new();
    for (_, members) in &objects {
        for (key, _) in members {
            if !headers.contains(key) {
                headers.push(key.clone());
            }
        }
    }
    let mut raw_rows: Vec<(String, Vec<ProjectedCell>)> = Vec::new();
    for (locator, members) in objects {
        let mut by_key: BTreeMap<String, ProjectedCell> = members
            .into_iter()
            .map(|(key, val)| (key, cell_from_raw(&val)))
            .collect();
        let cells = headers
            .iter()
            .map(|header| by_key.remove(header).unwrap_or(ProjectedCell::Missing))
            .collect();
        raw_rows.push((locator, cells));
    }
    let rows = build_rows(&headers, raw_rows);
    let format = if is_jsonl {
        TableSourceFormat::Jsonl
    } else {
        TableSourceFormat::Json
    };
    Ok(projection(format, name, opts, headers, rows))
}

fn as_object(value: RawJson) -> Result<Vec<(String, RawJson)>, SheetProjectionError> {
    if let RawJson::Object(members) = value {
        return Ok(members);
    }
    Err(decode_error("expected JSON object"))
}
fn cell_from_raw(value: &RawJson) -> ProjectedCell {
    match value {
        RawJson::Null => ProjectedCell::Null,
        RawJson::Bool(flag) => ProjectedCell::Text(flag.to_string()),
        RawJson::Number(raw) => ProjectedCell::Text(raw.clone()),
        RawJson::String(text) => ProjectedCell::Text(text.clone()),
        _ => ProjectedCell::Text(raw_json(value)),
    }
}
fn raw_json(value: &RawJson) -> String {
    match value {
        RawJson::Null => "null".into(),
        RawJson::Bool(flag) => flag.to_string(),
        RawJson::Number(raw) => raw.clone(),
        RawJson::String(text) => quote(text),
        RawJson::Array(items) => {
            let parts: Vec<String> = items.iter().map(raw_json).collect();
            format!("[{}]", parts.join(","))
        }
        RawJson::Object(members) => {
            let parts: Vec<String> = members
                .iter()
                .map(|(key, item)| format!("{}:{}", quote(key), raw_json(item)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}
fn quote(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

/// Load one HTML table as a [`SheetProjection`]; row 0 supplies the headers.
/// `opts.container_name` selects a table by `id` or `"table:{index}"`.
pub fn load_html_table(
    name: &str,
    bytes: &[u8],
    opts: &ProjectionLoadOptions,
) -> Result<SheetProjection, SheetProjectionError> {
    check_size(bytes.len(), opts)?;
    let tables = extract_html_tables_bytes(bytes, &HtmlTableOptions::default());
    if tables.is_empty() {
        return Err(match &opts.container_name {
            Some(wanted) => SheetProjectionError::MissingContainer(wanted.clone()),
            None => decode_error("no HTML table found"),
        });
    }
    let available_containers: Vec<String> = tables
        .iter()
        .map(|t| {
            t.id.clone()
                .unwrap_or_else(|| format!("table:{}", t.index_in_doc))
        })
        .collect();
    let selected = opts.container_name.as_deref().map_or(Ok(0), |wanted| {
        tables
            .iter()
            .position(|t| {
                t.id.as_deref() == Some(wanted) || format!("table:{}", t.index_in_doc) == wanted
            })
            .ok_or_else(|| SheetProjectionError::MissingContainer(wanted.to_string()))
    })?;
    let table = &tables[selected];
    let mut grid: Vec<Vec<Option<&str>>> = vec![vec![None; table.cols]; table.rows];
    for cell in &table.cells {
        grid[cell.row][cell.col] = Some(cell.text.as_str());
    }
    let headers: Vec<String> = if table.rows == 0 {
        Vec::new()
    } else {
        (0..table.cols)
            .map(|col| grid[0][col].unwrap_or_default().to_string())
            .collect()
    };
    let raw_rows: Vec<(String, Vec<ProjectedCell>)> = (1..table.rows)
        .map(|row| {
            let cells = (0..headers.len())
                .map(|col| grid[row][col].map_or(ProjectedCell::Missing, text_cell))
                .collect();
            (
                format!("table:{}:row:{}", table.index_in_doc, row - 1),
                cells,
            )
        })
        .collect();
    let rows = build_rows(&headers, raw_rows);
    let mut out = projection(TableSourceFormat::HtmlTable, name, opts, headers, rows);
    out.available_containers = available_containers;
    Ok(out)
}

/// Load fixed-width text columns as a [`SheetProjection`].
/// Uses explicit `opts.fixed_widths`, else `ca_table` detection.
pub fn load_fixed_width(
    name: &str,
    bytes: &[u8],
    opts: &ProjectionLoadOptions,
) -> Result<SheetProjection, SheetProjectionError> {
    let text = decode_table_text(bytes)?;
    check_size(text.len(), opts)?;
    let (syntax, first_line_contains) = if let Some(widths) = &opts.fixed_widths {
        (
            FieldSyntax::fixed(widths.iter().copied()),
            FirstLineContains::Detect,
        )
    } else {
        let d = detect(&text, &DetectOptions::default(), &opts.regional);
        (d.syntax, d.first_line_contains)
    };
    let options = ParseOptions {
        syntax,
        first_line_contains,
        unknown: Unknown::new(),
    };
    let table = parse(&text, &options).map_err(|err| decode_error(err.to_string()))?;
    let mut headers = table
        .header()
        .map(|header| header.to_vec())
        .unwrap_or_default();
    for index in headers.len() + 1..=table.column_count() {
        headers.push(format!("column_{index}"));
    }
    let raw_rows: Vec<(String, Vec<ProjectedCell>)> = (0..table.row_count())
        .map(|row| {
            let cells = (0..headers.len())
                .map(|col| {
                    table
                        .cell(row, col)
                        .map_or(ProjectedCell::Missing, |cell| text_cell(&cell.text()))
                })
                .collect();
            (format!("row:{row}"), cells)
        })
        .collect();
    let rows = build_rows(&headers, raw_rows);
    Ok(projection(
        TableSourceFormat::FixedWidth,
        name,
        opts,
        headers,
        rows,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_utf16_csv_and_large_json_integer() {
        let opts = ProjectionLoadOptions::default();
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "id,amount\n1,42\n".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let csv = load_csv_or_tsv("t.csv", &bytes, TableSourceFormat::Csv, &opts).unwrap();
        assert_eq!(csv.headers, vec!["id", "amount"]);
        assert_eq!(
            csv.rows[0].cells["amount"],
            ProjectedCell::Text("42".into())
        );
        let big = "123456789012345678901234567890";
        let json = format!(r#"[{{"id":1,"amount":{big}}}]"#);
        let parsed = load_json_or_jsonl("t.json", json.as_bytes(), false, &opts).unwrap();
        assert_eq!(
            parsed.rows[0].cells["amount"],
            ProjectedCell::Text(big.into())
        );
    }
}
