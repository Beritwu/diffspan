//! Offline read-only SQLite3 snapshot reconciler and snapshot builder.
//!
//! Byte-oriented entry points delegate header validation, schema discovery and
//! row extraction to [`crate::sqlite_rusqlite`] (in-memory, read-only), while
//! `build_sqlite_snapshot_bytes` builds a real SQLite3 database in memory with
//! `rusqlite` and returns its serialized bytes, and the reconciler compares
//! rows by primary key. The reconciler handles table data only; it never
//! accepts, logs or echoes connection credentials.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use crate::sqlite_rusqlite::{
    compare_sqlite_all_tables, compare_sqlite_paths, list_sqlite_tables,
    list_sqlite_tables_from_path, SqliteAllTablesReport,
};

/// Failure modes of the snapshot reader/reconciler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnapshotError {
    /// Bytes do not begin with the 16-byte SQLite magic or lack a 100-byte header.
    InvalidHeader,
    /// Snapshot is shorter than `database_size_pages * page_size` (half copy).
    TruncatedSnapshot {
        /// Byte count the file header promises.
        expected_bytes: usize,
        /// Byte count actually supplied.
        actual_bytes: usize,
    },
    /// A WAL or journal sidecar was detected: snapshot taken mid-transaction.
    InterruptedTransaction,
    /// Target table has no `PRIMARY KEY`, so rows cannot be keyed for compare.
    NoPrimaryKey(String),
    /// Target table is absent from `sqlite_schema`.
    TableNotFound(String),
    /// Actual columns disagree with the expected schema.
    SchemaDrift {
        /// Columns the caller expected.
        expected_cols: Vec<String>,
        /// Columns actually found.
        actual_cols: Vec<String>,
    },
    /// A B-tree page, varint or record could not be decoded.
    CorruptPage(String),
    /// CSV text supplied for reconciliation could not be parsed.
    InvalidCsv(String),
}

/// Outcome of reconciling one SQLite3 table against one CSV table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbReconcileReport {
    /// True when no renames and no row differences were found.
    pub equivalent: bool,
    /// Positional renames detected against `expected_columns`, as `(db_col, expected_col)`.
    pub columns_renamed: Vec<(String, String)>,
    /// Number of individual differences reported in `row_diffs`.
    pub row_diff_count: usize,
    /// Human-readable diff lines (column names, key values and cells only).
    pub row_diffs: Vec<String>,
    /// Column names as declared in the database.
    pub schema_cols: Vec<String>,
    /// Primary-key columns as declared in the database.
    pub pk_columns: Vec<String>,
}

// ------------------------------------------------------------ varints

#[cfg(test)]
fn varint_width(v: u64) -> usize {
    let mut w = 1;
    let mut v = v;
    while v >= 0x80 && w < 9 {
        v >>= 7;
        w += 1;
    }
    w
}

/// SQLite varint: big-endian base-128, high bit = continuation, 9-byte cap.
/// Bytes 0..=7 carry 7 bits each; the optional ninth byte carries all 8 bits.
#[cfg(test)]
fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    if v < 0x80 {
        out.push(v as u8);
        return;
    }
    if v > (1u64 << 56) - 1 {
        let mut buf = [0u8; 9];
        buf[8] = v as u8;
        v >>= 8;
        for i in (0..8).rev() {
            buf[i] = (v & 0x7f) as u8 | 0x80;
            v >>= 7;
        }
        out.extend_from_slice(&buf);
        return;
    }
    let mut groups = [0u8; 9];
    let mut n = 0;
    while v != 0 {
        groups[n] = (v & 0x7f) as u8;
        v >>= 7;
        n += 1;
    }
    for i in (0..n).rev() {
        out.push(if i == 0 { groups[i] } else { groups[i] | 0x80 });
    }
}

#[cfg(test)]
fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, SnapshotError> {
    let mut v: u64 = 0;
    for i in 0..9 {
        let b = *buf
            .get(*pos)
            .ok_or_else(|| SnapshotError::CorruptPage("varint runs past end".into()))?;
        *pos += 1;
        if i == 8 {
            v = (v << 8) | u64::from(b);
            return Ok(v);
        }
        v = (v << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    Ok(v)
}

// ---------------------------------------------------------------- CSV

/// Parse RFC 4180 CSV text into `(header, rows)` using the `csv` crate.
///
/// An optional leading UTF-8 BOM (`U+FEFF`) is stripped. Quoted multiline
/// fields, embedded commas, doubled quotes, and CRLF/LF terminators are
/// handled natively by `csv`; ragged rows are accepted.
fn parse_csv(text: &str) -> Result<(Vec<String>, Vec<Vec<String>>), SnapshotError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(text.as_bytes());
    let mut header: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<String>> = Vec::new();
    for record in reader.records() {
        let record = record.map_err(|e| SnapshotError::InvalidCsv(e.to_string()))?;
        let fields: Vec<String> = record.iter().map(str::to_string).collect();
        if header.is_empty() {
            header = fields;
        } else {
            rows.push(fields);
        }
    }
    Ok((header, rows))
}

/// Group rows by joined key columns; each group's rows are sorted so
/// duplicate keys compare as multisets.
fn group_by_key(rows: &[Vec<String>], key_idx: &[usize]) -> BTreeMap<String, Vec<Vec<String>>> {
    let mut m: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();
    for r in rows {
        let key = key_idx
            .iter()
            .map(|&i| r.get(i).cloned().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\u{1f}");
        m.entry(key).or_default().push(r.clone());
    }
    for v in m.values_mut() {
        v.sort();
    }
    m
}

// ------------------------------------------------------------ builder

#[cfg(test)]
fn text_serial(s: &str) -> u64 {
    (13 + 2 * s.chars().count()) as u64
}

/// Build the `sqlite_schema` row record: (type, name, tbl_name, rootpage, sql).
#[cfg(test)]
fn schema_payload(table: &str, sql: &str, root: u16) -> Vec<u8> {
    let mut body = Vec::new();
    for t in [
        text_serial("table"),
        text_serial(table),
        text_serial(table),
        2u64, // rootpage: 2-byte big-endian integer
        text_serial(sql),
    ] {
        write_varint(&mut body, t);
    }
    let mut width = 1usize;
    let mut hdr_size = body.len() + width;
    while varint_width(hdr_size as u64) > width {
        width += 1;
        hdr_size = body.len() + width;
    }
    let mut out = Vec::new();
    write_varint(&mut out, hdr_size as u64);
    out.extend_from_slice(&body);
    out.extend_from_slice(b"table");
    out.extend_from_slice(table.as_bytes());
    out.extend_from_slice(table.as_bytes());
    out.extend_from_slice(&root.to_be_bytes());
    out.extend_from_slice(sql.as_bytes());
    out
}

/// Write the 100-byte SQLite3 file header (big-endian fields).
#[cfg(test)]
fn file_header(raw_page_size: u16, db_pages: u32) -> Vec<u8> {
    let mut h = vec![0u8; 100];
    h[0..16].copy_from_slice(b"SQLite format 3\0");
    h[16..18].copy_from_slice(&raw_page_size.to_be_bytes());
    h[18] = 1;
    h[19] = 1;
    h[21] = 64;
    h[22] = 32;
    h[23] = 32;
    h[24..28].copy_from_slice(&1u32.to_be_bytes()); // change counter
    h[28..32].copy_from_slice(&db_pages.to_be_bytes());
    h[40..44].copy_from_slice(&1u32.to_be_bytes()); // schema cookie
    h[44..48].copy_from_slice(&4u32.to_be_bytes()); // schema format
    h[56..60].copy_from_slice(&1u32.to_be_bytes()); // text encoding = UTF-8
    h[92..96].copy_from_slice(&1u32.to_be_bytes()); // version-valid-for
    h
}

/// Assemble one leaf table B-tree page. Cells grow downward from the page end;
/// cell offsets are relative to `page_start`, and the pointer array grows
/// upward right after the 8-byte page header.
#[cfg(test)]
fn leaf_page(page_size: usize, page_start: usize, btree_off: usize, cells: &[Vec<u8>]) -> Vec<u8> {
    assert!(!cells.is_empty() && cells.len() <= 65535, "bad cell count");
    let mut page = vec![0u8; page_size];
    page[btree_off] = 0x0D;
    page[btree_off + 3] = (cells.len() >> 8) as u8;
    page[btree_off + 4] = (cells.len() & 0xff) as u8;
    let ptr_end = btree_off + 8 + 2 * cells.len();
    let mut off = page_start + page_size;
    for (i, cell) in cells.iter().enumerate() {
        assert!(off >= ptr_end + cell.len(), "data does not fit in page");
        off -= cell.len();
        page[off..off + cell.len()].copy_from_slice(cell);
        let po = btree_off + 8 + 2 * i;
        let rel = off - page_start;
        page[po] = (rel >> 8) as u8;
        page[po + 1] = (rel & 0xff) as u8;
    }
    let content_rel = off - page_start;
    page[btree_off + 5] = (content_rel >> 8) as u8;
    page[btree_off + 6] = (content_rel & 0xff) as u8;
    page
}

/// Build a SQLite3 snapshot in memory with `rusqlite` and return its bytes.
///
/// Opens a private in-memory SQLite database, sets `page_size` before creating
/// the table, inserts every row as UTF-8 `TEXT` (`None` -> SQL `NULL`), and
/// serializes the main database without touching the filesystem. The result is
/// a valid SQLite3 database with `sqlite_schema` and any primary-key index
/// B-trees; empty `rows` and arbitrary UTF-8 strings are supported.
/// `page_size == 1` encodes the 65536-byte page size. Panics if `page_size` is
/// not a valid power of two in `512..=65536`, if `columns` is empty, if a row
/// has the wrong width, or if SQLite rejects a statement.
pub fn build_sqlite_snapshot_bytes(
    page_size: u16,
    table_name: &str,
    columns: &[&str],
    pk_columns: &[&str],
    rows: &[Vec<Option<&str>>],
) -> Vec<u8> {
    let ps = if page_size == 1 {
        65536
    } else {
        page_size as usize
    };
    assert!(ps >= 512 && ps.is_power_of_two(), "invalid page size");
    assert!(!columns.is_empty(), "at least one column is required");
    let mut conn = rusqlite::Connection::open_in_memory().expect("open in-memory sqlite");
    conn.execute_batch(&format!("PRAGMA page_size = {ps};"))
        .expect("set sqlite page_size");
    let tbl = crate::sqlite_rusqlite::quote_ident(table_name);
    let defs = columns
        .iter()
        .map(|c| format!("{} TEXT", crate::sqlite_rusqlite::quote_ident(c)))
        .collect::<Vec<String>>()
        .join(", ");
    let mut sql = format!("CREATE TABLE {tbl} ({defs}");
    if !pk_columns.is_empty() {
        let list = pk_columns
            .iter()
            .map(|c| crate::sqlite_rusqlite::quote_ident(c))
            .collect::<Vec<String>>()
            .join(", ");
        sql.push_str(&format!(", PRIMARY KEY ({list})"));
    }
    sql.push(')');
    conn.execute_batch(&sql).expect("create sqlite table");
    let placeholders = (1..=columns.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<String>>()
        .join(", ");
    let insert_sql = format!("INSERT INTO {tbl} VALUES ({placeholders})");
    for row in rows {
        assert_eq!(row.len(), columns.len(), "row width must match columns");
        conn.execute(&insert_sql, rusqlite::params_from_iter(row.iter().copied()))
            .expect("insert sqlite row");
    }
    conn.serialize(rusqlite::MAIN_DB)
        .expect("serialize sqlite snapshot")
        .to_vec()
}

// ---------------------------------------------------------- reconciler

fn group_optional_by_key(
    rows: &[Vec<Option<String>>],
    key_idx: &[usize],
) -> BTreeMap<String, Vec<Vec<Option<String>>>> {
    let mut m: BTreeMap<String, Vec<Vec<Option<String>>>> = BTreeMap::new();
    for r in rows {
        let key = key_idx
            .iter()
            .map(|&i| match r.get(i).and_then(|v| v.as_ref()) {
                Some(v) => format!("V:{v}"),
                None => "NULL".to_string(),
            })
            .collect::<Vec<_>>()
            .join("\u{1f}");
        m.entry(key).or_default().push(r.clone());
    }
    for v in m.values_mut() {
        v.sort();
    }
    m
}

/// Reconcile one SQLite3 table inside `sqlite_bytes` against CSV text.
///
/// Validation order: header magic/shape (`InvalidHeader`), short snapshot
/// (`TruncatedSnapshot`), active WAL/journal (`InterruptedTransaction`),
/// schema lookup (`TableNotFound`), missing primary key (`NoPrimaryKey`),
/// column-count drift vs `expected_columns` (`SchemaDrift`), CSV parsing
/// (`InvalidCsv`), then key-based row comparison. Column renames are detected
/// positionally (same column
/// count, different names) and reported separately from row data diffs.
/// The report carries only table data (column names, key values, cells);
/// connection credentials are never accepted, logged or echoed.
pub fn reconcile_sqlite_against_csv(
    sqlite_bytes: &[u8],
    wal_or_journal_present: bool,
    table_name: &str,
    csv_text: &str,
    key_columns: &[String],
    expected_columns: Option<&[String]>,
) -> Result<DbReconcileReport, SnapshotError> {
    let conn = crate::sqlite_rusqlite::validate_header_and_open_bytes(sqlite_bytes)?;
    if wal_or_journal_present {
        return Err(SnapshotError::InterruptedTransaction);
    }
    let (_resolved_name, schema_cols, schema_pk, opt_rows) =
        crate::sqlite_rusqlite::read_table_from_conn(&conn, Some(table_name))?;
    let exp = expected_columns;
    let mut renames = Vec::new();
    if let Some(exp) = exp {
        if exp.len() != schema_cols.len() {
            return Err(SnapshotError::SchemaDrift {
                expected_cols: exp.to_vec(),
                actual_cols: schema_cols,
            });
        }
        for i in 0..schema_cols.len() {
            if schema_cols[i] != exp[i] {
                renames.push((schema_cols[i].clone(), exp[i].clone()));
            }
        }
    }
    // Map each key column to a db column index (directly, or via expected name).
    let mut key_idx = Vec::new();
    for k in key_columns {
        if let Some(i) = schema_cols.iter().position(|c| c == k) {
            key_idx.push(i);
        } else if let Some(e) = exp.and_then(|e| e.iter().position(|c| c == k)) {
            key_idx.push(e);
        } else {
            return Err(SnapshotError::SchemaDrift {
                expected_cols: key_columns.to_vec(),
                actual_cols: schema_cols,
            });
        }
    }
    if schema_pk.is_empty() {
        return Err(SnapshotError::NoPrimaryKey(table_name.to_string()));
    }
    let cols = schema_cols;
    let pk = schema_pk;
    let db_text_rows: Vec<Vec<String>> = opt_rows
        .into_iter()
        .map(|row| {
            row.into_iter()
                .map(|cell| cell.unwrap_or_default())
                .collect()
        })
        .collect();
    let (csv_header, csv_rows) = parse_csv(csv_text)?;
    // For each db column, the CSV header name to read (db name, or renamed expected name).
    let mut csv_src: Vec<String> = Vec::new();
    for i in 0..cols.len() {
        let alt = exp.map(|e| e[i].clone()).unwrap_or_default();
        let name = if csv_header.contains(&cols[i]) {
            cols[i].clone()
        } else if !alt.is_empty() && csv_header.contains(&alt) {
            alt
        } else {
            return Err(SnapshotError::SchemaDrift {
                expected_cols: cols.clone(),
                actual_cols: csv_header,
            });
        };
        csv_src.push(name);
    }
    let _val_cols: Vec<String> = (0..cols.len())
        .filter(|i| !key_idx.contains(i))
        .map(|i| csv_src[i].clone())
        .collect();
    let csv_mapped: Vec<Vec<String>> = csv_rows
        .iter()
        .map(|r| {
            csv_src
                .iter()
                .map(|name| match csv_header.iter().position(|h| h == name) {
                    Some(j) => r.get(j).cloned().unwrap_or_default(),
                    None => String::new(),
                })
                .collect()
        })
        .collect();
    let db_grouped = group_by_key(&db_text_rows, &key_idx);
    let csv_grouped = group_by_key(&csv_mapped, &key_idx);
    let mut row_diffs = Vec::new();
    let mut keys: Vec<&String> = db_grouped.keys().chain(csv_grouped.keys()).collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        let a = db_grouped.get(key).cloned().unwrap_or_default();
        let b = csv_grouped.get(key).cloned().unwrap_or_default();
        if a == b {
            continue;
        }
        if b.is_empty() {
            row_diffs.push(format!("key {key:?}: row present only in database"));
        } else if a.is_empty() {
            row_diffs.push(format!("key {key:?}: row present only in csv"));
        } else {
            let n = a.len().min(b.len());
            for r in 0..n {
                for (ci, name) in csv_src.iter().enumerate() {
                    if key_idx.contains(&ci) {
                        continue;
                    }
                    if a[r][ci] != b[r][ci] {
                        row_diffs.push(format!(
                            "key {key:?}: column {name:?} db={:?} csv={:?}",
                            a[r][ci], b[r][ci]
                        ));
                    }
                }
            }
            if a.len() != b.len() {
                row_diffs.push(format!(
                    "key {key:?}: duplicate row count differs (db={}, csv={})",
                    a.len(),
                    b.len()
                ));
            }
        }
    }
    let equivalent = renames.is_empty() && row_diffs.is_empty();
    Ok(DbReconcileReport {
        equivalent,
        columns_renamed: renames,
        row_diff_count: row_diffs.len(),
        row_diffs,
        schema_cols: cols,
        pk_columns: pk,
    })
}

type SqliteTableRows = (String, Vec<String>, Vec<String>, Vec<Vec<Option<String>>>);

fn read_sqlite_table_rows(
    sqlite_bytes: &[u8],
    table_name: Option<&str>,
) -> Result<SqliteTableRows, SnapshotError> {
    let conn = crate::sqlite_rusqlite::validate_header_and_open_bytes(sqlite_bytes)?;
    crate::sqlite_rusqlite::read_table_from_conn(&conn, table_name)
}

/// Return the first non-internal user table name inside a SQLite3 snapshot.
pub fn first_sqlite_table_name(sqlite_bytes: &[u8]) -> Result<String, SnapshotError> {
    let (name, _, _, _) = read_sqlite_table_rows(sqlite_bytes, None)?;
    Ok(name)
}

/// Compare one SQLite3 table across two serialized SQLite3 snapshots.
///
/// Validates headers, truncation, table schema, primary keys, positional column
/// renames, and primary-key (or caller-specified) row diffs cleanly.
pub fn compare_sqlite_snapshots(
    left_bytes: &[u8],
    right_bytes: &[u8],
    table_name: Option<&str>,
    key_columns: &[String],
) -> Result<DbReconcileReport, SnapshotError> {
    let (_ltbl, lcols, lpk, lrows) = read_sqlite_table_rows(left_bytes, table_name)?;
    let (_rtbl, rcols, _rpk, rrows) = read_sqlite_table_rows(right_bytes, table_name)?;
    if lcols.len() != rcols.len() {
        return Err(SnapshotError::SchemaDrift {
            expected_cols: lcols,
            actual_cols: rcols,
        });
    }
    let mut renames = Vec::new();
    for i in 0..lcols.len() {
        if lcols[i] != rcols[i] {
            renames.push((lcols[i].clone(), rcols[i].clone()));
        }
    }
    let effective_keys: Vec<String> = if key_columns.is_empty() {
        lpk.clone()
    } else {
        key_columns.to_vec()
    };
    let mut left_key_idx = Vec::new();
    let mut right_key_idx = Vec::new();
    for k in &effective_keys {
        let li = lcols
            .iter()
            .position(|c| c == k)
            .ok_or_else(|| SnapshotError::SchemaDrift {
                expected_cols: effective_keys.clone(),
                actual_cols: lcols.clone(),
            })?;
        let ri = rcols
            .iter()
            .position(|c| c == k)
            .or_else(|| (li < rcols.len()).then_some(li))
            .ok_or_else(|| SnapshotError::SchemaDrift {
                expected_cols: effective_keys.clone(),
                actual_cols: rcols.clone(),
            })?;
        left_key_idx.push(li);
        right_key_idx.push(ri);
    }
    let left_grouped = group_optional_by_key(&lrows, &left_key_idx);
    let right_grouped = group_optional_by_key(&rrows, &right_key_idx);
    let mut row_diffs = Vec::new();
    let mut keys: Vec<&String> = left_grouped.keys().chain(right_grouped.keys()).collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        let a = left_grouped.get(key).cloned().unwrap_or_default();
        let b = right_grouped.get(key).cloned().unwrap_or_default();
        if a == b {
            continue;
        }
        if b.is_empty() {
            row_diffs.push(format!("key {key:?}: row present only on left"));
        } else if a.is_empty() {
            row_diffs.push(format!("key {key:?}: row present only on right"));
        } else {
            let n = a.len().min(b.len());
            for r in 0..n {
                for (ci, name) in lcols.iter().enumerate() {
                    if left_key_idx.contains(&ci) {
                        continue;
                    }
                    if a[r][ci] != b[r][ci] {
                        row_diffs.push(format!(
                            "key {key:?}: column {name:?} left={:?} right={:?}",
                            a[r][ci], b[r][ci]
                        ));
                    }
                }
            }
            if a.len() != b.len() {
                row_diffs.push(format!(
                    "key {key:?}: duplicate row count differs (left={}, right={})",
                    a.len(),
                    b.len()
                ));
            }
        }
    }
    let equivalent = renames.is_empty() && row_diffs.is_empty();
    Ok(DbReconcileReport {
        equivalent,
        columns_renamed: renames,
        row_diff_count: row_diffs.len(),
        row_diffs,
        schema_cols: lcols,
        pk_columns: lpk,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        build_sqlite_snapshot_bytes(
            4096,
            "users",
            &["id", "name", "score"],
            &["id"],
            &[
                vec![Some("1"), Some("alice"), Some("10")],
                vec![Some("2"), Some("bob"), Some("7")],
            ],
        )
    }

    fn keys(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn valid_snapshot_matches_csv() {
        let db = sample();
        let csv_text = "id,name,score\n1,alice,10\n2,bob,7\n";
        let r = reconcile_sqlite_against_csv(&db, false, "users", csv_text, &keys(&["id"]), None)
            .unwrap();
        assert!(r.equivalent);
        assert_eq!(r.row_diff_count, 0);
        assert!(r.columns_renamed.is_empty());
        assert_eq!(r.pk_columns, keys(&["id"]));
        assert_eq!(r.schema_cols, keys(&["id", "name", "score"]));
    }

    #[test]
    fn r2215_csv_multiline_quoted_cell_with_comma_and_doubled_quote_reconciles() {
        let note = "line1\nline2, \"quoted\"";
        let db = build_sqlite_snapshot_bytes(
            4096,
            "docs",
            &["id", "note"],
            &["id"],
            &[vec![Some("k1"), Some(note)]],
        );
        let csv_text = "id,note\nk1,\"line1\nline2, \"\"quoted\"\"\"\n";
        let rep = reconcile_sqlite_against_csv(&db, false, "docs", csv_text, &keys(&["id"]), None)
            .unwrap();
        assert!(rep.equivalent, "{rep:?}");
        assert_eq!(rep.row_diff_count, 0);
        assert!(rep.row_diffs.is_empty());
    }

    #[test]
    fn renames_are_not_row_diffs() {
        let db = sample();
        let exp = keys(&["user_id", "display_name", "score"]);
        let csv_text = "user_id,display_name,score\n1,alice,10\n2,bob,7\n";
        let r = reconcile_sqlite_against_csv(
            &db,
            false,
            "users",
            csv_text,
            &keys(&["user_id"]),
            Some(&exp),
        )
        .unwrap();
        assert_eq!(
            r.columns_renamed,
            vec![
                ("id".to_string(), "user_id".to_string()),
                ("name".to_string(), "display_name".to_string()),
            ]
        );
        assert_eq!(r.row_diff_count, 0);
        assert!(r.row_diffs.is_empty());
        assert!(!r.equivalent);
    }

    #[test]
    fn cell_value_diff_is_reported() {
        let db = sample();
        let csv_text = "id,name,score\n1,alice,99\n2,bob,7\n";
        let r = reconcile_sqlite_against_csv(&db, false, "users", csv_text, &keys(&["id"]), None)
            .unwrap();
        assert!(!r.equivalent);
        assert_eq!(r.row_diff_count, 1);
        assert!(r.row_diffs[0].contains("score"));
        assert!(r.columns_renamed.is_empty());
    }

    #[test]
    fn missing_primary_key_is_rejected() {
        let db = build_sqlite_snapshot_bytes(
            4096,
            "loose",
            &["id", "v"],
            &[],
            &[vec![Some("1"), Some("x")]],
        );
        let e =
            reconcile_sqlite_against_csv(&db, false, "loose", "id,v\n1,x\n", &keys(&["id"]), None)
                .err()
                .unwrap();
        assert_eq!(e, SnapshotError::NoPrimaryKey("loose".into()));
    }

    #[test]
    fn truncated_snapshot_is_rejected() {
        let db = sample();
        let half = &db[..db.len() / 2];
        let e = reconcile_sqlite_against_csv(
            half,
            false,
            "users",
            "id,name,score\n",
            &keys(&["id"]),
            None,
        )
        .err()
        .unwrap();
        match e {
            SnapshotError::TruncatedSnapshot { actual_bytes, .. } => {
                assert_eq!(actual_bytes, db.len() / 2);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn interrupted_transaction_is_rejected() {
        let db = sample();
        let e = reconcile_sqlite_against_csv(
            &db,
            true,
            "users",
            "id,name,score\n",
            &keys(&["id"]),
            None,
        )
        .err()
        .unwrap();
        assert_eq!(e, SnapshotError::InterruptedTransaction);
    }

    #[test]
    fn schema_drift_is_rejected() {
        let db = sample();
        let csv_text = "id,name,score\n1,alice,10\n2,bob,7\n";
        let e = reconcile_sqlite_against_csv(
            &db,
            false,
            "users",
            csv_text,
            &keys(&["id"]),
            Some(&keys(&["id", "name", "score", "extra"])),
        )
        .err()
        .unwrap();
        match e {
            SnapshotError::SchemaDrift {
                expected_cols,
                actual_cols,
            } => {
                assert_eq!(expected_cols.len(), 4);
                assert_eq!(actual_cols, keys(&["id", "name", "score"]));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn table_not_found_is_rejected() {
        let db = sample();
        let e = reconcile_sqlite_against_csv(&db, false, "nope", "id\n", &keys(&["id"]), None)
            .err()
            .unwrap();
        assert_eq!(e, SnapshotError::TableNotFound("nope".into()));
    }

    #[test]
    fn invalid_header_is_rejected() {
        let e = reconcile_sqlite_against_csv(
            b"not a sqlite file at all!",
            false,
            "users",
            "id\n",
            &keys(&["id"]),
            None,
        )
        .err()
        .unwrap();
        assert_eq!(e, SnapshotError::InvalidHeader);
    }

    #[test]
    fn input_bytes_are_never_mutated() {
        let db = sample();
        let before = db.clone();
        let _ = reconcile_sqlite_against_csv(
            &db,
            false,
            "users",
            "id,name,score\n1,alice,10\n2,bob,7\n",
            &keys(&["id"]),
            None,
        );
        assert_eq!(db, before);
    }

    fn encode_typed_record(fields: &[(u64, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (serial, _) in fields {
            write_varint(&mut body, *serial);
        }
        let mut width = 1usize;
        let mut hdr_size = body.len() + width;
        while varint_width(hdr_size as u64) > width {
            width += 1;
            hdr_size = body.len() + width;
        }
        let mut out = Vec::new();
        write_varint(&mut out, hdr_size as u64);
        out.extend_from_slice(&body);
        for (_, data) in fields {
            out.extend_from_slice(data);
        }
        out
    }

    fn wrap_leaf_cell(rowid: u64, payload: &[u8]) -> Vec<u8> {
        let mut cell = Vec::new();
        write_varint(&mut cell, payload.len() as u64);
        write_varint(&mut cell, rowid);
        cell.extend_from_slice(payload);
        cell
    }

    struct TempSqliteDir {
        path: std::path::PathBuf,
    }

    impl TempSqliteDir {
        fn new(tag: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "diffspan-sqlite-snapshot-{tag}-{}-{seq}-{nanos}",
                std::process::id(),
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn create_db(&self, file_name: &str, sql: &str) -> Vec<u8> {
            let path = self.path.join(file_name);
            {
                let conn = rusqlite::Connection::open(&path).unwrap();
                conn.execute_batch(sql).unwrap();
            }
            std::fs::read(&path).unwrap()
        }
    }

    impl Drop for TempSqliteDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn signed_integers_negative_one_vs_255_are_never_equal() {
        let dir = TempSqliteDir::new("signed-ints");
        let db_neg = dir.create_db(
            "neg.db",
            "CREATE TABLE nums (id INTEGER PRIMARY KEY, val INTEGER); \
             INSERT INTO nums VALUES (1, -1), (2, -2), (3, -123456), (4, -5), \
             (5, -9000000000000);",
        );
        let db_255 = dir.create_db(
            "pos.db",
            "CREATE TABLE nums (id INTEGER PRIMARY KEY, val INTEGER); \
             INSERT INTO nums VALUES (1, 255);",
        );

        let report = compare_sqlite_snapshots(&db_neg, &db_255, Some("nums"), &[]).unwrap();
        assert!(!report.equivalent, "-1 and 255 must never match");
        assert_eq!(report.row_diff_count, 5);
        assert!(report
            .row_diffs
            .iter()
            .any(|line| line.contains("-1") && line.contains("255")));

        // Reconcile against CSV containing every negative width must match cleanly.
        let csv_ok = "id,val\n1,-1\n2,-2\n3,-123456\n4,-5\n5,-9000000000000\n";
        let r_csv =
            reconcile_sqlite_against_csv(&db_neg, false, "nums", csv_ok, &keys(&["id"]), None)
                .unwrap();
        assert!(r_csv.equivalent, "{r_csv:?}");
        assert_eq!(r_csv.row_diff_count, 0);
    }

    #[test]
    fn real_and_blob_serial_types_decode_deterministically() {
        let dir = TempSqliteDir::new("real-blob");
        let db_a = dir.create_db(
            "a.db",
            "CREATE TABLE t (id INTEGER PRIMARY KEY, v); \
             INSERT INTO t VALUES (1, 3.25), (2, X'DEADBEEF'), (3, X'');",
        );
        let db_b = dir.create_db(
            "b.db",
            "CREATE TABLE t (id INTEGER PRIMARY KEY, v); \
             INSERT INTO t VALUES (1, 3.25), (2, X'DEADBEEF'), (3, X'00');",
        );

        let conn = crate::sqlite_rusqlite::validate_header_and_open_bytes(&db_a).unwrap();
        let (_name, cols, pk, rows) =
            crate::sqlite_rusqlite::read_table_from_conn(&conn, Some("t")).unwrap();
        assert_eq!(cols, keys(&["id", "v"]));
        assert_eq!(pk, keys(&["id"]));
        assert_eq!(rows.len(), 3);
        assert!(rows.contains(&vec![Some("1".to_string()), Some("3.25".to_string())]));
        assert!(rows.contains(&vec![Some("2".to_string()), Some("deadbeef".to_string())]));
        assert!(rows.contains(&vec![Some("3".to_string()), Some(String::new())]));

        let real_fmt =
            crate::sqlite_rusqlite::format_value_ref(rusqlite::types::ValueRef::Real(3.25));
        assert_eq!(real_fmt, Some("3.25".to_string()));
        let blob_bytes = [0xDEu8, 0xAD, 0xBE, 0xEF];
        let blob_fmt =
            crate::sqlite_rusqlite::format_value_ref(rusqlite::types::ValueRef::Blob(&blob_bytes));
        assert_eq!(blob_fmt, Some("deadbeef".to_string()));
        let empty_blob_fmt =
            crate::sqlite_rusqlite::format_value_ref(rusqlite::types::ValueRef::Blob(&[]));
        assert_eq!(empty_blob_fmt, Some(String::new()));

        let report = compare_sqlite_snapshots(&db_a, &db_b, Some("t"), &[]).unwrap();
        assert!(
            !report.equivalent,
            "empty blob must not equal one zero byte"
        );
        assert_eq!(report.row_diff_count, 1);
        assert!(report.row_diffs[0].contains("Some(\"\")"));
        assert!(report.row_diffs[0].contains("Some(\"00\")"));
    }

    #[test]
    fn multipage_interior_btree_and_overflow_pages_are_traversed() {
        let dir = TempSqliteDir::new("multipage");
        let long_text = "Z".repeat(600);
        // Seed a genuine internal sqlite_sequence table via an AUTOINCREMENT
        // table, then drop the seed table so only sqlite_sequence and events remain.
        let mut sql = format!(
            "PRAGMA page_size = 512; \
             CREATE TABLE seq_seed (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT); \
             INSERT INTO seq_seed (v) VALUES ('seed'); \
             DROP TABLE seq_seed; \
             CREATE TABLE events ([id] INTEGER PRIMARY KEY, `payload` TEXT); \
             INSERT INTO events VALUES (1, '{long_text}');"
        );
        for i in 2..=45 {
            sql.push_str(&format!("INSERT INTO events VALUES ({i}, 'row-{i}');"));
        }
        let db = dir.create_db("events.db", &sql);

        let conn = crate::sqlite_rusqlite::validate_header_and_open_bytes(&db).unwrap();
        let page_count: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        assert!(
            page_count > 3,
            "expected multi-page database, got {page_count}"
        );
        drop(conn);

        assert_eq!(first_sqlite_table_name(&db).unwrap(), "events");
        let mut csv_text = format!("id,payload\n1,{long_text}\n");
        for i in 2..=45 {
            csv_text.push_str(&format!("{i},row-{i}\n"));
        }
        let rep =
            reconcile_sqlite_against_csv(&db, false, "events", &csv_text, &keys(&["id"]), None)
                .unwrap();
        assert!(rep.equivalent, "{rep:?}");
        assert_eq!(rep.pk_columns, keys(&["id"]));
    }

    #[test]
    fn column_level_pk_and_without_rowid_schema_parsing() {
        let dir = TempSqliteDir::new("schema-pk");

        let db1 = dir.create_db(
            "t1.db",
            "CREATE TABLE t ([k] TEXT PRIMARY KEY NOT NULL, v INT); \
             INSERT INTO t VALUES ('a', 1);",
        );
        let conn1 = crate::sqlite_rusqlite::validate_header_and_open_bytes(&db1).unwrap();
        let (_name, cols1, pk1, rows1) =
            crate::sqlite_rusqlite::read_table_from_conn(&conn1, Some("t")).unwrap();
        assert_eq!(cols1, keys(&["k", "v"]));
        assert_eq!(pk1, keys(&["k"]));
        assert_eq!(
            rows1,
            vec![vec![Some("a".to_string()), Some("1".to_string())]]
        );
        let rep1 =
            reconcile_sqlite_against_csv(&db1, false, "t", "k,v\na,1\n", &keys(&["k"]), None)
                .unwrap();
        assert!(rep1.equivalent, "{rep1:?}");
        assert_eq!(rep1.pk_columns, keys(&["k"]));
        assert_eq!(rep1.schema_cols, keys(&["k", "v"]));

        let db2 = dir.create_db(
            "t2.db",
            "CREATE TABLE t (`id` INTEGER PRIMARY KEY AUTOINCREMENT, x BLOB); \
             INSERT INTO t (x) VALUES (X'CAFE');",
        );
        let conn2 = crate::sqlite_rusqlite::validate_header_and_open_bytes(&db2).unwrap();
        let (_name, cols2, pk2, rows2) =
            crate::sqlite_rusqlite::read_table_from_conn(&conn2, Some("t")).unwrap();
        assert_eq!(cols2, keys(&["id", "x"]));
        assert_eq!(pk2, keys(&["id"]));
        assert_eq!(
            rows2,
            vec![vec![Some("1".to_string()), Some("cafe".to_string())]]
        );
        let rep2 =
            reconcile_sqlite_against_csv(&db2, false, "t", "id,x\n1,cafe\n", &keys(&["id"]), None)
                .unwrap();
        assert!(rep2.equivalent, "{rep2:?}");
        assert_eq!(rep2.pk_columns, keys(&["id"]));

        let db3 = dir.create_db(
            "t3.db",
            "CREATE TABLE t (id INTEGER, v TEXT, PRIMARY KEY (id)) WITHOUT ROWID; \
             INSERT INTO t VALUES (1, 'one');",
        );
        let conn3 = crate::sqlite_rusqlite::validate_header_and_open_bytes(&db3).unwrap();
        let (_name, cols3, pk3, rows3) =
            crate::sqlite_rusqlite::read_table_from_conn(&conn3, Some("t")).unwrap();
        assert_eq!(cols3, keys(&["id", "v"]));
        assert_eq!(pk3, keys(&["id"]));
        assert_eq!(
            rows3,
            vec![vec![Some("1".to_string()), Some("one".to_string())]]
        );
        let rep3 =
            reconcile_sqlite_against_csv(&db3, false, "t", "id,v\n1,one\n", &keys(&["id"]), None)
                .unwrap();
        assert!(rep3.equivalent, "{rep3:?}");
        assert_eq!(rep3.pk_columns, keys(&["id"]));
    }

    #[test]
    fn snapshot_compare_distinguishes_null_from_empty_string() {
        let null_db = build_sqlite_snapshot_bytes(
            4096,
            "items",
            &["id", "val"],
            &["id"],
            &[vec![Some("k"), None]],
        );
        let empty_db = build_sqlite_snapshot_bytes(
            4096,
            "items",
            &["id", "val"],
            &["id"],
            &[vec![Some("k"), Some("")]],
        );
        let rep = compare_sqlite_snapshots(&null_db, &empty_db, Some("items"), &[]).unwrap();
        assert!(!rep.equivalent, "SQL NULL must never equal empty string");
        assert_eq!(rep.row_diff_count, 1);
        assert!(rep.row_diffs[0].contains("None") && rep.row_diffs[0].contains("Some(\"\")"));
    }

    #[test]
    fn nine_byte_varint_negative_rowid_roundtrips() {
        let mut pos = 0usize;
        let decoded = read_varint(&[0xFF; 9], &mut pos).unwrap();
        assert_eq!(decoded, u64::MAX);
        assert_eq!(pos, 9);
        let mut encoded = Vec::new();
        write_varint(&mut encoded, u64::MAX);
        assert_eq!(encoded, vec![0xFF; 9]);

        let ps = 4096usize;
        let sql = "CREATE TABLE \"nums\" (\"id\" INTEGER PRIMARY KEY, \"val\" INTEGER)";
        let schema_rec = schema_payload("nums", sql, 2);
        let s_cell = wrap_leaf_cell(1, &schema_rec);
        let rec = encode_typed_record(&[(0, &[]), (1, &[0xFF])]);
        let mut row_cell = Vec::new();
        write_varint(&mut row_cell, rec.len() as u64);
        write_varint(&mut row_cell, u64::MAX); // rowid -1
        row_cell.extend_from_slice(&rec);
        let hdr = file_header(ps as u16, 2);
        let mut db = leaf_page(ps, 0, 100, &[s_cell]);
        db[..100].copy_from_slice(&hdr);
        db.extend_from_slice(&leaf_page(ps, 0, 0, &[row_cell]));
        assert_eq!(first_sqlite_table_name(&db).unwrap(), "nums");
        let rep = reconcile_sqlite_against_csv(
            &db,
            false,
            "nums",
            "id,val\n-1,-1\n",
            &keys(&["id"]),
            None,
        )
        .unwrap();
        assert!(rep.equivalent, "{rep:?}");
    }

    #[test]
    fn crafted_huge_payload_and_overflow_cycle_return_corrupt_page() {
        let ps = 512usize;
        let sql = "CREATE TABLE \"t\" (\"id\" INTEGER PRIMARY KEY, \"v\" TEXT)";
        let schema_rec = schema_payload("t", sql, 2);
        let s_cell = wrap_leaf_cell(1, &schema_rec);

        // Huge plen varint (u64::MAX) must be rejected without allocation.
        let mut huge_cell = Vec::new();
        write_varint(&mut huge_cell, u64::MAX);
        write_varint(&mut huge_cell, 1);
        let p1 = {
            let mut page = leaf_page(ps, 0, 100, std::slice::from_ref(&s_cell));
            page[..100].copy_from_slice(&file_header(ps as u16, 4));
            page
        };
        let p2_huge = leaf_page(ps, 0, 0, &[huge_cell]);
        let mut db_huge = Vec::with_capacity(ps * 4);
        db_huge.extend_from_slice(&p1);
        db_huge.extend_from_slice(&p2_huge);
        db_huge.extend_from_slice(&vec![0u8; ps * 2]);
        assert!(matches!(
            first_sqlite_table_name(&db_huge).unwrap_err(),
            SnapshotError::CorruptPage(_)
        ));

        // Valid-sized plen whose overflow chain points back to itself.
        let plen = 1500usize;
        let max_local = ps - 35; // 477
        let min_local = ((ps - 12) * 32 / 255) - 23; // 39
        let k = min_local + ((plen - min_local) % (ps - 4));
        let local_len = if k <= max_local { k } else { min_local };
        let mut cycle_cell = Vec::new();
        write_varint(&mut cycle_cell, plen as u64);
        write_varint(&mut cycle_cell, 1u64);
        cycle_cell.extend_from_slice(&vec![0u8; local_len]);
        cycle_cell.extend_from_slice(&3u32.to_be_bytes()); // overflow page 3
        let p2_cycle = leaf_page(ps, 0, 0, &[cycle_cell]);
        let mut p3 = vec![0u8; ps];
        p3[..4].copy_from_slice(&3u32.to_be_bytes()); // self-referential next pointer
        let mut db_cycle = Vec::with_capacity(ps * 4);
        db_cycle.extend_from_slice(&p1);
        db_cycle.extend_from_slice(&p2_cycle);
        db_cycle.extend_from_slice(&p3);
        db_cycle.extend_from_slice(&vec![0u8; ps]);
        assert!(matches!(
            first_sqlite_table_name(&db_cycle).unwrap_err(),
            SnapshotError::CorruptPage(_)
        ));
    }
}
