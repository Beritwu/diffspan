//! Safe `rusqlite`-backed SQLite inspection and multi-table comparison helpers.
//!
//! This module complements the pure-Rust snapshot parser in
//! [`crate::sqlite_snapshot`] with read-only access through the bundled SQLite
//! engine. All deserialization is performed in memory with read-only mode, and
//! path-based access never writes sidecar files next to the source database:
//! when a database has a `-wal` file without a `-shm` file (or is otherwise
//! WAL-mode without its shared-memory index), the database and its sidecars
//! are copied into a disposable temporary staging directory and replayed there.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::sqlite_snapshot::{DbReconcileReport, SnapshotError};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum combined bytes copied into a staging directory (256 MiB).
const STAGING_CAP_BYTES: u64 = 256 * 1024 * 1024;

/// Counter used to make staging directory names unique within a process.
static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Report produced by comparing every user table in two SQLite databases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteAllTablesReport {
    /// Deterministic list of user table names found on the left database.
    pub left_tables: Vec<String>,
    /// Deterministic list of user table names found on the right database.
    pub right_tables: Vec<String>,
    /// Tables present only on the left database, in left table order.
    pub left_only_tables: Vec<String>,
    /// Tables present only on the right database, in right table order.
    pub right_only_tables: Vec<String>,
    /// Per-table reconciliation reports keyed by table name, sorted by name.
    pub table_reports: BTreeMap<String, DbReconcileReport>,
    /// Per-table comparison failures keyed by table name, sorted by name.
    pub table_errors: BTreeMap<String, String>,
    /// True when both databases have the same tables and every table is equivalent.
    pub equivalent: bool,
}

/// Extracted SQLite table payload: `(table_name, column_names, primary_key_columns, rows)`.
pub type ExtractedSqliteTable = (String, Vec<String>, Vec<String>, Vec<Vec<Option<String>>>);

/// A temporary directory that owns staged SQLite database copies and removes
/// itself (best effort) when dropped.
#[derive(Debug)]
pub struct TempStagingDir {
    /// Filesystem location of the isolated staging directory.
    path: PathBuf,
}

impl TempStagingDir {
    /// Create a fresh, uniquely named staging directory under the system temp dir.
    fn create() -> Result<Self, SnapshotError> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "diffspan-sqlite-stage-{}-{}-{}",
            std::process::id(),
            seq,
            nanos
        ));
        std::fs::create_dir_all(&path).map_err(|err| {
            SnapshotError::CorruptPage(format!("create sqlite staging directory: {err}"))
        })?;
        Ok(Self { path })
    }

    /// Return the staging directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempStagingDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Map a `rusqlite` error to [`SnapshotError::CorruptPage`].
fn map_sqlite_err(err: rusqlite::Error) -> SnapshotError {
    SnapshotError::CorruptPage(err.to_string())
}

/// Map an I/O error to [`SnapshotError::CorruptPage`].
fn map_io_err(err: std::io::Error) -> SnapshotError {
    SnapshotError::CorruptPage(err.to_string())
}

/// Encode bytes as lowercase hexadecimal.
fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Quote a SQLite identifier with double quotes, escaping embedded quotes.
pub fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Convert a SQLite value reference into an optional comparable string.
///
/// SQL `NULL` maps to `None`; all other storage classes map to `Some(...)`
/// so that `NULL` is never conflated with the empty string.
pub fn format_value_ref(v: ValueRef<'_>) -> Option<String> {
    match v {
        ValueRef::Null => None,
        ValueRef::Integer(i) => Some(i.to_string()),
        ValueRef::Real(f) => Some(f.to_string()),
        ValueRef::Text(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => Some(encode_hex(bytes)),
    }
}

/// Validate the 100-byte SQLite3 header, then load the bytes into an in-memory
/// read-only `rusqlite` connection.
///
/// Header validation happens before deserialization so malformed or half-copied
/// snapshots fail with [`SnapshotError::InvalidHeader`] or
/// [`SnapshotError::TruncatedSnapshot`] rather than an opaque SQLite error.
pub fn validate_header_and_open_bytes(sqlite_bytes: &[u8]) -> Result<Connection, SnapshotError> {
    if sqlite_bytes.len() < 100 || &sqlite_bytes[0..16] != b"SQLite format 3\0" {
        return Err(SnapshotError::InvalidHeader);
    }
    let raw_page_size = u16::from_be_bytes([sqlite_bytes[16], sqlite_bytes[17]]);
    let page_size = if raw_page_size == 1 {
        65536
    } else {
        raw_page_size as usize
    };
    if page_size < 512 || !page_size.is_power_of_two() || page_size > 65536 {
        return Err(SnapshotError::InvalidHeader);
    }
    let reserved = sqlite_bytes[20] as usize;
    let usable_size = page_size
        .checked_sub(reserved)
        .filter(|&u| u >= 480)
        .ok_or(SnapshotError::InvalidHeader)?;
    if usable_size < 4 || usable_size > page_size {
        return Err(SnapshotError::InvalidHeader);
    }
    let db_pages = u32::from_be_bytes([
        sqlite_bytes[28],
        sqlite_bytes[29],
        sqlite_bytes[30],
        sqlite_bytes[31],
    ]) as usize;
    let expected_bytes = if db_pages == 0 {
        page_size
    } else {
        db_pages
            .checked_mul(page_size)
            .ok_or(SnapshotError::InvalidHeader)?
    };
    if expected_bytes > sqlite_bytes.len() {
        return Err(SnapshotError::TruncatedSnapshot {
            expected_bytes,
            actual_bytes: sqlite_bytes.len(),
        });
    }

    let mut conn = Connection::open_in_memory().map_err(map_sqlite_err)?;
    conn.deserialize_read_exact(
        rusqlite::MAIN_DB,
        Cursor::new(sqlite_bytes),
        sqlite_bytes.len(),
        true,
    )
    .map_err(map_sqlite_err)?;
    Ok(conn)
}

/// Run `PRAGMA integrity_check(1)` and verify the single result is `"ok"`.
///
/// Any SQLite error or non-`"ok"` message is surfaced as
/// [`SnapshotError::CorruptPage`] so malformed B-tree pages fail closed.
pub fn check_integrity(conn: &Connection) -> Result<(), SnapshotError> {
    let result = conn.query_row("PRAGMA integrity_check(1)", [], |row| {
        row.get::<_, String>(0)
    });
    match result {
        Ok(message) if message.eq_ignore_ascii_case("ok") => Ok(()),
        Ok(message) => Err(SnapshotError::CorruptPage(format!(
            "integrity_check failed: {message}"
        ))),
        Err(err) => Err(SnapshotError::CorruptPage(err.to_string())),
    }
}

/// Parse a possibly quoted SQL identifier from the start of `s`.
fn parse_ident(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start();
    let first = s.chars().next()?;
    let (closing, is_bracket) = match first {
        '"' => (Some('"'), false),
        '`' => (Some('`'), false),
        '[' => (Some(']'), true),
        _ => (None, false),
    };
    if let Some(close) = closing {
        let mut out = String::new();
        let mut chars = s[first.len_utf8()..].char_indices().peekable();
        while let Some((idx, ch)) = chars.next() {
            if ch == close {
                if !is_bracket {
                    if let Some(&(_, next_ch)) = chars.peek() {
                        if next_ch == close {
                            chars.next();
                            out.push(ch);
                            continue;
                        }
                    }
                }
                let consumed = first.len_utf8() + idx + ch.len_utf8();
                return Some((out, &s[consumed..]));
            }
            out.push(ch);
        }
        None
    } else {
        let end = s
            .find(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ';' | ','))
            .unwrap_or(s.len());
        if end == 0 {
            None
        } else {
            Some((s[..end].to_string(), &s[end..]))
        }
    }
}

/// Extract `(table_name, module_name)` from a `CREATE VIRTUAL TABLE` statement.
fn parse_virtual_table_sql(sql: &str) -> Option<(String, String)> {
    const PREFIX: &str = "CREATE VIRTUAL TABLE";
    let trimmed = sql.trim_start();
    if trimmed.len() <= PREFIX.len()
        || !trimmed.as_bytes()[..PREFIX.len()].eq_ignore_ascii_case(PREFIX.as_bytes())
    {
        return None;
    }
    let rest = &trimmed[PREFIX.len()..];
    if !rest.chars().next().is_some_and(char::is_whitespace) {
        return None;
    }
    let (first, rest) = parse_ident(rest)?;
    let (name, rest) = if first.eq_ignore_ascii_case("IF") {
        let (not_tok, rest) = parse_ident(rest)?;
        if !not_tok.eq_ignore_ascii_case("NOT") {
            return None;
        }
        let (exists_tok, rest) = parse_ident(rest)?;
        if !exists_tok.eq_ignore_ascii_case("EXISTS") {
            return None;
        }
        parse_ident(rest)?
    } else {
        (first, rest)
    };
    let (using_tok, rest) = parse_ident(rest)?;
    if !using_tok.eq_ignore_ascii_case("USING") {
        return None;
    }
    let (module, _) = parse_ident(rest)?;
    Some((name, module.to_ascii_lowercase()))
}

/// Return the internal shadow-table suffixes created by a virtual table module.
fn shadow_table_suffixes(module: &str) -> &'static [&'static str] {
    match module {
        "fts5" => &["_data", "_idx", "_content", "_docsize", "_config"],
        "fts3" | "fts4" => &["_content", "_segments", "_segdir", "_docsize", "_stat"],
        "rtree" | "rtree_i32" => &["_node", "_rowid", "_parent"],
        _ => &[],
    }
}

/// Check whether `name` is a shadow table of a declared virtual table.
fn is_virtual_shadow_table(name: &str, virtual_tables: &[(String, String)]) -> bool {
    let lower = name.to_ascii_lowercase();
    virtual_tables.iter().any(|(base, module)| {
        let base_lower = base.to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix(&base_lower) else {
            return false;
        };
        shadow_table_suffixes(module)
            .iter()
            .any(|suffix| rest.eq_ignore_ascii_case(suffix))
    })
}

/// List user table names without running `check_integrity` (caller decides).
fn list_tables_internal(conn: &Connection) -> Result<Vec<String>, SnapshotError> {
    let mut stmt = conn
        .prepare(
            "SELECT name, sql FROM sqlite_schema \
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY rowid",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })
        .map_err(map_sqlite_err)?;
    let mut raw = Vec::new();
    for row in rows {
        raw.push(row.map_err(map_sqlite_err)?);
    }
    let mut virtual_tables = Vec::new();
    for (_name, sql) in &raw {
        if let Some(sql) = sql {
            if let Some(virtual_table) = parse_virtual_table_sql(sql) {
                virtual_tables.push(virtual_table);
            }
        }
    }
    let mut tables = Vec::new();
    for (name, _sql) in raw {
        if !is_virtual_shadow_table(&name, &virtual_tables) {
            tables.push(name);
        }
    }
    Ok(tables)
}

/// List user tables in a connection after verifying database integrity.
///
/// Internal `sqlite_%` tables are excluded, and FTS3/4/5 and R*Tree shadow
/// tables are excluded when their base virtual table is present. Ordering is
/// deterministic (`sqlite_schema` rowid order).
pub fn list_tables_in_conn(conn: &Connection) -> Result<Vec<String>, SnapshotError> {
    check_integrity(conn)?;
    list_tables_internal(conn)
}

/// Read a table's resolved name, columns, primary-key columns and rows.
fn read_table_internal(
    conn: &Connection,
    table_name: Option<&str>,
) -> Result<ExtractedSqliteTable, SnapshotError> {
    let tables = list_tables_internal(conn)?;
    let resolved_name = match table_name {
        Some(name) => {
            if tables.iter().any(|t| t == name) {
                name.to_string()
            } else {
                return Err(SnapshotError::TableNotFound(name.to_string()));
            }
        }
        None => tables
            .into_iter()
            .next()
            .ok_or_else(|| SnapshotError::TableNotFound("(none)".to_string()))?,
    };

    let pragma_sql = format!("PRAGMA table_info({})", quote_ident(&resolved_name));
    let mut stmt = conn.prepare(&pragma_sql).map_err(map_sqlite_err)?;
    let info_rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(5)?,
            ))
        })
        .map_err(map_sqlite_err)?;
    let mut column_info: Vec<(i64, String, i64)> = Vec::new();
    for row in info_rows {
        column_info.push(row.map_err(map_sqlite_err)?);
    }
    column_info.sort_by_key(|(cid, _, _)| *cid);
    let cols: Vec<String> = column_info
        .iter()
        .map(|(_, name, _)| name.clone())
        .collect();

    let mut pk_pairs: Vec<(i64, String)> = column_info
        .iter()
        .filter(|(_, _, pk)| *pk > 0)
        .map(|(_, name, pk)| (*pk, name.clone()))
        .collect();
    pk_pairs.sort_by_key(|(pk, _)| *pk);
    let pk_cols: Vec<String> = pk_pairs.into_iter().map(|(_, name)| name).collect();
    if pk_cols.is_empty() {
        return Err(SnapshotError::NoPrimaryKey(resolved_name));
    }

    let select_sql = format!("SELECT * FROM {}", quote_ident(&resolved_name));
    let mut select_stmt = conn.prepare(&select_sql).map_err(map_sqlite_err)?;
    let col_count = select_stmt.column_count();
    let mut rows_iter = select_stmt.query([]).map_err(map_sqlite_err)?;
    let mut data_rows: Vec<Vec<Option<String>>> = Vec::new();
    while let Some(row) = rows_iter.next().map_err(map_sqlite_err)? {
        let mut cells = Vec::with_capacity(col_count);
        for idx in 0..col_count {
            let value = row.get_ref(idx).map_err(map_sqlite_err)?;
            cells.push(format_value_ref(value));
        }
        data_rows.push(cells);
    }
    Ok((resolved_name, cols, pk_cols, data_rows))
}

/// Read one table from a connection after checking integrity.
///
/// When `table_name` is `None`, the first user table is selected. The returned
/// tuple is `(resolved_name, columns_in_cid_order, pk_columns_in_pk_order,
/// rows)`. Tables without a declared primary key produce
/// [`SnapshotError::NoPrimaryKey`]. `WITHOUT ROWID` composite primary keys are
/// preserved in the declared key order.
pub fn read_table_from_conn(
    conn: &Connection,
    table_name: Option<&str>,
) -> Result<ExtractedSqliteTable, SnapshotError> {
    check_integrity(conn)?;
    read_table_internal(conn, table_name)
}

/// Validate bytes, open them in memory, and list user tables.
pub fn list_sqlite_tables(sqlite_bytes: &[u8]) -> Result<Vec<String>, SnapshotError> {
    let conn = validate_header_and_open_bytes(sqlite_bytes)?;
    list_tables_in_conn(&conn)
}

/// Build the path of a SQLite sidecar file (for example `db-wal` or `db-shm`).
fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Check whether the database header indicates WAL mode (read/write version 2,2).
fn header_indicates_wal(path: &Path) -> bool {
    let mut header = [0u8; 20];
    match std::fs::File::open(path).and_then(|mut file| file.read_exact(&mut header)) {
        Ok(()) => header[18] == 2 && header[19] == 2,
        Err(_) => false,
    }
}

/// Copy a single regular file into staging while enforcing the total size cap.
fn copy_capped(src: &Path, dst: &Path, total: &mut u64) -> Result<(), SnapshotError> {
    let meta = std::fs::symlink_metadata(src).map_err(map_io_err)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SnapshotError::CorruptPage(format!(
            "staging source is not a regular file: {}",
            src.display()
        )));
    }
    *total = total
        .checked_add(meta.len())
        .ok_or_else(|| SnapshotError::CorruptPage("sqlite staging size overflow".to_string()))?;
    if *total > STAGING_CAP_BYTES {
        return Err(SnapshotError::CorruptPage(format!(
            "sqlite snapshot sidecars exceed staging cap of {STAGING_CAP_BYTES} bytes"
        )));
    }
    std::fs::copy(src, dst).map_err(map_io_err)?;
    Ok(())
}

/// Copy a database and its sidecars into an isolated temp directory and open it
/// read-write only inside that disposable directory so SQLite can replay
/// committed WAL frames without touching the source directory.
fn stage_and_open_readonly(
    path: &Path,
) -> Result<(Connection, Option<TempStagingDir>), SnapshotError> {
    let staging = TempStagingDir::create()?;
    let staged_db = staging.path().join("snapshot.db");
    let mut total = 0u64;
    copy_capped(path, &staged_db, &mut total)?;

    let src_wal = sidecar_path(path, "-wal");
    let dst_wal = sidecar_path(&staged_db, "-wal");
    if src_wal.exists() {
        copy_capped(&src_wal, &dst_wal, &mut total)?;
    }
    let src_shm = sidecar_path(path, "-shm");
    let dst_shm = sidecar_path(&staged_db, "-shm");
    if src_shm.exists() {
        copy_capped(&src_shm, &dst_shm, &mut total)?;
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&staged_db, flags).map_err(map_sqlite_err)?;
    Ok((conn, Some(staging)))
}

/// Open a SQLite database path read-only without writing sidecar files into the
/// source directory.
///
/// When `<path>-wal` exists without `<path>-shm` (common on Windows after a
/// crash or when a writer has closed mid-replay), or when the header marks the
/// database as WAL-mode without a shared-memory index, the database and its
/// sidecars (capped at 256 MiB) are copied to an isolated [`TempStagingDir`]
/// and opened there. Otherwise the original path is opened with
/// `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`; if that fails, staging is
/// attempted as a fallback. Directories and symlinks are rejected.
pub fn open_sqlite_path_readonly(
    path: &Path,
) -> Result<(Connection, Option<TempStagingDir>), SnapshotError> {
    let meta = std::fs::symlink_metadata(path).map_err(map_io_err)?;
    if meta.file_type().is_symlink() || meta.file_type().is_dir() {
        return Err(SnapshotError::CorruptPage(format!(
            "sqlite path is not a regular file: {}",
            path.display()
        )));
    }
    let has_wal = sidecar_path(path, "-wal").exists();
    let has_shm = sidecar_path(path, "-shm").exists();
    if (has_wal && !has_shm) || (header_indicates_wal(path) && !has_shm) {
        return stage_and_open_readonly(path);
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    match Connection::open_with_flags(path, flags) {
        Ok(conn) => Ok((conn, None)),
        Err(first_err) => match stage_and_open_readonly(path) {
            Ok(pair) => Ok(pair),
            Err(_) => Err(map_sqlite_err(first_err)),
        },
    }
}

/// Open a path, run `f` against its connection, and release the connection
/// before dropping any staging directory (important on Windows).
fn with_opened_path<T>(
    path: &Path,
    f: impl FnOnce(&Connection) -> Result<T, SnapshotError>,
) -> Result<T, SnapshotError> {
    let (conn, staging) = open_sqlite_path_readonly(path)?;
    let result = f(&conn);
    drop(conn);
    drop(staging);
    result
}

/// List user tables from a SQLite database path without modifying its directory.
pub fn list_sqlite_tables_from_path(path: &Path) -> Result<Vec<String>, SnapshotError> {
    with_opened_path(path, list_tables_in_conn)
}

/// Encode a single key cell in a collision-free, `NULL`-distinct form.
fn encode_key_cell(cell: &Option<String>) -> String {
    match cell {
        None => "N:".to_string(),
        Some(text) => format!("S{}:{}", text.len(), text),
    }
}

/// Encode a full composite or single-column key from row cells.
fn encode_row_key(row: &[Option<String>], key_idx: &[usize]) -> String {
    let mut out = String::new();
    for (pos, &idx) in key_idx.iter().enumerate() {
        if pos > 0 {
            out.push('|');
        }
        out.push_str(&encode_key_cell(row.get(idx).unwrap_or(&None)));
    }
    out
}

/// Group rows by key columns, sorting rows within each group for determinism.
fn group_optional_by_key(
    rows: &[Vec<Option<String>>],
    key_idx: &[usize],
) -> BTreeMap<String, Vec<Vec<Option<String>>>> {
    let mut grouped: BTreeMap<String, Vec<Vec<Option<String>>>> = BTreeMap::new();
    for row in rows {
        let key = encode_row_key(row, key_idx);
        grouped.entry(key).or_default().push(row.clone());
    }
    for values in grouped.values_mut() {
        values.sort();
    }
    grouped
}

/// Compare two resolved table snapshots using the shared reconciliation contract.
fn compare_table_data(
    left: &ExtractedSqliteTable,
    right: &ExtractedSqliteTable,
    key_columns: &[String],
) -> Result<DbReconcileReport, SnapshotError> {
    let lcols = &left.1;
    let lpk = &left.2;
    let lrows = &left.3;
    let rcols = &right.1;
    let rrows = &right.3;
    if lcols.len() != rcols.len() {
        return Err(SnapshotError::SchemaDrift {
            expected_cols: lcols.clone(),
            actual_cols: rcols.clone(),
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
    for key in &effective_keys {
        let li = lcols
            .iter()
            .position(|c| c == key)
            .ok_or_else(|| SnapshotError::SchemaDrift {
                expected_cols: effective_keys.clone(),
                actual_cols: lcols.clone(),
            })?;
        let ri = rcols
            .iter()
            .position(|c| c == key)
            .or_else(|| (li < rcols.len()).then_some(li))
            .ok_or_else(|| SnapshotError::SchemaDrift {
                expected_cols: effective_keys.clone(),
                actual_cols: rcols.clone(),
            })?;
        left_key_idx.push(li);
        right_key_idx.push(ri);
    }
    let left_grouped = group_optional_by_key(lrows, &left_key_idx);
    let right_grouped = group_optional_by_key(rrows, &right_key_idx);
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
        schema_cols: lcols.clone(),
        pk_columns: lpk.clone(),
    })
}

/// Compare every user table across two open SQLite connections.
///
/// Both connections are integrity-checked once. Tables present only on one side
/// are reported in `left_only_tables` / `right_only_tables`. Common tables are
/// reconciled with positional column-rename detection and primary-key (or
/// caller-supplied) key grouping; per-table schema/key failures are recorded in
/// `table_errors` and force `equivalent` to `false`.
pub fn compare_connections_all_tables(
    left: &Connection,
    right: &Connection,
    key_columns: &[String],
) -> Result<SqliteAllTablesReport, SnapshotError> {
    check_integrity(left)?;
    check_integrity(right)?;
    let left_tables = list_tables_internal(left)?;
    let right_tables = list_tables_internal(right)?;
    let left_set: std::collections::BTreeSet<&str> =
        left_tables.iter().map(String::as_str).collect();
    let right_set: std::collections::BTreeSet<&str> =
        right_tables.iter().map(String::as_str).collect();
    let left_only_tables: Vec<String> = left_tables
        .iter()
        .filter(|t| !right_set.contains(t.as_str()))
        .cloned()
        .collect();
    let right_only_tables: Vec<String> = right_tables
        .iter()
        .filter(|t| !left_set.contains(t.as_str()))
        .cloned()
        .collect();

    let mut table_reports = BTreeMap::new();
    let mut table_errors = BTreeMap::new();
    let mut all_equivalent = true;
    for table in left_tables
        .iter()
        .filter(|t| right_set.contains(t.as_str()))
    {
        let outcome = (|| -> Result<DbReconcileReport, SnapshotError> {
            let left_data = read_table_internal(left, Some(table))?;
            let right_data = read_table_internal(right, Some(table))?;
            compare_table_data(&left_data, &right_data, key_columns)
        })();
        match outcome {
            Ok(report) => {
                if !report.equivalent {
                    all_equivalent = false;
                }
                table_reports.insert(table.clone(), report);
            }
            Err(err) => {
                all_equivalent = false;
                table_errors.insert(table.clone(), format!("{err:?}"));
            }
        }
    }
    let equivalent = all_equivalent
        && left_only_tables.is_empty()
        && right_only_tables.is_empty()
        && table_errors.is_empty();
    Ok(SqliteAllTablesReport {
        left_tables,
        right_tables,
        left_only_tables,
        right_only_tables,
        table_reports,
        table_errors,
        equivalent,
    })
}

/// Compare every user table across two serialized SQLite3 snapshots.
pub fn compare_sqlite_all_tables(
    left_bytes: &[u8],
    right_bytes: &[u8],
    key_columns: &[String],
) -> Result<SqliteAllTablesReport, SnapshotError> {
    let left = validate_header_and_open_bytes(left_bytes)?;
    let right = validate_header_and_open_bytes(right_bytes)?;
    compare_connections_all_tables(&left, &right, key_columns)
}

/// Compare every user table across two SQLite database paths using the safe
/// read-only/WAL-staging opener.
pub fn compare_sqlite_paths(
    left_path: &Path,
    right_path: &Path,
    key_columns: &[String],
) -> Result<SqliteAllTablesReport, SnapshotError> {
    with_opened_path(left_path, |left| {
        with_opened_path(right_path, |right| {
            compare_connections_all_tables(left, right, key_columns)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "diffspan-rusqlite-test-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ))
    }

    fn db_bytes_from_sql(sql: &str) -> Vec<u8> {
        let dir = unique_test_dir("bytes");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(sql).unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        bytes
    }

    #[test]
    fn invalid_and_truncated_headers_are_rejected() {
        assert_eq!(
            validate_header_and_open_bytes(&[]).err(),
            Some(SnapshotError::InvalidHeader)
        );
        let bytes = db_bytes_from_sql(
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1,'a');",
        );
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            validate_header_and_open_bytes(&bad_magic).err(),
            Some(SnapshotError::InvalidHeader)
        );
        let truncated = &bytes[..bytes.len() - 16];
        match validate_header_and_open_bytes(truncated) {
            Err(SnapshotError::TruncatedSnapshot {
                expected_bytes,
                actual_bytes,
            }) => {
                assert_eq!(actual_bytes, truncated.len());
                assert!(expected_bytes > actual_bytes);
            }
            other => panic!("expected TruncatedSnapshot, got {other:?}"),
        }
    }

    #[test]
    fn multi_table_compare_reports_added_removed_and_differing_rows() {
        let left_sql = "CREATE TABLE a(id INTEGER PRIMARY KEY, v TEXT); \
            INSERT INTO a VALUES (1,'same'),(2,'old'); \
            CREATE TABLE b(id INTEGER PRIMARY KEY, v TEXT); \
            INSERT INTO b VALUES (1,'only-left');";
        let right_sql = "CREATE TABLE a(id INTEGER PRIMARY KEY, v TEXT); \
            INSERT INTO a VALUES (1,'same'),(2,'new'); \
            CREATE TABLE c(id INTEGER PRIMARY KEY, v TEXT); \
            INSERT INTO c VALUES (1,'only-right');";
        let left = db_bytes_from_sql(left_sql);
        let right = db_bytes_from_sql(right_sql);

        assert_eq!(
            list_sqlite_tables(&left).unwrap(),
            vec!["a".to_string(), "b".to_string()]
        );
        assert_eq!(
            list_sqlite_tables(&right).unwrap(),
            vec!["a".to_string(), "c".to_string()]
        );

        let report = compare_sqlite_all_tables(&left, &right, &[]).unwrap();
        assert!(!report.equivalent);
        assert_eq!(report.left_tables, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(report.right_tables, vec!["a".to_string(), "c".to_string()]);
        assert_eq!(report.left_only_tables, vec!["b".to_string()]);
        assert_eq!(report.right_only_tables, vec!["c".to_string()]);
        assert!(report.table_errors.is_empty());
        let table_a = &report.table_reports["a"];
        assert!(!table_a.equivalent);
        assert_eq!(table_a.row_diff_count, 1);
        assert_eq!(table_a.pk_columns, vec!["id".to_string()]);
        assert_eq!(table_a.schema_cols, vec!["id".to_string(), "v".to_string()]);

        let same = compare_sqlite_all_tables(&left, &left, &[]).unwrap();
        assert!(same.equivalent);
        assert!(same.left_only_tables.is_empty());
        assert!(same.right_only_tables.is_empty());
        assert!(same.table_errors.is_empty());
        assert_eq!(same.table_reports.len(), 2);
    }

    #[test]
    fn column_rename_and_null_empty_distinction() {
        let left = db_bytes_from_sql(
            "CREATE TABLE t(id INTEGER PRIMARY KEY, old_col TEXT); \
             INSERT INTO t VALUES (1, NULL);",
        );
        let right = db_bytes_from_sql(
            "CREATE TABLE t(id INTEGER PRIMARY KEY, new_col TEXT); \
             INSERT INTO t VALUES (1, '');",
        );
        let report = compare_sqlite_all_tables(&left, &right, &[]).unwrap();
        assert!(!report.equivalent);
        let table = &report.table_reports["t"];
        assert_eq!(
            table.columns_renamed,
            vec![("old_col".to_string(), "new_col".to_string())]
        );
        assert_eq!(table.row_diff_count, 1);
    }

    #[test]
    fn without_rowid_composite_pk_table_diffing() {
        let left = db_bytes_from_sql(
            "CREATE TABLE kv (k1 TEXT, k2 INTEGER, val TEXT, PRIMARY KEY (k1, k2)) WITHOUT ROWID; \
             INSERT INTO kv VALUES ('a',1,'x'),('b',2,'y');",
        );
        let right = db_bytes_from_sql(
            "CREATE TABLE kv (k1 TEXT, k2 INTEGER, val TEXT, PRIMARY KEY (k1, k2)) WITHOUT ROWID; \
             INSERT INTO kv VALUES ('a',1,'x'),('b',2,'changed');",
        );
        let report = compare_sqlite_all_tables(&left, &right, &[]).unwrap();
        assert!(!report.equivalent);
        assert!(report.table_errors.is_empty());
        let table = &report.table_reports["kv"];
        assert_eq!(table.pk_columns, vec!["k1".to_string(), "k2".to_string()]);
        assert_eq!(
            table.schema_cols,
            vec!["k1".to_string(), "k2".to_string(), "val".to_string()]
        );
        assert_eq!(table.row_diff_count, 1);
        assert_eq!(table.row_diffs.len(), 1);
    }

    #[test]
    fn utf16le_database_with_cjk_text_roundtrips() {
        let sql = "PRAGMA encoding = 'UTF-16le'; \
            CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT); \
            INSERT INTO t VALUES (1,'差异计算引擎'),(2,'café');";
        let bytes = db_bytes_from_sql(sql);
        assert_eq!(
            &bytes[56..60],
            b"\x00\x00\x00\x02".as_slice(),
            "header should mark UTF-16le encoding"
        );
        let conn = validate_header_and_open_bytes(&bytes).unwrap();
        let encoding: String = conn
            .query_row("PRAGMA encoding", [], |row| row.get(0))
            .unwrap();
        assert_eq!(encoding.to_ascii_uppercase(), "UTF-16LE");
        assert_eq!(list_tables_in_conn(&conn).unwrap(), vec!["t".to_string()]);
        let (name, cols, pk, rows) = read_table_from_conn(&conn, None).unwrap();
        assert_eq!(name, "t");
        assert_eq!(cols, vec!["id".to_string(), "body".to_string()]);
        assert_eq!(pk, vec!["id".to_string()]);
        assert_eq!(rows.len(), 2);
        assert!(rows
            .iter()
            .any(|row| row[1].as_deref() == Some("差异计算引擎")));
        assert!(rows.iter().any(|row| row[1].as_deref() == Some("café")));
        let report = compare_sqlite_all_tables(&bytes, &bytes, &[]).unwrap();
        assert!(report.equivalent);
    }

    #[test]
    fn fts5_virtual_table_supports_english_and_cjk() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE VIRTUAL TABLE docs USING fts5(path, body); \
             INSERT INTO docs(path, body) VALUES ('en','quick brown rust fox'), ('cjk','差异 计算 引擎');",
        )
        .unwrap();
        check_integrity(&conn).unwrap();
        assert_eq!(
            list_tables_in_conn(&conn).unwrap(),
            vec!["docs".to_string()]
        );
        let mut stmt = conn
            .prepare("SELECT path FROM docs WHERE docs MATCH ?1 ORDER BY path")
            .unwrap();
        let english: Vec<String> = stmt
            .query_map(["rust"], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(english, vec!["en".to_string()]);
        let cjk: Vec<String> = stmt
            .query_map(["计算"], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(cjk, vec!["cjk".to_string()]);
        let sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'docs'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(sql.to_ascii_lowercase().contains("using fts5"));
        let shadow_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name LIKE 'docs\\_%' ESCAPE '\\'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(shadow_count > 0, "FTS5 creates internal shadow tables");
    }

    #[test]
    fn wal_without_shm_replays_committed_rows_without_touching_source() {
        let src_dir = unique_test_dir("wal-src");
        let snap_dir = unique_test_dir("wal-snap");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&snap_dir).unwrap();
        let src_db = src_dir.join("source.db");
        let snap_db = snap_dir.join("snapshot.db");

        {
            let conn = Connection::open(&src_db).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL; \
                 PRAGMA wal_autocheckpoint = 0; \
                 CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); \
                 INSERT INTO t VALUES (1,'one'),(2,'two');",
            )
            .unwrap();
            let src_wal = sidecar_path(&src_db, "-wal");
            assert!(src_wal.exists(), "committed frames must reside in -wal");
            std::fs::copy(&src_db, &snap_db).unwrap();
            let snap_wal = sidecar_path(&snap_db, "-wal");
            std::fs::copy(&src_wal, &snap_wal).unwrap();
            let src_shm = sidecar_path(&src_db, "-shm");
            let snap_shm = sidecar_path(&snap_db, "-shm");
            if src_shm.exists() {
                let _ = std::fs::copy(&src_shm, &snap_shm);
            }
            if snap_shm.exists() {
                std::fs::remove_file(&snap_shm).unwrap();
            }
        }

        let snap_shm = sidecar_path(&snap_db, "-shm");
        let snap_wal = sidecar_path(&snap_db, "-wal");
        assert!(snap_wal.exists());
        assert!(!snap_shm.exists(), "snapshot starts with db + wal only");

        let tables = list_sqlite_tables_from_path(&snap_db).unwrap();
        assert_eq!(tables, vec!["t".to_string()]);
        assert!(
            !snap_shm.exists(),
            "reading must not create -shm next to source database"
        );

        let (conn, staging) = open_sqlite_path_readonly(&snap_db).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM t", [], |row| row.get(0))
            .unwrap();
        let value: String = conn
            .query_row("SELECT v FROM t WHERE id = 2", [], |row| row.get(0))
            .unwrap();
        drop(conn);
        drop(staging);
        assert_eq!(count, 2);
        assert_eq!(value, "two");
        assert!(!snap_shm.exists());

        let report = compare_sqlite_paths(&snap_db, &snap_db, &[]).unwrap();
        assert!(report.equivalent);
        assert!(report.table_errors.is_empty());
        assert_eq!(report.table_reports["t"].row_diff_count, 0);
        assert!(
            !snap_shm.exists(),
            "compare must not leave -shm in source directory"
        );
        let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(&snap_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names.len(), 2, "snapshot dir must contain only db and wal");

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&snap_dir);
    }

    #[test]
    fn quote_ident_escapes_embedded_double_quotes() {
        assert_eq!(quote_ident("plain"), "\"plain\"");
        assert_eq!(quote_ident("we\"ird"), "\"we\"\"ird\"");
    }
}
