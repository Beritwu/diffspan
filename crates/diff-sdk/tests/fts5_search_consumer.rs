//! Real on-disk consumer tests for the persistent SQLite FTS5 workspace index.
//! Fixtures are written to temporary directories cleaned up on `Drop`; queries
//! exercise real `.txt`, `.docx`, `.xlsx`, `.pdf`, `.zip`, `.sqlite`,
//! `.parquet`, `.dsvault`, and `.ds` files.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_formats::parquet_scan::{
    encode_parquet_bytes, CellDatum, ColKind, ColumnDef, CompressionKind, RowGroupInput,
};
use diff_sdk::fts5_search::{Fts5SearchHit, Fts5WorkspaceIndex, IncrementalIndexStats};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[cfg(feature = "directory")]
use diff_local::index_store::open_or_recover_store;
#[cfg(feature = "directory")]
use diff_local::index_watch::{DirtyLedger, WatchEvent};
#[cfg(feature = "directory")]
use diff_local::watch_monitor::{LiveOsDirectoryWatcher, ObservedChangeKind};

/// Self-cleaning temporary directory on the real filesystem.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "diffspan-fts5-{tag}-{}-{stamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fixture parent dir");
    }
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

#[cfg(feature = "directory")]
fn write_cloud_placeholder(path: &Path, windows_payload: &[u8]) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = windows_payload;
        let file = fs::File::create(path).expect("create sparse placeholder fixture");
        file.set_len(64 * 1024)
            .expect("extend sparse placeholder fixture");
        drop(file);
        let meta = fs::symlink_metadata(path).expect("stat placeholder fixture");
        if !diff_local::is_cloud_placeholder(&meta) {
            let _ = fs::remove_file(path);
            eprintln!(
                "skipping cloud-placeholder assertion: sparse files are not cloud placeholders on this platform"
            );
            return false;
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o000))
            .expect("chmod placeholder fixture");
        true
    }
    #[cfg(windows)]
    {
        fs::write(path, windows_payload).expect("write placeholder fixture");
        let escaped = path.to_string_lossy().replace('\'', "''");
        let script = format!(
            "$ErrorActionPreference='Stop'; [System.IO.File]::SetAttributes('{escaped}', [System.IO.FileAttributes]::Offline)"
        );
        let status = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status();
        let meta = fs::symlink_metadata(path).expect("stat placeholder fixture");
        if !matches!(status, Ok(status) if status.success())
            || !diff_local::is_cloud_placeholder(&meta)
        {
            eprintln!(
                "skipping cloud-placeholder assertion: unable to set FILE_ATTRIBUTE_OFFLINE in this environment"
            );
            return false;
        }
        true
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, windows_payload);
        false
    }
}

fn zip_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::<u8>::new()));
    for (name, body) in entries {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zip.start_file(*name, options).expect("start zip entry");
        zip.write_all(body).expect("write zip entry");
    }
    zip.finish().expect("finish zip archive").get_ref().clone()
}

fn docx_bytes() -> Vec<u8> {
    const DOCUMENT: &[u8] =
        b"<w:document><w:body><w:p><w:r><w:t>Quarterly report body</w:t></w:r></w:p></w:body></w:document>";
    const FOOTNOTES: &[u8] =
        b"<w:footnotes><w:p><w:r><w:t>FootnoteAuditCanary</w:t></w:r></w:p></w:footnotes>";
    zip_archive(&[
        ("word/document.xml", DOCUMENT),
        ("word/footnotes.xml", FOOTNOTES),
    ])
}

fn xlsx_bytes() -> Vec<u8> {
    let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/><sheet name="Detail" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>"#;
    let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
    let workbook_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#;
    let shared_strings = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="3" uniqueCount="3"><si><t>SummaryHeader</t></si><si><t>DetailHeader</t></si><si><t>SheetTwoRowCanary</t></si></sst>"#;
    let sheet1 = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>"#;
    let sheet2 = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="s"><v>2</v></c></row></sheetData></worksheet>"#;
    zip_archive(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
        ("xl/sharedStrings.xml", shared_strings.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ("xl/worksheets/sheet2.xml", sheet2.as_bytes()),
    ])
}

fn pdf_bytes(payload: &[u8]) -> Vec<u8> {
    let mut stream = format!("<< /Length {} >>\nstream\n", payload.len()).into_bytes();
    stream.extend_from_slice(payload);
    stream.extend_from_slice(b"\nendstream");
    let objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
        stream,
    ];
    let mut pdf = b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        pdf.extend_from_slice(body);
        if !body.ends_with(b"\n") {
            pdf.push(b'\n');
        }
        pdf.extend_from_slice(b"endobj\n");
    }
    let xref_pos = pdf.len();
    let size = objects.len() + 1;
    pdf.extend_from_slice(format!("xref\n0 {size}\n0000000000 65535 f \n").as_bytes());
    for offset in offsets {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n")
            .as_bytes(),
    );
    pdf
}

fn parquet_bytes() -> Vec<u8> {
    let schema = vec![ColumnDef {
        name: "memo".to_string(),
        kind: ColKind::Utf8,
    }];
    let groups = vec![RowGroupInput {
        partition_path: None,
        codec: CompressionKind::Uncompressed,
        rows: vec![vec![CellDatum::Text("ParquetMetricCanary".to_string())]],
    }];
    encode_parquet_bytes(&schema, &groups).expect("encode parquet fixture")
}

fn write_sqlite_fixture(root: &Path) {
    let path = root.join("db/store.sqlite");
    fs::create_dir_all(path.parent().expect("sqlite parent")).expect("create sqlite dir");
    let conn = rusqlite::Connection::open(&path).expect("open sqlite fixture");
    conn.execute_batch(
        "CREATE TABLE invoices (id INTEGER PRIMARY KEY, memo TEXT);\n\
         INSERT INTO invoices (id, memo) VALUES (1, 'SqliteInvoiceCanary');",
    )
    .expect("populate sqlite fixture");
    drop(conn);
}

fn setup_corpus(root: &Path) {
    write_file(
        root,
        "notes/cn.txt",
        "Project Phoenix 差异计算引擎合同金额 2026".as_bytes(),
    );
    write_file(root, "docs/report.docx", &docx_bytes());
    write_file(root, "sheets/ledger.xlsx", &xlsx_bytes());
    let bundle = zip_archive(&[("inner/audit.csv", &b"id,memo\n1,ZipMemberCsvCanary\n"[..])]);
    write_file(root, "archives/bundle.zip", &bundle);
    write_sqlite_fixture(root);
    write_file(root, "data/metrics.parquet", &parquet_bytes());
    write_file(
        root,
        "pdf/brief.pdf",
        &pdf_bytes(b"BT (PdfPageTextCanary) Tj ET"),
    );
    for rel in ["secrets/personal.dsvault", "secrets/backup.ds"] {
        write_file(root, rel, b"NEVER_INDEX_VAULT_SECRET_TOKEN_XYZ");
    }
}

fn sync_root(index: &mut Fts5WorkspaceIndex, root: &Path) -> IncrementalIndexStats {
    index
        .sync_root_incremental(root)
        .unwrap_or_else(|e| panic!("sync {}: {e}", root.display()))
}

fn hit_for(index: &Fts5WorkspaceIndex, query: &str, expected_rel: &str) -> Fts5SearchHit {
    let hits = index
        .search(query, 10)
        .unwrap_or_else(|e| panic!("search {query:?}: {e}"));
    assert_eq!(hits.len(), 1, "query {query:?} expected one hit: {hits:?}");
    let hit = hits.into_iter().next().expect("single hit");
    assert_eq!(hit.rel_path, expected_rel, "query {query:?}");
    hit
}

fn assert_no_hits(index: &Fts5WorkspaceIndex, query: &str) {
    let hits = index
        .search(query, 10)
        .unwrap_or_else(|e| panic!("search {query:?}: {e}"));
    assert!(
        hits.is_empty(),
        "query {query:?} unexpectedly hit: {hits:?}"
    );
}

#[test]
fn tempdir_multi_format_index_query_locators_and_vault_privacy() {
    let dir = TempDir::new("multi-format");
    setup_corpus(dir.path());
    let db_path = dir.path().join(".diffspan-fts").join("index.db");
    let mut index = Fts5WorkspaceIndex::open(&db_path).expect("open fts5 index");
    let stats = sync_root(&mut index, dir.path());
    assert_eq!(
        (
            stats.scanned_files,
            stats.indexed_or_updated,
            stats.skipped_unchanged,
            stats.removed_files
        ),
        (9, 9, 0, 0)
    );

    assert_eq!(hit_for(&index, "Phoenix", "notes/cn.txt").doc_kind, "text");
    assert_eq!(hit_for(&index, "计算", "notes/cn.txt").doc_kind, "text");

    let footnote = hit_for(&index, "FootnoteAuditCanary", "docs/report.docx");
    assert_eq!(
        (
            footnote.container_or_sheet.as_str(),
            footnote.doc_kind.as_str()
        ),
        ("word/footnotes.xml", "docx")
    );
    let sheet = hit_for(&index, "SheetTwoRowCanary", "sheets/ledger.xlsx");
    assert_eq!(
        (
            sheet.container_or_sheet.as_str(),
            sheet.page_or_row.as_str(),
            sheet.doc_kind.as_str()
        ),
        ("Detail", "row:2", "xlsx")
    );
    let archived = hit_for(&index, "ZipMemberCsvCanary", "archives/bundle.zip");
    assert_eq!(
        (
            archived.container_or_sheet.as_str(),
            archived.doc_kind.as_str()
        ),
        ("inner/audit.csv", "archive")
    );
    let sqlite = hit_for(&index, "SqliteInvoiceCanary", "db/store.sqlite");
    assert_eq!(
        (
            sqlite.container_or_sheet.as_str(),
            sqlite.page_or_row.as_str(),
            sqlite.doc_kind.as_str()
        ),
        ("invoices", "row:1", "sqlite")
    );
    let parquet = hit_for(&index, "ParquetMetricCanary", "data/metrics.parquet");
    assert_eq!(
        (parquet.page_or_row.as_str(), parquet.doc_kind.as_str()),
        ("row:1", "parquet")
    );
    let pdf = hit_for(&index, "PdfPageTextCanary", "pdf/brief.pdf");
    assert_eq!(
        (
            pdf.container_or_sheet.as_str(),
            pdf.page_or_row.as_str(),
            pdf.doc_kind.as_str()
        ),
        ("pdf", "page:1", "pdf")
    );

    assert_no_hits(&index, "NEVER_INDEX_VAULT_SECRET_TOKEN_XYZ");
    for (query, rel) in [
        ("personal", "secrets/personal.dsvault"),
        ("backup.ds", "secrets/backup.ds"),
    ] {
        let hit = hit_for(&index, query, rel);
        assert!(hit.metadata_only, "query {query:?}");
        assert_eq!(hit.doc_kind, "vault_metadata", "query {query:?}");
    }

    drop(index);
    let reopened = Fts5WorkspaceIndex::open(&db_path).expect("reopen fts5 index");
    assert_eq!(reopened.indexed_file_count().expect("count"), 9);
    hit_for(&reopened, "SheetTwoRowCanary", "sheets/ledger.xlsx");
    hit_for(&reopened, "计算", "notes/cn.txt");
    hit_for(&reopened, "SqliteInvoiceCanary", "db/store.sqlite");
    assert_no_hits(&reopened, "NEVER_INDEX_VAULT_SECRET_TOKEN_XYZ");
}

#[test]
fn tempdir_incremental_update_skip_and_delete() {
    let dir = TempDir::new("incremental");
    setup_corpus(dir.path());
    let db_path = dir.path().join(".diffspan-fts").join("index.db");
    let mut index = Fts5WorkspaceIndex::open(&db_path).expect("open fts5 index");
    sync_root(&mut index, dir.path());

    write_file(dir.path(), "notes/cn.txt", b"UpdatedPhoenixToken");
    write_file(dir.path(), "extra.txt", b"AddedFileToken");
    fs::remove_file(dir.path().join("archives/bundle.zip")).expect("remove bundle.zip");

    let stats = sync_root(&mut index, dir.path());
    assert_eq!(stats.scanned_files, 9);
    assert!(
        stats.skipped_unchanged >= 4,
        "expected skipped files: {stats:?}"
    );
    assert_eq!(
        (stats.indexed_or_updated, stats.removed_files),
        (2, 1),
        "{stats:?}"
    );
    assert_eq!(index.indexed_file_count().expect("count"), 9);
    assert_no_hits(&index, "ZipMemberCsvCanary");
    hit_for(&index, "UpdatedPhoenixToken", "notes/cn.txt");
    hit_for(&index, "AddedFileToken", "extra.txt");
}

#[cfg(feature = "directory")]
#[test]
fn tempdir_dirty_ledger_watcher_and_index_store_sync() {
    let dir = TempDir::new("directory-sync");
    let root = dir.path();
    write_file(root, "notes/base.txt", b"LedgerSyncBaseToken");
    write_file(root, "modify_me.txt", b"ModifyBeforeToken");
    write_file(root, "remove_me.txt", b"RemoveMeToken");
    let db_path = root.join(".diffspan-fts").join("index.db");
    let mut index = Fts5WorkspaceIndex::open(&db_path).expect("open fts5 index");
    let initial = sync_root(&mut index, root);
    assert_eq!((initial.scanned_files, initial.indexed_or_updated), (3, 3));

    write_file(root, "modify_me.txt", b"ModifyAfterToken");
    write_file(root, "create_me.txt", b"CreateAfterToken");
    fs::remove_file(root.join("remove_me.txt")).expect("remove fixture");
    let mut ledger = DirtyLedger::new(1);
    ledger.record_event(WatchEvent::Create {
        rel_path: "create_me.txt".to_string(),
    });
    ledger.record_event(WatchEvent::Modify {
        rel_path: "modify_me.txt".to_string(),
    });
    ledger.record_event(WatchEvent::Remove {
        rel_path: "remove_me.txt".to_string(),
    });
    assert_eq!(ledger.dirty_paths.len(), 3);

    let dirty_stats = index
        .apply_dirty_ledger(root, &mut ledger)
        .expect("apply dirty ledger");
    assert_eq!(
        (
            dirty_stats.scanned_files,
            dirty_stats.indexed_or_updated,
            dirty_stats.removed_files
        ),
        (2, 2, 1),
        "{dirty_stats:?}"
    );
    assert!(ledger.dirty_paths.is_empty());
    assert_eq!(ledger.checkpoint_epoch, 2);
    hit_for(&index, "ModifyAfterToken", "modify_me.txt");
    hit_for(&index, "CreateAfterToken", "create_me.txt");
    assert_no_hits(&index, "RemoveMeToken");
    assert_no_hits(&index, "ModifyBeforeToken");

    let store_dir = root.join(".diffspan-store");
    let (store_sync, committed) = index
        .sync_with_index_store(root, &store_dir)
        .expect("sync index store");
    assert_eq!(committed, 3);
    assert_eq!(committed, index.indexed_file_count().expect("count"));
    assert_eq!(
        (
            store_sync.scanned_files,
            store_sync.indexed_or_updated,
            store_sync.skipped_unchanged
        ),
        (3, 0, 3),
        "{store_sync:?}"
    );
    let (store_state, _) = open_or_recover_store(&store_dir, "fts5");
    assert_eq!(store_state.entries.len(), 3);
    assert!(store_state.entries.contains_key("create_me.txt"));
    assert!(!store_state.entries.contains_key("remove_me.txt"));

    let mut watcher = LiveOsDirectoryWatcher::new(
        root,
        vec![".diffspan-fts".to_string(), ".diffspan-store".to_string()],
        None,
    )
    .expect("create live OS watcher");
    write_file(root, "notes/base.txt", b"WatcherModifyToken");
    write_file(root, "notes/watcher_added.txt", b"WatcherAddToken");

    let changes = watcher.poll_once().expect("poll watcher once");
    let updated: Vec<&str> = changes
        .iter()
        .filter_map(|change| match &change.kind {
            ObservedChangeKind::Updated => Some(change.rel_path.as_str()),
            _ => None,
        })
        .collect();
    assert!(updated.contains(&"notes/base.txt"), "{changes:?}");
    assert!(updated.contains(&"notes/watcher_added.txt"), "{changes:?}");
    assert!(
        changes.iter().all(|change| !matches!(
            &change.kind,
            ObservedChangeKind::Removed | ObservedChangeKind::UnknownGap { .. }
        )),
        "unexpected removal or gap: {changes:?}"
    );

    let watch_stats = index
        .apply_watch_changes(root, &changes)
        .expect("apply watch changes");
    assert_eq!(
        (
            watch_stats.scanned_files,
            watch_stats.indexed_or_updated,
            watch_stats.removed_files
        ),
        (2, 2, 0),
        "{watch_stats:?}"
    );
    hit_for(&index, "WatcherModifyToken", "notes/base.txt");
    hit_for(&index, "WatcherAddToken", "notes/watcher_added.txt");
    assert_no_hits(&index, "LedgerSyncBaseToken");

    watcher.stop().expect("stop watcher");
    drop(watcher);
}

#[test]
fn tempdir_soft_delete_history_search_and_purge() {
    let dir = TempDir::new("soft-delete-history");
    let root = dir.path();
    write_file(
        root,
        "notes/active.txt",
        b"ActiveFileCanaryToken SharedHistoryCanaryToken",
    );
    write_file(
        root,
        "notes/history.txt",
        b"HistoricalTxtCanaryToken SharedHistoryCanaryToken",
    );
    write_file(root, "docs/history.docx", &docx_bytes());
    let db_path = root.join(".diffspan-fts").join("index.db");
    let mut index = Fts5WorkspaceIndex::open(&db_path).expect("open fts5 index");
    let initial = sync_root(&mut index, root);
    assert_eq!(
        (initial.scanned_files, initial.indexed_or_updated),
        (3, 3),
        "{initial:?}"
    );
    hit_for(&index, "HistoricalTxtCanaryToken", "notes/history.txt");
    hit_for(&index, "FootnoteAuditCanary", "docs/history.docx");

    fs::remove_file(root.join("notes/history.txt")).expect("remove history.txt");
    fs::remove_file(root.join("docs/history.docx")).expect("remove history.docx");
    let stats = sync_root(&mut index, root);
    assert_eq!(
        (stats.removed_files, stats.indexed_or_updated),
        (2, 0),
        "{stats:?}"
    );
    assert_eq!(index.indexed_file_count().expect("active count"), 1);
    assert_eq!(index.soft_deleted_file_count().expect("deleted count"), 2);
    assert_no_hits(&index, "HistoricalTxtCanaryToken");
    assert_no_hits(&index, "FootnoteAuditCanary");
    assert!(index
        .search_with_history("FootnoteAuditCanary", 10, false)
        .expect("search_with_history false")
        .is_empty());

    let txt_history = index
        .search_deleted_history("HistoricalTxtCanaryToken", 10)
        .expect("search deleted txt");
    assert_eq!(txt_history.len(), 1, "{txt_history:?}");
    assert_eq!(txt_history[0].rel_path, "notes/history.txt");
    assert!(txt_history[0].deleted_history);
    let docx_history = index
        .search_with_history("FootnoteAuditCanary", 10, true)
        .expect("search_with_history true");
    assert_eq!(docx_history.len(), 1, "{docx_history:?}");
    assert_eq!(docx_history[0].rel_path, "docs/history.docx");
    assert_eq!(docx_history[0].doc_kind, "docx");
    assert!(docx_history[0].deleted_history);

    let deleted_only = index
        .search_deleted_history("SharedHistoryCanaryToken", 10)
        .expect("deleted shared");
    assert_eq!(deleted_only.len(), 1, "{deleted_only:?}");
    assert_eq!(deleted_only[0].rel_path, "notes/history.txt");
    assert!(deleted_only[0].deleted_history);
    let active_only = index
        .search("SharedHistoryCanaryToken", 10)
        .expect("active shared");
    assert_eq!(active_only.len(), 1, "{active_only:?}");
    assert_eq!(active_only[0].rel_path, "notes/active.txt");
    assert!(!active_only[0].deleted_history);
    let combined = index
        .search_with_history("SharedHistoryCanaryToken", 10, true)
        .expect("combined shared");
    assert_eq!(combined.len(), 2, "{combined:?}");
    let combined_deleted: Vec<&str> = combined
        .iter()
        .filter(|hit| hit.deleted_history)
        .map(|hit| hit.rel_path.as_str())
        .collect();
    assert_eq!(combined_deleted, ["notes/history.txt"].as_slice());
    let combined_active: Vec<&str> = combined
        .iter()
        .filter(|hit| !hit.deleted_history)
        .map(|hit| hit.rel_path.as_str())
        .collect();
    assert_eq!(combined_active, ["notes/active.txt"].as_slice());

    assert_eq!(index.purge_deleted().expect("purge"), 2);
    assert_eq!(index.soft_deleted_file_count().expect("deleted count"), 0);
    assert_eq!(index.indexed_file_count().expect("active count"), 1);
    assert!(index
        .search_deleted_history("HistoricalTxtCanaryToken", 10)
        .expect("deleted txt after purge")
        .is_empty());
    assert!(index
        .search_with_history("FootnoteAuditCanary", 10, true)
        .expect("deleted docx after purge")
        .is_empty());
    let remaining = index
        .search_with_history("SharedHistoryCanaryToken", 10, true)
        .expect("remaining shared");
    assert_eq!(remaining.len(), 1, "{remaining:?}");
    assert_eq!(remaining[0].rel_path, "notes/active.txt");
    assert!(!remaining[0].deleted_history);
}

#[cfg(feature = "directory")]
#[test]
fn tempdir_incremental_apply_skips_cloud_placeholders_without_reading() {
    let dir = TempDir::new("cloud-placeholder-incremental");
    let root = dir.path();
    write_file(root, "live.txt", b"ConsumerLiveToken");
    write_file(root, "transition.txt", b"TransitionBeforeToken");
    if !write_cloud_placeholder(&root.join("cloud-stub.txt"), b"CloudStubSecretCanary") {
        return;
    }
    let db_path = root.join(".diffspan-fts").join("index.db");
    let mut index = Fts5WorkspaceIndex::open(&db_path).expect("open fts5 index");

    let mut ledger = DirtyLedger::new(1);
    assert!(!ledger.need_rescan);
    ledger.record_event(WatchEvent::Create {
        rel_path: "live.txt".to_string(),
    });
    ledger.record_event(WatchEvent::Create {
        rel_path: "cloud-stub.txt".to_string(),
    });
    assert!(!ledger.need_rescan);
    let dirty = index
        .apply_dirty_ledger(root, &mut ledger)
        .expect("apply dirty ledger with placeholder");
    assert_eq!(
        (
            dirty.scanned_files,
            dirty.indexed_or_updated,
            dirty.removed_files
        ),
        (1, 1, 0),
        "{dirty:?}"
    );
    assert_eq!(index.indexed_file_count().expect("count"), 1);
    hit_for(&index, "ConsumerLiveToken", "live.txt");
    assert_no_hits(&index, "CloudStubSecretCanary");

    let mut create_transition = DirtyLedger::new(2);
    create_transition.record_event(WatchEvent::Create {
        rel_path: "transition.txt".to_string(),
    });
    assert!(!create_transition.need_rescan);
    let created = index
        .apply_dirty_ledger(root, &mut create_transition)
        .expect("index transition fixture");
    assert_eq!(
        (created.scanned_files, created.indexed_or_updated),
        (1, 1),
        "{created:?}"
    );
    assert_eq!(index.indexed_file_count().expect("count"), 2);
    hit_for(&index, "TransitionBeforeToken", "transition.txt");

    // Replace the indexed file with a dehydrated cloud placeholder and deliver
    // a dirty update for it: no panic, no stub read, clean soft transition.
    fs::remove_file(root.join("transition.txt")).expect("remove transition fixture");
    assert!(write_cloud_placeholder(
        &root.join("transition.txt"),
        b"TransitionAfterDehydrationCanary"
    ));
    let mut dehydrate = DirtyLedger::new(3);
    dehydrate.record_event(WatchEvent::Modify {
        rel_path: "transition.txt".to_string(),
    });
    assert!(!dehydrate.need_rescan);
    let transitioned = index
        .apply_dirty_ledger(root, &mut dehydrate)
        .expect("apply dirty ledger after dehydration");
    assert_eq!(
        (
            transitioned.scanned_files,
            transitioned.indexed_or_updated,
            transitioned.removed_files
        ),
        (0, 0, 1),
        "{transitioned:?}"
    );
    assert_eq!(index.indexed_file_count().expect("count"), 1);
    assert_eq!(index.soft_deleted_file_count().expect("deleted count"), 1);
    assert_no_hits(&index, "TransitionBeforeToken");
    assert_no_hits(&index, "TransitionAfterDehydrationCanary");
    hit_for(&index, "ConsumerLiveToken", "live.txt");

    let mut repeat = DirtyLedger::new(4);
    repeat.record_event(WatchEvent::Modify {
        rel_path: "cloud-stub.txt".to_string(),
    });
    assert!(!repeat.need_rescan);
    let noop = index
        .apply_dirty_ledger(root, &mut repeat)
        .expect("repeat dirty update for placeholder");
    assert_eq!(
        (
            noop.scanned_files,
            noop.indexed_or_updated,
            noop.removed_files
        ),
        (0, 0, 0),
        "{noop:?}"
    );
    assert_eq!(index.indexed_file_count().expect("count"), 1);
}
