//! Integration tests for surgical `.xlsx` cell writeback (`diff_formats::xlsx_write`).

#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_formats::xlsx::{read_workbook, CellValue, XlsxLimits, XlsxSide};
use diff_formats::xlsx_write::{edit_xlsx_cell_in_place, XlsxCellWriteKind, XlsxWriteError};
use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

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
            "diffspan-xlsx-write-{tag}-{}-{stamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp dir");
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

fn build_xlsx(entries: &[(&str, &str)], method: CompressionMethod) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::<u8>::new()));
    let opts = SimpleFileOptions::default().compression_method(method);
    for (name, content) in entries {
        writer.start_file(*name, opts).expect("start entry");
        writer.write_all(content.as_bytes()).expect("write entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn read_zip_entries(bytes: &[u8]) -> HashMap<String, Vec<u8>> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("open zip");
    let mut out = HashMap::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).expect("entry");
        let name = entry.name().expect("name").into_owned();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).expect("read entry");
        out.insert(name, buf);
    }
    out
}

const CONTENT_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#;
const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
const WORKBOOK_NO_CALCPR: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Ledger" sheetId="1" r:id="rId1"/><sheet name="Notes" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
const WORKBOOK_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/><Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>"#;
const STYLES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><!-- keep untouched byte-for-byte --></styleSheet>"#;
const SHARED_STRINGS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2"><si><t>Total</t></si><si><t>Audit</t></si></sst>"#;
const SHEET2_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>1</v></c></row></sheetData></worksheet>"#;

fn fixture_xlsx(sheet1: &str, workbook: &str) -> Vec<u8> {
    build_xlsx(
        &[
            ("[Content_Types].xml", CONTENT_TYPES),
            ("_rels/.rels", ROOT_RELS),
            ("xl/workbook.xml", workbook),
            ("xl/_rels/workbook.xml.rels", WORKBOOK_RELS),
            ("xl/styles.xml", STYLES_XML),
            ("xl/sharedStrings.xml", SHARED_STRINGS),
            ("xl/worksheets/sheet1.xml", sheet1),
            ("xl/worksheets/sheet2.xml", SHEET2_XML),
        ],
        CompressionMethod::Deflated,
    )
}

#[test]
fn restores_formula_clears_stale_cache_sets_calc_on_load_and_preserves_other_entries() {
    let dir = TempDir::new("formula-restore");
    let path = dir.path().join("book.xlsx");
    // Tampered cell C14 has static value 9999 with style s="7" and stale t="n".
    let sheet1 = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cols><col min="1" max="3" width="18"/></cols><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="14"><c r="B14"><v>10</v></c><c r="C14" s="7" t="n"><v>9999</v></c></row></sheetData></worksheet>"#;
    let original = fixture_xlsx(sheet1, WORKBOOK_NO_CALCPR);
    fs::write(&path, &original).expect("write fixture");
    let entries_before = read_zip_entries(&original);

    let res = edit_xlsx_cell_in_place(&path, Some("Ledger"), "c14", "=SUM(B2:B10)", false)
        .expect("edit formula");
    assert_eq!(res.sheet_name, "Ledger");
    assert_eq!(res.sheet_part, "xl/worksheets/sheet1.xml");
    assert_eq!(res.cell_ref, "C14");
    assert_eq!(res.value_kind, XlsxCellWriteKind::Formula);
    assert!(res.calc_on_load_enabled);
    assert_eq!(res.bytes_before, original.len());

    let updated = fs::read(&path).expect("read back");
    assert_eq!(res.bytes_after, updated.len());
    assert_eq!(res.readback_digest, ContentRevision::of_bytes(&updated).0);
    assert!(res.readback_digest.starts_with("blake3:"));

    // Re-parse with diff_formats::xlsx::read_workbook.
    let wb = read_workbook(&updated, &XlsxLimits::default(), XlsxSide::Left).expect("parse xlsx");
    let sheet = wb.sheet("Ledger").expect("Ledger sheet");
    let c14 = sheet
        .cells
        .iter()
        .find(|c| c.reference == "C14")
        .expect("C14 cell");
    assert_eq!(c14.style_id.as_deref(), Some("7"));
    assert_eq!(c14.type_code, "");
    match &c14.value {
        CellValue::Formula {
            formula,
            cached_value,
        } => {
            assert_eq!(formula, "SUM(B2:B10)");
            assert!(cached_value.is_none(), "stale cached <v> must be cleared");
        }
        other => panic!("expected Formula, got {other:?}"),
    }

    let entries_after = read_zip_entries(&updated);
    // xl/workbook.xml must enable fullCalcOnLoad="1".
    let wb_xml = std::str::from_utf8(&entries_after["xl/workbook.xml"]).expect("utf8 workbook");
    assert!(
        wb_xml.contains(r#"<calcPr fullCalcOnLoad="1"/>"#),
        "workbook.xml missing calcPr: {wb_xml}"
    );
    // Untouched entries remain byte-identical.
    for untouched in [
        "[Content_Types].xml",
        "_rels/.rels",
        "xl/_rels/workbook.xml.rels",
        "xl/styles.xml",
        "xl/sharedStrings.xml",
        "xl/worksheets/sheet2.xml",
    ] {
        assert_eq!(
            entries_before[untouched], entries_after[untouched],
            "untouched entry {untouched} changed"
        );
    }
    // <cols> in sheet1 preserved.
    let sheet1_after =
        std::str::from_utf8(&entries_after["xl/worksheets/sheet1.xml"]).expect("utf8 sheet1");
    assert!(sheet1_after.contains(r#"<cols><col min="1" max="3" width="18"/></cols>"#));
}

#[test]
fn force_formula_and_existing_calc_pr_flag_are_patched() {
    let dir = TempDir::new("calcpr-patch");
    let path = dir.path().join("calc.xlsx");
    let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Ledger" sheetId="1" r:id="rId1"/></sheets><calcPr calcId="191029" fullCalcOnLoad="0"/></workbook>"#;
    let sheet1 = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><f>A2+1</f><v>42</v></c></row></sheetData></worksheet>"#;
    fs::write(&path, fixture_xlsx(sheet1, workbook)).expect("write");

    let res = edit_xlsx_cell_in_place(&path, None, "A1", r#"IF(A2<10,"low","high")"#, true)
        .expect("force formula");
    assert_eq!(res.value_kind, XlsxCellWriteKind::Formula);
    let updated = fs::read(&path).expect("read");
    let entries = read_zip_entries(&updated);
    let wb_xml = std::str::from_utf8(&entries["xl/workbook.xml"]).expect("wb");
    assert!(wb_xml.contains(r#"fullCalcOnLoad="1""#), "{wb_xml}");
    assert!(wb_xml.contains(r#"calcId="191029""#), "{wb_xml}");

    let wb = read_workbook(&updated, &XlsxLimits::default(), XlsxSide::Left).expect("parse");
    let a1 = &wb.sheet("Ledger").expect("sheet").cells[0];
    match &a1.value {
        CellValue::Formula {
            formula,
            cached_value,
        } => {
            assert_eq!(formula, r#"IF(A2<10,"low","high")"#);
            assert!(cached_value.is_none());
        }
        other => panic!("expected Formula, got {other:?}"),
    }
}

#[test]
fn writes_numeric_and_escaped_inline_text_and_inserts_sorted_rows_and_cells() {
    let dir = TempDir::new("types-and-insert");
    let path = dir.path().join("insert.xlsx");
    let sheet1 = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="D1"><v>4</v></c></row><row r="5"><c r="A5"><v>5</v></c></row></sheetData></worksheet>"#;
    fs::write(&path, fixture_xlsx(sheet1, WORKBOOK_NO_CALCPR)).expect("write");

    // Insert missing cell B1 (numeric) between A1 and D1.
    let num_res =
        edit_xlsx_cell_in_place(&path, Some("Ledger"), "B1", "-123.45", false).expect("numeric");
    assert_eq!(num_res.value_kind, XlsxCellWriteKind::Number);
    assert!(!num_res.calc_on_load_enabled);

    // Insert missing row 3 cell C3 (inlineStr with XML special chars and leading space).
    let txt_res =
        edit_xlsx_cell_in_place(&path, Some("Ledger"), "C3", " A < B & \"C\" > 'D'", false)
            .expect("text");
    assert_eq!(txt_res.value_kind, XlsxCellWriteKind::Text);

    // Leading-zero code must remain text, not numeric.
    let id_res =
        edit_xlsx_cell_in_place(&path, Some("Ledger"), "C1", "00123", false).expect("leading zero");
    assert_eq!(id_res.value_kind, XlsxCellWriteKind::Text);

    let updated = fs::read(&path).expect("read");
    let entries = read_zip_entries(&updated);
    let xml = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("xml");
    // Row order: r="1" < r="3" < r="5".
    let r1 = xml.find(r#"<row r="1">"#).expect("row 1");
    let r3 = xml.find(r#"<row r="3">"#).expect("row 3");
    let r5 = xml.find(r#"<row r="5">"#).expect("row 5");
    assert!(r1 < r3 && r3 < r5, "rows not sorted: {xml}");
    // Cell order in row 1: A1 < B1 < D1 and C1 between B1 and D1.
    let a1 = xml.find(r#"r="A1""#).expect("A1");
    let b1 = xml.find(r#"r="B1""#).expect("B1");
    let c1 = xml.find(r#"r="C1""#).expect("C1");
    let d1 = xml.find(r#"r="D1""#).expect("D1");
    assert!(a1 < b1 && b1 < c1 && c1 < d1, "cells not sorted: {xml}");

    // Re-parse and verify values.
    let wb = read_workbook(&updated, &XlsxLimits::default(), XlsxSide::Left).expect("parse");
    let s = wb.sheet("Ledger").expect("sheet");
    let b1_cell = s.cells.iter().find(|c| c.reference == "B1").expect("B1");
    assert!(matches!(&b1_cell.value, CellValue::Number { raw, .. } if raw == "-123.45"));
    let c1_cell = s.cells.iter().find(|c| c.reference == "C1").expect("C1");
    assert!(matches!(&c1_cell.value, CellValue::InlineStr { value } if value == "00123"));
    let c3_cell = s.cells.iter().find(|c| c.reference == "C3").expect("C3");
    assert!(
        matches!(&c3_cell.value, CellValue::InlineStr { value } if value.contains("A < B & \"C\" > 'D'")),
        "unexpected C3: {:?}",
        c3_cell.value
    );
}

#[test]
fn rejects_zip_slip_targets() {
    let dir = TempDir::new("zip-slip");
    let sheet1 = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>"#;
    for bad_target in [
        "../evil.xml",
        "/xl/worksheets/sheet1.xml",
        r"worksheets\sheet1.xml",
    ] {
        let bad_rels = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="{bad_target}"/></Relationships>"#
        );
        let bytes = build_xlsx(
            &[
                ("[Content_Types].xml", CONTENT_TYPES),
                ("_rels/.rels", ROOT_RELS),
                ("xl/workbook.xml", WORKBOOK_NO_CALCPR),
                ("xl/_rels/workbook.xml.rels", &bad_rels),
                ("xl/worksheets/sheet1.xml", sheet1),
            ],
            CompressionMethod::Stored,
        );
        let path = dir.path().join("slip.xlsx");
        fs::write(&path, bytes).expect("write");
        let err = edit_xlsx_cell_in_place(&path, Some("Ledger"), "A1", "1", false)
            .expect_err("must reject zip-slip target");
        assert!(
            matches!(err, XlsxWriteError::ZipSlipTarget { .. }),
            "expected ZipSlipTarget for {bad_target}, got {err:?}"
        );
    }
}

#[test]
fn inserts_into_empty_sheet_data_and_self_closing_row_and_rejects_bad_inputs() {
    let dir = TempDir::new("edge-cases");

    // Empty self-closing <sheetData/>.
    let empty_path = dir.path().join("empty.xlsx");
    let empty_sheet = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>"#;
    fs::write(&empty_path, fixture_xlsx(empty_sheet, WORKBOOK_NO_CALCPR)).expect("write empty");
    let res = edit_xlsx_cell_in_place(&empty_path, Some("Ledger"), "B2", "42", false)
        .expect("insert into empty sheetData");
    assert_eq!(res.cell_ref, "B2");
    assert_eq!(res.value_kind, XlsxCellWriteKind::Number);
    let wb = read_workbook(
        &fs::read(&empty_path).expect("read"),
        &XlsxLimits::default(),
        XlsxSide::Left,
    )
    .expect("parse empty");
    assert_eq!(wb.sheet("Ledger").expect("sheet").cells[0].reference, "B2");

    // Self-closing <row r="2" ht="20"/>.
    let self_row_path = dir.path().join("self_row.xlsx");
    let self_row_sheet = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="2" ht="20"/></sheetData></worksheet>"#;
    fs::write(
        &self_row_path,
        fixture_xlsx(self_row_sheet, WORKBOOK_NO_CALCPR),
    )
    .expect("write self_row");
    edit_xlsx_cell_in_place(&self_row_path, None, "C2", "hello", false)
        .expect("insert into self-closing row");
    let entries = read_zip_entries(&fs::read(&self_row_path).expect("read"));
    let xml = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("xml");
    assert!(xml.contains(r#"<row r="2" ht="20">"#), "{xml}");
    assert!(xml.contains(r#"r="C2" t="inlineStr""#), "{xml}");

    // Bad inputs: invalid cell ref, missing sheet, illegal XML control char.
    assert!(matches!(
        edit_xlsx_cell_in_place(&empty_path, None, "0A", "1", false),
        Err(XlsxWriteError::InvalidCellRef { .. })
    ));
    assert!(matches!(
        edit_xlsx_cell_in_place(&empty_path, Some("NoSuchSheet"), "A1", "1", false),
        Err(XlsxWriteError::SheetNotFound { .. })
    ));
    assert!(matches!(
        edit_xlsx_cell_in_place(&empty_path, Some("Ledger"), "A1", "bad\u{0007}bell", false),
        Err(XlsxWriteError::Xml(_))
    ));
}

#[cfg(windows)]
#[test]
fn rejects_symlink_target() {
    use std::os::windows::fs::symlink_file;
    let dir = TempDir::new("symlink");
    let real = dir.path().join("real.xlsx");
    let link = dir.path().join("link.xlsx");
    let sheet1 = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>"#;
    fs::write(&real, fixture_xlsx(sheet1, WORKBOOK_NO_CALCPR)).expect("write real");
    // Creating symlinks on Windows may fail without Developer Mode or elevation.
    if symlink_file(&real, &link).is_ok() {
        let err = edit_xlsx_cell_in_place(&link, None, "A1", "2", false)
            .expect_err("must reject symlink");
        assert!(
            matches!(err, XlsxWriteError::SymlinkRejected { .. }),
            "expected SymlinkRejected, got {err:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn rejects_symlink_target() {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new("symlink");
    let real = dir.path().join("real.xlsx");
    let link = dir.path().join("link.xlsx");
    let sheet1 = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>"#;
    fs::write(&real, fixture_xlsx(sheet1, WORKBOOK_NO_CALCPR)).expect("write real");
    symlink(&real, &link).expect("create symlink");
    let err =
        edit_xlsx_cell_in_place(&link, None, "A1", "2", false).expect_err("must reject symlink");
    assert!(
        matches!(err, XlsxWriteError::SymlinkRejected { .. }),
        "expected SymlinkRejected, got {err:?}"
    );
}
