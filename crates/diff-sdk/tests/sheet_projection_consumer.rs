//! Real on-disk consumer tests for `diff_sdk::sheet_projection`: fixtures are
//! written to temporary directories (cleaned on `Drop`), loaded through
//! `load_projection_from_path`, then reconciled, sorted, or edited as files.
//! Uses only APIs present under both `--no-default-features` and `--all-features`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_formats::parquet_scan::{
    encode_parquet_bytes, CellDatum, ColKind, ColumnDef, CompressionKind, RowGroupInput,
};
use diff_sdk::ca_table::Regional;
use diff_sdk::proof_bundle::{verify_proof_bundle, MaskingPolicy, ProofBundle};
use diff_sdk::sheet_projection::{
    build_reconcile_verdict_and_proof, edit_single_cell_in_place, edit_spreadsheet_cell_in_place,
    external_sort_delimited_file, load_projection_from_path, reconcile_projections, ProjectedCell,
    ProjectionDiffOptions, ProjectionLoadOptions, SheetProjection, SheetProjectionError,
    SheetVisibility, SpreadsheetEditOutcome, TableSourceFormat, XlsxCellWriteKind,
};
use diff_sdk::ContentRevision;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Self-cleaning temporary directory backed by a real directory on disk.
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
            "diffspan-sheet-{tag}-{}-{stamp}-{}",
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

fn load(path: &Path, regional: Regional) -> SheetProjection {
    let opts = ProjectionLoadOptions {
        regional,
        ..ProjectionLoadOptions::default()
    };
    load_projection_from_path(path, &opts).unwrap_or_else(|err| panic!("load {path:?}: {err}"))
}

fn keyed_by_id() -> ProjectionDiffOptions {
    ProjectionDiffOptions {
        key_columns: vec!["id".into()],
        numeric_tolerance: None,
        treat_missing_as_null: false,
    }
}

fn write_utf16le(path: &Path, text: &str) {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(path, bytes).expect("write UTF-16LE fixture");
}

fn fixed_line(fields: [&str; 3], widths: [usize; 3]) -> String {
    let mut line = String::new();
    for (field, width) in fields.into_iter().zip(widths) {
        line.push_str(&format!("{field:<width$}"));
    }
    line.push('\n');
    line
}

fn xlsx_archive_bytes() -> Vec<u8> {
    const CONTENT_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>"#;
    const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
    const WORKBOOK: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    const WORKBOOK_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#;
    const SHARED_STRINGS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="7" uniqueCount="7"><si><t>id</t></si><si><t>account</t></si><si><t>amount</t></si><si><t>alice</t></si><si><t>bob</t></si><si><t>1</t></si><si><t>2</t></si></sst>"#;
    const SHEET: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row><row r="2"><c r="A2" t="s"><v>5</v></c><c r="B2" t="s"><v>3</v></c><c r="C2"><v>1234.56</v></c></row><row r="3"><c r="A3" t="s"><v>6</v></c><c r="B3" t="s"><v>4</v></c><c r="C3"><v>-0.5</v></c></row></sheetData></worksheet>"#;
    let entries = [
        ("[Content_Types].xml", CONTENT_TYPES),
        ("_rels/.rels", ROOT_RELS),
        ("xl/workbook.xml", WORKBOOK),
        ("xl/_rels/workbook.xml.rels", WORKBOOK_RELS),
        ("xl/sharedStrings.xml", SHARED_STRINGS),
        ("xl/worksheets/sheet1.xml", SHEET),
    ];
    let mut zip = ZipWriter::new(Cursor::new(Vec::<u8>::new()));
    for (name, body) in entries {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zip.start_file(name, options).expect("start xlsx entry");
        zip.write_all(body.as_bytes()).expect("write xlsx entry");
    }
    zip.finish().expect("finish xlsx archive").get_ref().clone()
}

fn xlsx_workbook_bytes(workbook: &str, rels: &str, sheets: &[(&str, &str)]) -> Vec<u8> {
    const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
    let sheet_overrides: String = sheets
        .iter()
        .map(|(path, _)| {
            format!(
                r#"<Override PartName="/{path}" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>"#
            )
        })
        .collect();
    let content_types = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>{sheet_overrides}</Types>"#
    );
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", ROOT_RELS.as_bytes()),
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
    ];
    for &(path, body) in sheets {
        entries.push((path, body.as_bytes()));
    }
    let mut zip = ZipWriter::new(Cursor::new(Vec::<u8>::new()));
    for (name, body) in entries {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zip.start_file(name, options).expect("start xlsx entry");
        zip.write_all(body).expect("write xlsx entry");
    }
    zip.finish().expect("finish xlsx archive").get_ref().clone()
}

fn formula_workbook_bytes(formula: Option<&str>) -> Vec<u8> {
    let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let amount_cell = match formula {
        Some(text) => format!("<f>{text}</f><v>100</v>"),
        None => "<v>100</v>".to_string(),
    };
    let sheet = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c><c r="B1" t="inlineStr"><is><t>account</t></is></c><c r="C1" t="inlineStr"><is><t>amount</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>1</t></is></c><c r="B2" t="inlineStr"><is><t>alice</t></is></c><c r="C2">{amount_cell}</c></row><row r="3"><c r="A3" t="inlineStr"><is><t>2</t></is></c><c r="B3" t="inlineStr"><is><t>bob</t></is></c><c r="C3"><v>50</v></c></row></sheetData></worksheet>"#
    );
    xlsx_workbook_bytes(workbook, rels, &[("xl/worksheets/sheet1.xml", &sheet)])
}

fn visibility_workbook_bytes() -> Vec<u8> {
    let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="HiddenSheet" sheetId="2" state="hidden" r:id="rId2"/><sheet name="VeryHiddenSheet" sheetId="3" state="veryHidden" r:id="rId3"/></sheets></workbook>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/></Relationships>"#;
    let sheet = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c><c r="B1" t="inlineStr"><is><t>account</t></is></c><c r="C1" t="inlineStr"><is><t>amount</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>1</t></is></c><c r="B2" t="inlineStr"><is><t>alice</t></is></c><c r="C2"><v>1234.56</v></c></row><row r="3"><c r="A3" t="inlineStr"><is><t>2</t></is></c><c r="B3" t="inlineStr"><is><t>bob</t></is></c><c r="C3"><v>-0.5</v></c></row></sheetData></worksheet>"#;
    xlsx_workbook_bytes(
        workbook,
        rels,
        &[
            ("xl/worksheets/sheet1.xml", sheet),
            ("xl/worksheets/sheet2.xml", sheet),
            ("xl/worksheets/sheet3.xml", sheet),
        ],
    )
}

#[test]
fn tempdir_cross_format_xlsx_sqlite_and_eu_csv_reconcile() {
    let dir = TempDir::new("cross-format");
    let xlsx_path = dir.path().join("left.xlsx");
    fs::write(&xlsx_path, xlsx_archive_bytes()).expect("write xlsx");

    let sqlite_path = dir.path().join("ledger.sqlite");
    {
        let conn = rusqlite::Connection::open(&sqlite_path).expect("open sqlite");
        conn.execute_batch(
            "CREATE TABLE ledger (id TEXT PRIMARY KEY, account TEXT, amount TEXT);
             INSERT INTO ledger (id, account, amount) VALUES
               ('1', 'alice', '1234.56'), ('2', 'bob', '-0.50');",
        )
        .expect("populate sqlite ledger");
    }

    let eu_csv_path = dir.path().join("right.csv");
    write_utf16le(
        &eu_csv_path,
        "id;account;amount\n1;alice;1.234,56\n2;bob;-0,50\n",
    );
    let xlsx = load(&xlsx_path, Regional::dot_decimal());
    let sqlite = load(&sqlite_path, Regional::dot_decimal());
    let eu_csv = load(&eu_csv_path, Regional::comma_decimal());
    for projection in [&xlsx, &sqlite, &eu_csv] {
        assert_eq!(projection.headers, vec!["id", "account", "amount"]);
    }

    let opts = keyed_by_id();
    let cross = reconcile_projections(&xlsx, &sqlite, &opts).expect("xlsx vs sqlite");
    assert!(cross.equivalent && cross.cell_diffs.is_empty());
    assert_eq!(cross.matched_rows, 2);

    let clean_report = reconcile_projections(&xlsx, &eu_csv, &opts).expect("xlsx vs eu csv");
    assert!(clean_report.equivalent && clean_report.cell_diffs.is_empty());
    assert_eq!(clean_report.matched_rows, 2);

    let mutated_path = dir.path().join("mutated.csv");
    write_utf16le(
        &mutated_path,
        "id;account;amount\n1;alice;1.234,56\n2;bob;-0,51\n",
    );
    let mutated = load(&mutated_path, Regional::comma_decimal());
    let drift = reconcile_projections(&xlsx, &mutated, &opts).expect("xlsx vs mutated");
    assert!(!drift.equivalent);
    assert_eq!(drift.cell_diffs.len(), 1);
    assert_eq!(
        (
            drift.cell_diffs[0].key.as_str(),
            drift.cell_diffs[0].column.as_str()
        ),
        ("2", "amount")
    );

    let policy = MaskingPolicy {
        sensitive_markers: vec![],
        authorized_ref_token: String::new(),
    };
    let proof = ProofBundle {
        engine_revision: "diff-sdk/0.1.0".into(),
        input_digest: ContentRevision::of_bytes(b"in"),
        rule_version: "sheet-reconcile/1".into(),
        effective_rule_digest: ContentRevision::of_bytes(b"rule"),
        left_locators: vec!["left.xlsx".into()],
        right_locators: vec!["right.csv".into()],
        coverage_complete: true,
        errors: vec![],
        attachments: vec![],
        shareable_redacted_summary: "ok".into(),
        recomputable_origin_refs: vec![],
        bundle_integrity_digest: ContentRevision(String::new()),
    };
    let receipt = build_reconcile_verdict_and_proof(&clean_report, &proof, &policy);
    let verdict = verify_proof_bundle(&receipt.proof_bundle, true);
    assert!(verdict.integrity_ok, "{:?}", verdict.integrity_failures);
    assert!(verdict.recomputable_ok, "{:?}", verdict.recompute_blockers);
}

#[test]
fn tempdir_parquet_html_and_fixed_width_load_and_reconcile() {
    let dir = TempDir::new("mixed-formats");
    let schema = vec![
        ColumnDef {
            name: "id".into(),
            kind: ColKind::Utf8,
        },
        ColumnDef {
            name: "account".into(),
            kind: ColKind::Utf8,
        },
        ColumnDef {
            name: "amount".into(),
            kind: ColKind::Decimal { scale: 2 },
        },
    ];
    let rows = vec![
        vec![
            CellDatum::Text("1".into()),
            CellDatum::Text("alice".into()),
            CellDatum::DecimalScaled {
                mantissa: 123_456,
                scale: 2,
            },
        ],
        vec![
            CellDatum::Text("2".into()),
            CellDatum::Text("bob".into()),
            CellDatum::DecimalScaled {
                mantissa: -50,
                scale: 2,
            },
        ],
    ];
    let groups = vec![RowGroupInput {
        partition_path: None,
        codec: CompressionKind::Gzip,
        rows,
    }];
    let parquet_path = dir.path().join("ledger.parquet");
    fs::write(
        &parquet_path,
        encode_parquet_bytes(&schema, &groups).expect("encode parquet"),
    )
    .expect("write parquet");

    let html_path = dir.path().join("legacy.xls");
    fs::write(
        &html_path,
        br#"<html><body><table><tr><th>id</th><th>account</th><th>amount</th></tr><tr><td>1</td><td>alice</td><td>1.234,56</td></tr><tr><td>2</td><td>bob</td><td>-0,50</td></tr></table></body></html>"#,
    )
    .expect("write html table");

    let fixed_path = dir.path().join("statement.txt");
    let mut fixed_text = fixed_line(["id", "account", "amount"], [4, 10, 10]);
    fixed_text.push_str(&fixed_line(["1", "alice", "1.234,56"], [4, 10, 10]));
    fixed_text.push_str(&fixed_line(["2", "bob", "-0,50"], [4, 10, 10]));
    fs::write(&fixed_path, fixed_text.as_bytes()).expect("write fixed-width statement");

    let parquet = load(&parquet_path, Regional::dot_decimal());
    let html = load(&html_path, Regional::comma_decimal());
    let fixed_opts = ProjectionLoadOptions {
        regional: Regional::comma_decimal(),
        fixed_widths: Some(vec![4, 10, 10]),
        ..ProjectionLoadOptions::default()
    };
    let fixed = load_projection_from_path(&fixed_path, &fixed_opts).expect("load fixed width");
    for projection in [&parquet, &html, &fixed] {
        assert_eq!(projection.headers, vec!["id", "account", "amount"]);
    }

    let opts = keyed_by_id();
    let pairs = [
        ("parquet-html", &parquet, &html),
        ("parquet-fixed", &parquet, &fixed),
        ("html-fixed", &html, &fixed),
    ];
    for (label, left, right) in pairs {
        let report = reconcile_projections(left, right, &opts).expect(label);
        assert!(report.equivalent, "{label}: {:?}", report.cell_diffs);
        assert_eq!(report.matched_rows, 2, "{label}");
    }
}

#[test]
fn tempdir_huge_unsorted_csv_external_sort() {
    let dir = TempDir::new("external-sort");
    let csv_path = dir.path().join("unsorted.csv");
    let spill_dir = dir.path().join("spill");
    let mut csv = String::from("id,label\n");
    for step in 0..500usize {
        let index = (step * 37 + 13) % 500;
        csv.push_str(&format!(
            "K{index:04},record-{index:04}-payload-abcdefghijkl\n"
        ));
    }
    assert!(csv.len() > 15_000, "fixture size: {}", csv.len());
    fs::write(&csv_path, csv.as_bytes()).expect("write unsorted csv");

    let keys = vec!["id".to_string()];
    let (records, spill_files, peak_temp) =
        external_sort_delimited_file(&csv_path, &keys, 2048, 512 * 1024, &spill_dir)
            .expect("external sort");
    assert_eq!(records.len(), 500);
    assert!(spill_files >= 2, "spill files: {spill_files}");
    assert!(peak_temp > 0, "peak temp bytes must be positive");
    assert!(records[0].starts_with("K0000,"), "first: {:?}", records[0]);
    assert!(
        records[499].starts_with("K0499,"),
        "last: {:?}",
        records[499]
    );
    for (index, record) in records.iter().enumerate() {
        assert!(
            record.starts_with(&format!("K{index:04},")),
            "record {index}: {record}"
        );
    }
    let ordered_keys: Vec<&str> = records
        .iter()
        .map(|r| r.split(',').next().unwrap_or(""))
        .collect();
    assert!(ordered_keys.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(fs::read_dir(&spill_dir).expect("read spill dir").count(), 0);
}

#[test]
fn tempdir_edit_single_cell_in_place_preserves_surrounding_bytes() {
    let dir = TempDir::new("in-place-edit");
    let path = dir.path().join("data.csv");
    let original = "id,note,amount\r\n1,\"keep, quotes\",10.00\r\n2,plain,20.00\r\n";
    fs::write(&path, original.as_bytes()).expect("write csv");
    let raw_before = fs::read(&path).expect("read before edit");

    let edit = edit_single_cell_in_place(&path, 1, 2, "99.50", None).expect("edit cell");
    let raw_after = fs::read(&path).expect("read after edit");
    assert_eq!(edit.replacement_text, "99.50");
    assert_eq!(
        (edit.bytes_before, edit.bytes_after),
        (raw_before.len(), raw_after.len())
    );

    let start = edit.edited_range_start;
    let end = edit.edited_range_end;
    assert!(start <= end && end <= raw_before.len());
    assert_eq!(raw_before[..start], raw_after[..start]);
    let suffix_len = raw_before.len() - end;
    assert_eq!(raw_before[end..], raw_after[raw_after.len() - suffix_len..]);
    let after_text = String::from_utf8(raw_after).expect("edited output stays UTF-8");
    assert_eq!(
        after_text,
        "id,note,amount\r\n1,\"keep, quotes\",10.00\r\n2,plain,99.50\r\n"
    );
    assert!(after_text.contains("\"keep, quotes\""));
    assert_eq!(after_text.matches("\r\n").count(), 3);

    let loaded = load_projection_from_path(&path, &ProjectionLoadOptions::default())
        .expect("reload edited csv");
    let row_two = loaded
        .rows
        .iter()
        .find(|row| row.cells.get("id") == Some(&ProjectedCell::Text("2".into())))
        .expect("row with id 2");
    assert_eq!(
        row_two.cells.get("amount"),
        Some(&ProjectedCell::Text("99.50".into()))
    );
    assert_eq!(
        row_two.cells.get("note"),
        Some(&ProjectedCell::Text("plain".into()))
    );
}

#[test]
fn tempdir_30_digit_json_integer_and_missing_vs_null() {
    let dir = TempDir::new("json-edges");
    let opts = ProjectionLoadOptions::default();
    let left_path = dir.path().join("left.json");
    let right_path = dir.path().join("right.json");
    fs::write(
        &left_path,
        br#"[{"id":1,"amount":123456789012345678901234567891}]"#,
    )
    .expect("write left json");
    fs::write(
        &right_path,
        br#"[{"id":1,"amount":123456789012345678901234567892}]"#,
    )
    .expect("write right json");
    let left = load_projection_from_path(&left_path, &opts).expect("load left json");
    let right = load_projection_from_path(&right_path, &opts).expect("load right json");
    assert_eq!(
        left.rows[0].cells["amount"],
        ProjectedCell::Text("123456789012345678901234567891".into())
    );
    assert_eq!(
        right.rows[0].cells["amount"],
        ProjectedCell::Text("123456789012345678901234567892".into())
    );
    let report = reconcile_projections(&left, &right, &keyed_by_id()).expect("reconcile big ints");
    assert!(
        !report.equivalent,
        "30th-digit drift must not be equivalent"
    );
    assert_eq!(report.cell_diffs.len(), 1);
    assert_eq!(report.cell_diffs[0].column, "amount");

    let null_path = dir.path().join("null.json");
    let missing_path = dir.path().join("missing.json");
    fs::write(&null_path, br#"[{"id": 1, "note": null}]"#).expect("write null json");
    fs::write(&missing_path, br#"[{"id": 1}]"#).expect("write missing json");
    let null_proj = load_projection_from_path(&null_path, &opts).expect("load null json");
    let missing_proj = load_projection_from_path(&missing_path, &opts).expect("load missing json");

    let strict = ProjectionDiffOptions {
        key_columns: vec!["id".into()],
        numeric_tolerance: None,
        treat_missing_as_null: false,
    };
    let strict_report =
        reconcile_projections(&null_proj, &missing_proj, &strict).expect("strict reconcile");
    assert!(!strict_report.equivalent);
    assert_eq!(strict_report.cell_diffs.len(), 1);
    assert_eq!(strict_report.cell_diffs[0].column, "note");
    assert_eq!(strict_report.cell_diffs[0].left_kind, "null");
    assert_eq!(strict_report.cell_diffs[0].right_kind, "missing");

    let lenient = ProjectionDiffOptions {
        treat_missing_as_null: true,
        ..strict
    };
    let lenient_report =
        reconcile_projections(&null_proj, &missing_proj, &lenient).expect("lenient reconcile");
    assert!(lenient_report.equivalent && lenient_report.cell_diffs.is_empty());
}

#[test]
fn tempdir_xlsx_preserves_formulas_and_flags_tampering() {
    let dir = TempDir::new("xlsx-formula");
    let left_path = dir.path().join("formula.xlsx");
    let tampered_path = dir.path().join("static.xlsx");
    let changed_path = dir.path().join("changed.xlsx");
    fs::write(&left_path, formula_workbook_bytes(Some("SUM(B1:B2)"))).expect("write formula");
    fs::write(&tampered_path, formula_workbook_bytes(None)).expect("write static");
    fs::write(&changed_path, formula_workbook_bytes(Some("SUM(B1:B3)"))).expect("write changed");
    let left = load(&left_path, Regional::dot_decimal());
    let tampered = load(&tampered_path, Regional::dot_decimal());
    let changed = load(&changed_path, Regional::dot_decimal());
    assert_eq!(left.source_format, TableSourceFormat::Xlsx);
    assert_eq!(left.visibility, SheetVisibility::Visible);
    assert_eq!(
        left.rows[0].formulas.get("amount").map(String::as_str),
        Some("SUM(B1:B2)")
    );
    assert!(tampered.rows[0].formulas.is_empty());
    assert_eq!(
        changed.rows[0].formulas.get("amount").map(String::as_str),
        Some("SUM(B1:B3)")
    );

    let report = reconcile_projections(&left, &tampered, &keyed_by_id()).expect("tamper reconcile");
    assert!(!report.equivalent);
    assert_eq!(report.cell_diffs.len(), 1, "{:?}", report.cell_diffs);
    let tamper_diff = &report.cell_diffs[0];
    assert_eq!(
        (tamper_diff.key.as_str(), tamper_diff.column.as_str()),
        ("1", "amount")
    );
    assert_eq!(tamper_diff.left_kind, "formula");
    assert_eq!(tamper_diff.right_kind, "value");
    assert_eq!(tamper_diff.left_value.as_deref(), Some("SUM(B1:B2)"));
    assert_eq!(tamper_diff.right_value.as_deref(), Some("100"));
    assert!(
        tamper_diff
            .reason
            .contains("formula replaced by static value"),
        "{}",
        tamper_diff.reason
    );

    let reverse = reconcile_projections(&tampered, &left, &keyed_by_id()).expect("reverse");
    assert!(!reverse.equivalent);
    assert!(reverse
        .cell_diffs
        .iter()
        .any(|diff| diff.reason.contains("static value replaced by formula")));

    let changed_report =
        reconcile_projections(&left, &changed, &keyed_by_id()).expect("changed reconcile");
    assert!(!changed_report.equivalent);
    let changed_diff = changed_report
        .cell_diffs
        .iter()
        .find(|diff| diff.column == "amount")
        .expect("formula changed diff");
    assert_eq!(changed_diff.left_kind, "formula");
    assert_eq!(changed_diff.right_kind, "formula");
    assert!(changed_diff.reason.contains("formula changed"));
    assert_eq!(changed_diff.left_value.as_deref(), Some("SUM(B1:B2)"));
    assert_eq!(changed_diff.right_value.as_deref(), Some("SUM(B1:B3)"));
}

#[test]
fn tempdir_xlsx_sheet_visibility_metadata_and_diff() {
    let dir = TempDir::new("xlsx-visibility");
    let path = dir.path().join("visibility.xlsx");
    fs::write(&path, visibility_workbook_bytes()).expect("write visibility workbook");
    let visible = load(&path, Regional::dot_decimal());
    assert_eq!(visible.table_name, "Sheet1");
    assert_eq!(visible.visibility, SheetVisibility::Visible);
    assert_eq!(
        visible.container_visibility.get("Sheet1"),
        Some(&SheetVisibility::Visible)
    );
    assert_eq!(
        visible.container_visibility.get("HiddenSheet"),
        Some(&SheetVisibility::Hidden)
    );
    assert_eq!(
        visible.container_visibility.get("VeryHiddenSheet"),
        Some(&SheetVisibility::VeryHidden)
    );
    assert_eq!(visible.container_visibility.len(), 3);

    let hidden_opts = ProjectionLoadOptions {
        container_name: Some("HiddenSheet".into()),
        regional: Regional::dot_decimal(),
        ..ProjectionLoadOptions::default()
    };
    let hidden = load_projection_from_path(&path, &hidden_opts).expect("load hidden sheet");
    assert_eq!(hidden.table_name, "HiddenSheet");
    assert_eq!(hidden.visibility, SheetVisibility::Hidden);

    let very_hidden_opts = ProjectionLoadOptions {
        container_name: Some("VeryHiddenSheet".into()),
        regional: Regional::dot_decimal(),
        ..ProjectionLoadOptions::default()
    };
    let very_hidden =
        load_projection_from_path(&path, &very_hidden_opts).expect("load very hidden sheet");
    assert_eq!(very_hidden.visibility, SheetVisibility::VeryHidden);

    let report =
        reconcile_projections(&visible, &hidden, &keyed_by_id()).expect("visible vs hidden");
    assert!(!report.equivalent);
    assert_eq!(report.cell_diffs.len(), 1, "{:?}", report.cell_diffs);
    let visibility_diff = &report.cell_diffs[0];
    assert!(visibility_diff.key.is_empty());
    assert_eq!(visibility_diff.column, "__sheet_visibility__");
    assert_eq!(visibility_diff.left_kind, "visible");
    assert_eq!(visibility_diff.right_kind, "hidden");
    assert!(
        visibility_diff.reason.contains("visibility changed"),
        "{}",
        visibility_diff.reason
    );

    let very_hidden_report = reconcile_projections(&visible, &very_hidden, &keyed_by_id())
        .expect("visible vs very hidden");
    assert!(!very_hidden_report.equivalent);
    assert!(very_hidden_report
        .cell_diffs
        .iter()
        .any(|diff| diff.column == "__sheet_visibility__" && diff.right_kind == "veryHidden"));

    let same = reconcile_projections(&visible, &visible, &keyed_by_id()).expect("self reconcile");
    assert!(same.equivalent && same.cell_diffs.is_empty());
}

#[test]
fn tempdir_disguised_xls_tsv_loads_and_reconciles() {
    let dir = TempDir::new("xls-tsv");
    let tsv_path = dir.path().join("report.xls");
    fs::write(
        &tsv_path,
        b"id\taccount\tamount\n1\talice\t1234.56\n2\tbob\t-0.5\n",
    )
    .expect("write disguised tsv");
    let tsv = load(&tsv_path, Regional::dot_decimal());
    assert_eq!(tsv.source_format, TableSourceFormat::Tsv);
    assert_eq!(tsv.headers, vec!["id", "account", "amount"]);

    let xlsx_path = dir.path().join("reference.xlsx");
    fs::write(&xlsx_path, xlsx_archive_bytes()).expect("write reference xlsx");
    let xlsx = load(&xlsx_path, Regional::dot_decimal());
    let report = reconcile_projections(&xlsx, &tsv, &keyed_by_id()).expect("xlsx vs disguised tsv");
    assert!(report.equivalent, "{:?}", report.cell_diffs);
    assert_eq!(report.matched_rows, 2);
}

#[test]
fn tempdir_edit_spreadsheet_cell_in_place_dispatches_csv_xlsx_and_rejects_binary() {
    let dir = TempDir::new("dispatch-edit");

    // CSV dispatch via 0-based (row, col).
    let csv_path = dir.path().join("items.csv");
    fs::write(&csv_path, b"id,amount\n1,10.00\n2,20.00\n").expect("write csv");
    let csv_outcome =
        edit_spreadsheet_cell_in_place(&csv_path, None, None, Some(1), Some(1), "35.25", false)
            .expect("dispatch csv edit");
    assert!(matches!(csv_outcome, SpreadsheetEditOutcome::TextTable(_)));
    let csv_after = fs::read_to_string(&csv_path).expect("read csv");
    assert_eq!(csv_after, "id,amount\n1,10.00\n2,35.25\n");

    // XLSX dispatch via cell_ref (formula).
    let xlsx_path = dir.path().join("ledger.xlsx");
    fs::write(&xlsx_path, formula_workbook_bytes(None)).expect("write xlsx");
    let xlsx_outcome = edit_spreadsheet_cell_in_place(
        &xlsx_path,
        Some("Sheet1"),
        Some("C2"),
        None,
        None,
        "=SUM(C3:C4)",
        false,
    )
    .expect("dispatch xlsx formula edit");
    match xlsx_outcome {
        SpreadsheetEditOutcome::Xlsx(res) => {
            assert_eq!(res.cell_ref, "C2");
            assert_eq!(res.value_kind, XlsxCellWriteKind::Formula);
            assert!(res.calc_on_load_enabled);
            assert!(res.readback_digest.starts_with("blake3:"));
        }
        other => panic!("expected Xlsx outcome, got {other:?}"),
    }

    // XLSX dispatch via 1-based (row, col) fallback.
    let num_outcome =
        edit_spreadsheet_cell_in_place(&xlsx_path, None, None, Some(3), Some(3), "75", false)
            .expect("dispatch xlsx numeric edit via row/col");
    match num_outcome {
        SpreadsheetEditOutcome::Xlsx(res) => {
            assert_eq!(res.cell_ref, "C3");
            assert_eq!(res.value_kind, XlsxCellWriteKind::Number);
        }
        other => panic!("expected Xlsx outcome, got {other:?}"),
    }

    let reloaded = load(&xlsx_path, Regional::dot_decimal());
    assert_eq!(
        reloaded.rows[0].formulas.get("amount").map(String::as_str),
        Some("SUM(C3:C4)")
    );
    assert_eq!(
        reloaded.rows[1].cells.get("amount"),
        Some(&ProjectedCell::Text("75".into()))
    );

    // Unsupported binary formats are rejected with a clear typed Write error.
    for ext in ["xls", "xlsb", "ods", "parquet"] {
        let bad_path = dir.path().join(format!("legacy.{ext}"));
        fs::write(&bad_path, b"placeholder").expect("write placeholder");
        let err =
            edit_spreadsheet_cell_in_place(&bad_path, None, Some("A1"), None, None, "1", false)
                .expect_err("must reject unsupported format");
        assert!(
            matches!(&err, SheetProjectionError::Write(msg) if msg.contains("unsupported_writeback_format")),
            "unexpected error for .{ext}: {err:?}"
        );
    }
}
