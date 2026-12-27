//! Integration tests for Stage 2 Item 10: multi-format SDK parameter
//! passthrough (`format_workbench`).
//!
//! These tests exercise the public `diff_sdk::format_workbench` surface in
//! isolation using deterministic in-memory fixtures. No caller integration
//! outside this crate is claimed here.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use diff_formats::parquet_scan::{
    encode_parquet_bytes, CellDatum, ColKind, ColumnDef, CompressionKind, RowGroupInput,
};
use diff_formats::sqlite_snapshot::build_sqlite_snapshot_bytes;
use diff_sdk::format_workbench::{
    compare_images_workbench, compare_parquet_workbench, compare_sqlite_workbench,
    compare_with_options, compare_with_workbench_options, compare_xlsx_workbench,
    resolve_three_way_merge_items, CellChangeKind, ExcelDateSystem, ImageRoi, MergeConflictChoice,
    WorkbenchFormatOptions, WorkbenchReport,
};
use diff_sdk::tree_three_way_merge::{MergeAction, Side, TreeNode, TreeSnapshot};
use diff_sdk::{
    compare, ByteInput, CompareInput, CompareMode, CompareRequest, ContentRevision, ResponseStatus,
    SdkRequest, SourceInput,
};

// ---------------------------------------------------------------------------
// Shared byte-level fixture helpers
// ---------------------------------------------------------------------------

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

// -- PPM / BMP / PNG image encoders -----------------------------------------

fn encode_ppm_rgb(width: u32, height: u32, pixels: &[[u8; 3]]) -> Vec<u8> {
    assert_eq!(pixels.len(), width as usize * height as usize);
    let mut out = format!("P6\n{width} {height}\n255\n").into_bytes();
    for pixel in pixels {
        out.extend_from_slice(pixel);
    }
    out
}

fn encode_bmp24(width: u32, height: u32, pixels: &[[u8; 3]]) -> Vec<u8> {
    assert_eq!(pixels.len(), width as usize * height as usize);
    let row_stride = (width as usize * 3).div_ceil(4) * 4;
    let image_size = row_stride * height as usize;
    let file_size = 54 + image_size;
    let mut out = Vec::with_capacity(file_size);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&(height as i32).to_le_bytes()); // bottom-up
    out.extend_from_slice(&[1u8, 0]);
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(image_size as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);
    for file_row in 0..height as usize {
        let y = height as usize - 1 - file_row;
        for x in 0..width as usize {
            let [r, g, b] = pixels[y * width as usize + x];
            out.extend_from_slice(&[b, g, r]);
        }
        let row_bytes = width as usize * 3;
        out.resize(out.len() + row_stride.saturating_sub(row_bytes), 0);
    }
    out
}

fn adler32(bytes: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in bytes {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    if raw.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        let mut offset = 0usize;
        while offset < raw.len() {
            let chunk_len = (raw.len() - offset).min(65_535);
            let final_block = offset + chunk_len == raw.len();
            out.push(if final_block { 0x01 } else { 0x00 });
            out.extend_from_slice(&(chunk_len as u16).to_le_bytes());
            out.extend_from_slice(&(!(chunk_len as u16)).to_le_bytes());
            out.extend_from_slice(&raw[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

fn png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    out
}

fn encode_png_rgba(width: u32, height: u32, pixels: &[[u8; 4]]) -> Vec<u8> {
    assert_eq!(pixels.len(), width as usize * height as usize);
    let mut raw = Vec::with_capacity(height as usize * (1 + width as usize * 4));
    for y in 0..height as usize {
        raw.push(0); // filter type None
        for x in 0..width as usize {
            raw.extend_from_slice(&pixels[y * width as usize + x]);
        }
    }
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    out.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    out.extend_from_slice(&png_chunk(b"IDAT", &zlib_stored(&raw)));
    out.extend_from_slice(&png_chunk(b"IEND", &[]));
    out
}

// -- Minimal ZIP / deflate encoders for XLSX fixtures ------------------------

struct FixedHuffmanWriter {
    out: Vec<u8>,
    current: u8,
    bits: u8,
}

impl FixedHuffmanWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            current: 0,
            bits: 0,
        }
    }

    fn write_bit(&mut self, bit: u8) {
        self.current |= (bit & 1) << self.bits;
        self.bits += 1;
        if self.bits == 8 {
            self.out.push(self.current);
            self.current = 0;
            self.bits = 0;
        }
    }

    fn write_lsb(&mut self, value: u32, count: u8) {
        for shift in 0..count {
            self.write_bit(((value >> shift) & 1) as u8);
        }
    }

    fn write_msb(&mut self, value: u32, count: u8) {
        for shift in (0..count).rev() {
            self.write_bit(((value >> shift) & 1) as u8);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push(self.current);
        }
        self.out
    }
}

/// Encode `raw` as one fixed-Huffman DEFLATE block using literals only.
fn deflate_fixed_literals(raw: &[u8]) -> Vec<u8> {
    let mut writer = FixedHuffmanWriter::new();
    writer.write_lsb(1, 1); // BFINAL = 1
    writer.write_lsb(1, 2); // BTYPE = 01 (fixed Huffman)
    for &byte in raw {
        let symbol = u32::from(byte);
        if symbol <= 143 {
            writer.write_msb(0x30 + symbol, 8);
        } else {
            writer.write_msb(0x190 + (symbol - 144), 9);
        }
    }
    writer.write_msb(0, 7); // end-of-block symbol 256
    writer.finish()
}

fn build_zip(members: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
    const LOCAL_SIG: u32 = 0x0403_4b50;
    const CENTRAL_SIG: u32 = 0x0201_4b50;
    const EOCD_SIG: u32 = 0x0605_4b50;
    struct Entry {
        name: String,
        method: u16,
        compressed: Vec<u8>,
        crc: u32,
        size: u32,
        local_offset: u32,
    }
    let mut out = Vec::new();
    let mut entries = Vec::with_capacity(members.len());
    for &(name, content) in members {
        let name_bytes = name.as_bytes();
        let compressed = if deflate {
            deflate_fixed_literals(content)
        } else {
            content.to_vec()
        };
        let method = if deflate { 8u16 } else { 0u16 };
        let entry_crc = crc32(content);
        let size = content.len() as u32;
        let local_offset = out.len() as u32;
        out.extend_from_slice(&LOCAL_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&entry_crc.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&compressed);
        entries.push(Entry {
            name: name.to_string(),
            method,
            compressed,
            crc: entry_crc,
            size,
            local_offset,
        });
    }
    let cd_start = out.len() as u32;
    for entry in &entries {
        out.extend_from_slice(&CENTRAL_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&entry.crc.to_le_bytes());
        out.extend_from_slice(&(entry.compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&entry.size.to_le_bytes());
        out.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&entry.local_offset.to_le_bytes());
        out.extend_from_slice(entry.name.as_bytes());
    }
    let cd_size = (out.len() - cd_start as usize) as u32;
    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

// -- XLSX fixture builders ---------------------------------------------------

const XLSX_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/></Relationships>"#;

fn workbook_xml(date1904: bool) -> String {
    let workbook_pr = if date1904 {
        r#"<workbookPr date1904="1"/>"#
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">{workbook_pr}<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="Sheet2" sheetId="2" r:id="rId2"/></sheets></workbook>"#
    )
}

fn worksheet_xml(rows: &str) -> String {
    format!(
        r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData>{rows}</sheetData></worksheet>"#
    )
}

fn inline_row(row: usize, cells: &[(&str, &str)]) -> String {
    let mut out = format!(r#"<row r="{row}">"#);
    for &(reference, text) in cells {
        out.push_str(&format!(
            r#"<c r="{reference}" t="inlineStr"><is><t>{text}</t></is></c>"#
        ));
    }
    out.push_str("</row>");
    out
}

fn build_xlsx_bytes(
    date1904: bool,
    sheet1_rows: &str,
    sheet2_rows: &str,
    deflate: bool,
) -> Vec<u8> {
    let workbook = workbook_xml(date1904);
    let sheet1 = worksheet_xml(sheet1_rows);
    let sheet2 = worksheet_xml(sheet2_rows);
    build_zip(
        &[
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", XLSX_RELS.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
            ("xl/worksheets/sheet2.xml", sheet2.as_bytes()),
        ],
        deflate,
    )
}

// ---------------------------------------------------------------------------
// Image workbench tests
// ---------------------------------------------------------------------------

fn image_grid(base: [u8; 3]) -> Vec<[u8; 3]> {
    vec![base; 16]
}

#[test]
fn image_workbench_tolerance_roi_and_bbox_are_exact() {
    let left_pixels = image_grid([10, 20, 30]);
    let mut right_pixels = left_pixels.clone();
    right_pixels[4 + 1] = [12, 20, 30]; // delta 2 at (1,1)
    right_pixels[2 * 4 + 2] = [20, 20, 30]; // delta 10 at (2,2)
    right_pixels[3 * 4] = [10, 20, 35]; // delta 5 at (0,3)

    let left_ppm = encode_ppm_rgb(4, 4, &left_pixels);
    let right_ppm = encode_ppm_rgb(4, 4, &right_pixels);

    let full = compare_images_workbench(&left_ppm, &right_ppm, 4, None).expect("full compare");
    assert_eq!(full.left_dimensions, (4, 4));
    assert_eq!(full.right_dimensions, (4, 4));
    assert_eq!(full.total_compared_pixels, 16);
    assert_eq!(full.differing_pixels, 3);
    assert_eq!(full.max_channel_delta, 10);
    assert!(!full.equivalent_within_tolerance);
    assert_eq!(full.uncovered_pixels, 0);
    assert_eq!(
        full.changed_bbox,
        Some(ImageRoi {
            x: 0,
            y: 1,
            width: 3,
            height: 3,
        })
    );

    // ROI over x in [1,3), y in [1,4): includes (1,1) delta 2 and (2,2) delta 10.
    let roi = ImageRoi {
        x: 1,
        y: 1,
        width: 2,
        height: 3,
    };
    let scoped = compare_images_workbench(&left_ppm, &right_ppm, 4, Some(roi)).expect("roi");
    assert_eq!(scoped.total_compared_pixels, 6);
    assert_eq!(scoped.differing_pixels, 2);
    assert_eq!(scoped.max_channel_delta, 10);
    assert!(!scoped.equivalent_within_tolerance);
    assert_eq!(
        scoped.changed_bbox,
        Some(ImageRoi {
            x: 1,
            y: 1,
            width: 2,
            height: 2,
        })
    );

    // Tolerance 10 accepts both deltas (2 and 10 are within tolerance).
    let tolerated =
        compare_images_workbench(&left_ppm, &right_ppm, 10, Some(roi)).expect("tolerated");
    assert_eq!(tolerated.differing_pixels, 2);
    assert_eq!(tolerated.max_channel_delta, 10);
    assert!(tolerated.equivalent_within_tolerance);
    assert_eq!(tolerated.changed_bbox, scoped.changed_bbox);

    // BMP and PNG encodings of the same left pixels are equivalent across
    // formats; dimensions and zero-diff statistics are preserved.
    let left_bmp = encode_bmp24(4, 4, &left_pixels);
    let rgba_pixels: Vec<[u8; 4]> = left_pixels
        .iter()
        .map(|&[r, g, b]| [r, g, b, 255])
        .collect();
    let left_png = encode_png_rgba(4, 4, &rgba_pixels);
    for encoded_right in [&left_bmp, &left_png] {
        let same = compare_images_workbench(&left_ppm, encoded_right, 0, None).expect("same");
        assert!(same.equivalent_within_tolerance);
        assert_eq!(same.differing_pixels, 0);
        assert_eq!(same.max_channel_delta, 0);
        assert_eq!(same.changed_bbox, None);
        assert_eq!(same.total_compared_pixels, 16);
    }

    // Differing PNG pair reports the exact changed bbox.
    let mut changed_rgba = rgba_pixels.clone();
    changed_rgba[3 * 4 + 2] = [11, 20, 30, 255]; // (2,3) delta 1
    let right_png = encode_png_rgba(4, 4, &changed_rgba);
    let png_diff = compare_images_workbench(&left_png, &right_png, 0, None).expect("png diff");
    assert_eq!(png_diff.differing_pixels, 1);
    assert_eq!(png_diff.max_channel_delta, 1);
    assert_eq!(
        png_diff.changed_bbox,
        Some(ImageRoi {
            x: 2,
            y: 3,
            width: 1,
            height: 1,
        })
    );

    // Size mismatch marks uncovered pixels and is never equivalent.
    let small = encode_ppm_rgb(3, 4, &left_pixels[..12]);
    let mismatch = compare_images_workbench(&left_ppm, &small, 0, None).expect("mismatch");
    assert_eq!(mismatch.total_compared_pixels, 12);
    assert_eq!(mismatch.uncovered_pixels, 4);
    assert!(!mismatch.equivalent_within_tolerance);
    assert_eq!(mismatch.changed_bbox, None);
}

#[test]
fn image_workbench_rejects_malformed_and_unsupported_inputs() {
    let valid = encode_ppm_rgb(2, 2, &[[0, 0, 0]; 4]);
    let err = compare_images_workbench(b"not-an-image", &valid, 0, None)
        .expect_err("garbage image must fail");
    assert!(err.contains("left image"));
    let err = compare_images_workbench(&valid, b"not-an-image", 0, None)
        .expect_err("garbage right image must fail");
    assert!(err.contains("right image"));
}

// ---------------------------------------------------------------------------
// XLSX workbench tests
// ---------------------------------------------------------------------------

#[test]
fn xlsx_workbench_sheet_filter_formula_kinds_and_key_alignment() {
    let base_sheet1 = format!(
        "{}{}{}",
        inline_row(1, &[("A1", "id"), ("B1", "name")]),
        inline_row(2, &[("A2", "1"), ("B2", "alice")]),
        inline_row(3, &[("A3", "2"), ("B3", "bob")]),
    );
    // Right reorders keyed rows and changes alice -> alice2.
    let changed_sheet1 = format!(
        "{}{}{}",
        inline_row(1, &[("A1", "id"), ("B1", "name")]),
        inline_row(2, &[("A2", "2"), ("B2", "bob")]),
        inline_row(3, &[("A3", "1"), ("B3", "alice2")]),
    );
    let base_sheet2 = format!(
        "{}{}",
        inline_row(1, &[("A1", "note")]),
        inline_row(2, &[("A2", "same")])
    );
    let changed_sheet2 = format!(
        "{}{}",
        inline_row(1, &[("A1", "note")]),
        inline_row(2, &[("A2", "different")])
    );

    let left = build_xlsx_bytes(false, &base_sheet1, &base_sheet2, false);
    let right = build_xlsx_bytes(false, &changed_sheet1, &changed_sheet2, false);

    // Without sheet filtering and without key alignment, both sheet changes
    // appear and the swapped rows produce extra positional differences.
    let unfiltered = compare_xlsx_workbench(&left, &right, None, None).expect("unfiltered");
    assert_eq!(unfiltered.left_sheets, vec!["Sheet1", "Sheet2"]);
    assert_eq!(unfiltered.right_sheets, vec!["Sheet1", "Sheet2"]);
    assert_eq!(unfiltered.left_date_system, ExcelDateSystem::Epoch1900);
    assert_eq!(unfiltered.right_date_system, ExcelDateSystem::Epoch1900);
    assert!(!unfiltered.date_system_mismatch);
    assert!(unfiltered
        .cell_changes
        .iter()
        .any(|change| change.sheet == "Sheet2" && change.kind == CellChangeKind::ValueChanged));
    assert!(unfiltered.cell_changes.len() > 1);
    assert!(!unfiltered.equivalent);

    // Filter to Sheet1 only.
    let selected = vec!["Sheet1".to_string()];
    let filtered =
        compare_xlsx_workbench(&left, &right, Some(selected.as_slice()), None).expect("filtered");
    assert_eq!(filtered.left_sheets, vec!["Sheet1", "Sheet2"]);
    assert!(filtered.cell_changes.iter().all(|c| c.sheet == "Sheet1"));
    assert!(filtered
        .cell_changes
        .iter()
        .any(|change| change.kind == CellChangeKind::ValueChanged));

    // Align rows by the "id" key column: only alice -> alice2 differs.
    let aligned = compare_xlsx_workbench(&left, &right, Some(selected.as_slice()), Some("id"))
        .expect("aligned");
    assert_eq!(aligned.cell_changes.len(), 1, "{:?}", aligned.cell_changes);
    let change = &aligned.cell_changes[0];
    assert_eq!(change.sheet, "Sheet1");
    assert_eq!(change.reference, "B2");
    assert_eq!(change.kind, CellChangeKind::ValueChanged);
    assert_eq!(change.left_value.as_deref(), Some("alice"));
    assert_eq!(change.right_value.as_deref(), Some("alice2"));
    assert_eq!(change.row_key.as_deref(), Some("1"));

    // Added and removed cells are classified explicitly.
    let extra_left = build_xlsx_bytes(
        false,
        &(base_sheet1.clone() + r#"<row r="4"><c r="C4"><v>99</v></c></row>"#),
        &base_sheet2,
        false,
    );
    let extra_right = build_xlsx_bytes(
        false,
        &(base_sheet1.clone() + r#"<row r="4"><c r="D4"><v>100</v></c></row>"#),
        &base_sheet2,
        false,
    );
    let added_removed =
        compare_xlsx_workbench(&extra_left, &extra_right, Some(selected.as_slice()), None)
            .expect("added removed");
    assert!(added_removed
        .cell_changes
        .iter()
        .any(|c| c.kind == CellChangeKind::Removed && c.reference == "C4"));
    assert!(added_removed
        .cell_changes
        .iter()
        .any(|c| c.kind == CellChangeKind::Added && c.reference == "D4"));
}

#[test]
fn xlsx_workbench_formula_categories_and_date_system_mismatch() {
    // Formula-only change: same cached value, different formula text.
    let formula_sheet =
        worksheet_xml(r#"<row r="1"><c r="A1"><f>SUM(B1:B2)</f><v>42</v></c></row>"#);
    let formula_left = build_zip(
        &[
            ("xl/workbook.xml", workbook_xml(false).as_bytes()),
            ("xl/_rels/workbook.xml.rels", XLSX_RELS.as_bytes()),
            ("xl/worksheets/sheet1.xml", formula_sheet.as_bytes()),
            ("xl/worksheets/sheet2.xml", worksheet_xml("").as_bytes()),
        ],
        false,
    );
    let formula_sheet_right =
        worksheet_xml(r#"<row r="1"><c r="A1"><f>SUM(B1:B3)</f><v>42</v></c></row>"#);
    let formula_right = build_zip(
        &[
            ("xl/workbook.xml", workbook_xml(false).as_bytes()),
            ("xl/_rels/workbook.xml.rels", XLSX_RELS.as_bytes()),
            ("xl/worksheets/sheet1.xml", formula_sheet_right.as_bytes()),
            ("xl/worksheets/sheet2.xml", worksheet_xml("").as_bytes()),
        ],
        false,
    );
    let report =
        compare_xlsx_workbench(&formula_left, &formula_right, None, None).expect("formula-only");
    assert_eq!(report.cell_changes.len(), 1);
    assert_eq!(
        report.cell_changes[0].kind,
        CellChangeKind::FormulaOnlySameCachedValue
    );
    assert_eq!(
        report.cell_changes[0].left_formula.as_deref(),
        Some("SUM(B1:B2)")
    );
    assert_eq!(
        report.cell_changes[0].right_formula.as_deref(),
        Some("SUM(B1:B3)")
    );
    assert!(report.uncovered_formula_sheets.is_empty());

    // Uncovered formulas (no cached values) are reported explicitly.
    let uncovered_left = build_zip(
        &[
            ("xl/workbook.xml", workbook_xml(false).as_bytes()),
            ("xl/_rels/workbook.xml.rels", XLSX_RELS.as_bytes()),
            (
                "xl/worksheets/sheet1.xml",
                worksheet_xml(r#"<row r="1"><c r="A1"><f>SUM(B1:B2)</f></c></row>"#).as_bytes(),
            ),
            ("xl/worksheets/sheet2.xml", worksheet_xml("").as_bytes()),
        ],
        false,
    );
    let uncovered_right = build_zip(
        &[
            ("xl/workbook.xml", workbook_xml(false).as_bytes()),
            ("xl/_rels/workbook.xml.rels", XLSX_RELS.as_bytes()),
            (
                "xl/worksheets/sheet1.xml",
                worksheet_xml(r#"<row r="1"><c r="A1"><f>A1+1</f></c></row>"#).as_bytes(),
            ),
            ("xl/worksheets/sheet2.xml", worksheet_xml("").as_bytes()),
        ],
        false,
    );
    let uncovered =
        compare_xlsx_workbench(&uncovered_left, &uncovered_right, None, None).expect("uncovered");
    assert_eq!(uncovered.cell_changes.len(), 1);
    assert_eq!(
        uncovered.cell_changes[0].kind,
        CellChangeKind::UncoveredFormula
    );
    assert_eq!(
        uncovered.uncovered_formula_sheets,
        vec!["Sheet1".to_string()]
    );
    assert!(!uncovered.equivalent);

    // Value change versus formula-only change is distinguished.
    let value_sheet = worksheet_xml(r#"<row r="1"><c r="A1"><v>42</v></c></row>"#);
    let value_left = build_zip(
        &[
            ("xl/workbook.xml", workbook_xml(false).as_bytes()),
            ("xl/_rels/workbook.xml.rels", XLSX_RELS.as_bytes()),
            ("xl/worksheets/sheet1.xml", value_sheet.as_bytes()),
            ("xl/worksheets/sheet2.xml", worksheet_xml("").as_bytes()),
        ],
        false,
    );
    let value_right = build_zip(
        &[
            ("xl/workbook.xml", workbook_xml(false).as_bytes()),
            ("xl/_rels/workbook.xml.rels", XLSX_RELS.as_bytes()),
            (
                "xl/worksheets/sheet1.xml",
                worksheet_xml(r#"<row r="1"><c r="A1"><v>43</v></c></row>"#).as_bytes(),
            ),
            ("xl/worksheets/sheet2.xml", worksheet_xml("").as_bytes()),
        ],
        false,
    );
    let value_report =
        compare_xlsx_workbench(&value_left, &value_right, None, None).expect("value change");
    assert_eq!(value_report.cell_changes.len(), 1);
    assert_eq!(
        value_report.cell_changes[0].kind,
        CellChangeKind::ValueChanged
    );
    assert_eq!(
        value_report.cell_changes[0].left_value.as_deref(),
        Some("42")
    );
    assert_eq!(
        value_report.cell_changes[0].right_value.as_deref(),
        Some("43")
    );

    // 1900 vs 1904 date-system mismatch, including a fixed-Huffman DEFLATE
    // workbook archive to exercise the ZIP inflate path.
    let rows = inline_row(1, &[("A1", "same")]);
    let left_1904 = build_xlsx_bytes(true, &rows, "", false);
    let right_1900 = build_xlsx_bytes(false, &rows, "", false);
    let mismatch = compare_xlsx_workbench(&left_1904, &right_1900, None, None).expect("mismatch");
    assert_eq!(mismatch.left_date_system, ExcelDateSystem::Epoch1904);
    assert_eq!(mismatch.right_date_system, ExcelDateSystem::Epoch1900);
    assert!(mismatch.date_system_mismatch);
    assert!(mismatch.cell_changes.is_empty());
    assert!(!mismatch.equivalent);

    let deflated = build_xlsx_bytes(true, &rows, "", true);
    let deflated_report =
        compare_xlsx_workbench(&deflated, &deflated, None, None).expect("deflated");
    assert_eq!(deflated_report.left_date_system, ExcelDateSystem::Epoch1904);
    assert_eq!(
        deflated_report.right_date_system,
        ExcelDateSystem::Epoch1904
    );
    assert!(!deflated_report.date_system_mismatch);
    assert!(deflated_report.equivalent);
}

#[test]
fn xlsx_workbench_rejects_malformed_archives() {
    let rows = inline_row(1, &[("A1", "x")]);
    let valid = build_xlsx_bytes(false, &rows, "", false);
    assert!(compare_xlsx_workbench(b"not a zip", &valid, None, None).is_err());
    assert!(compare_xlsx_workbench(&valid, b"not a zip", None, None).is_err());
}

// ---------------------------------------------------------------------------
// SQLite workbench tests
// ---------------------------------------------------------------------------

fn sqlite_snapshot(columns: &[&str], rows: &[Vec<Option<&str>>]) -> Vec<u8> {
    build_sqlite_snapshot_bytes(4096, "items", columns, &["id"], rows)
}

#[test]
fn sqlite_workbench_projection_and_schema_diff() {
    let left = sqlite_snapshot(
        &["id", "name", "note"],
        &[
            vec![Some("1"), Some("alice"), Some("old")],
            vec![Some("2"), Some("bob"), Some("keep")],
        ],
    );
    let right = sqlite_snapshot(
        &["id", "name", "note"],
        &[
            vec![Some("1"), Some("alice"), Some("new")],
            vec![Some("2"), Some("bob"), Some("keep")],
        ],
    );

    // Projecting only "name" filters out the "note" diff entirely.
    let projected_name = vec!["name".to_string()];
    let name_report =
        compare_sqlite_workbench(&left, &right, "items", Some(projected_name.as_slice()))
            .expect("sqlite name projection");
    assert_eq!(name_report.schema_cols_left, vec!["id", "name", "note"]);
    assert_eq!(name_report.schema_cols_right, vec!["id", "name", "note"]);
    assert!(name_report.added_columns.is_empty());
    assert!(name_report.removed_columns.is_empty());
    assert_eq!(name_report.common_columns, vec!["id", "name", "note"]);
    assert!(name_report.row_diffs.is_empty());
    assert!(name_report.equivalent);

    // Projecting "note" captures the structured row diff.
    let projected_note = vec!["note".to_string()];
    let note_report =
        compare_sqlite_workbench(&left, &right, "items", Some(projected_note.as_slice()))
            .expect("sqlite note projection");
    assert_eq!(
        note_report.row_diffs,
        vec![diff_sdk::format_workbench::TabularRowDiff {
            row_key: "1".to_string(),
            column: "note".to_string(),
            left_value: "old".to_string(),
            right_value: "new".to_string(),
        }]
    );
    assert!(!note_report.equivalent);

    // Without projection the same single diff is present.
    let full_report = compare_sqlite_workbench(&left, &right, "items", None).expect("sqlite full");
    assert_eq!(full_report.row_diffs.len(), 1);
    assert!(!full_report.equivalent);

    // Schema change: added column is reported and breaks equivalence even when
    // the projected common column has no differences.
    let right_extra = sqlite_snapshot(
        &["id", "name", "note", "extra"],
        &[
            vec![Some("1"), Some("alice"), Some("old"), Some("e1")],
            vec![Some("2"), Some("bob"), Some("keep"), Some("e2")],
        ],
    );
    let left_same = sqlite_snapshot(
        &["id", "name", "note"],
        &[
            vec![Some("1"), Some("alice"), Some("old")],
            vec![Some("2"), Some("bob"), Some("keep")],
        ],
    );
    let schema_report = compare_sqlite_workbench(
        &left_same,
        &right_extra,
        "items",
        Some(projected_name.as_slice()),
    )
    .expect("sqlite schema diff");
    assert_eq!(
        schema_report.schema_cols_right,
        vec!["id", "name", "note", "extra"]
    );
    assert_eq!(schema_report.added_columns, vec!["extra"]);
    assert!(schema_report.removed_columns.is_empty());
    assert_eq!(schema_report.common_columns, vec!["id", "name", "note"]);
    assert!(schema_report.row_diffs.is_empty());
    assert!(!schema_report.equivalent);

    // Removed column direction is symmetric.
    let removed_report = compare_sqlite_workbench(
        &right_extra,
        &left_same,
        "items",
        Some(projected_name.as_slice()),
    )
    .expect("sqlite removed column");
    assert!(removed_report.added_columns.is_empty());
    assert_eq!(removed_report.removed_columns, vec!["extra"]);
    assert!(!removed_report.equivalent);
}

#[test]
fn sqlite_workbench_reports_failures() {
    let valid = sqlite_snapshot(&["id", "name"], &[vec![Some("1"), Some("alice")]]);
    assert!(compare_sqlite_workbench(b"not sqlite", &valid, "items", None).is_err());
    assert!(compare_sqlite_workbench(&valid, b"not sqlite", "items", None).is_err());
    let missing = compare_sqlite_workbench(&valid, &valid, "does_not_exist", None)
        .expect_err("missing table must fail");
    assert!(missing.contains("does_not_exist"));
}

// ---------------------------------------------------------------------------
// Parquet workbench tests
// ---------------------------------------------------------------------------

fn parquet_schema() -> Vec<ColumnDef> {
    vec![
        ColumnDef {
            name: "id".to_string(),
            kind: ColKind::Utf8,
        },
        ColumnDef {
            name: "val".to_string(),
            kind: ColKind::Int64,
        },
        ColumnDef {
            name: "note".to_string(),
            kind: ColKind::Utf8,
        },
    ]
}

fn parquet_rows(val_a: i64, val_b: i64) -> Vec<Vec<CellDatum>> {
    vec![
        vec![
            CellDatum::Text("a".to_string()),
            CellDatum::Int64(val_a),
            CellDatum::Text("x".to_string()),
        ],
        vec![
            CellDatum::Text("b".to_string()),
            CellDatum::Int64(val_b),
            CellDatum::Text("y".to_string()),
        ],
    ]
}

fn parquet_group(partition: Option<&str>, rows: Vec<Vec<CellDatum>>) -> RowGroupInput {
    RowGroupInput {
        partition_path: partition.map(str::to_string),
        codec: CompressionKind::Uncompressed,
        rows,
    }
}

#[test]
fn parquet_workbench_projection_and_schema_diff() {
    let schema = parquet_schema();
    let left = encode_parquet_bytes(&schema, &[parquet_group(Some("p1"), parquet_rows(1, 2))])
        .expect("encode left parquet");
    let right = encode_parquet_bytes(&schema, &[parquet_group(Some("p1"), parquet_rows(9, 2))])
        .expect("encode right parquet");

    // Projecting "val" captures the modified value with paired row values.
    let projected_val = vec!["val".to_string()];
    let val_report = compare_parquet_workbench(&left, &right, Some(projected_val.as_slice()))
        .expect("parquet val");
    assert_eq!(val_report.schema_cols_left, vec!["id", "val", "note"]);
    assert_eq!(val_report.schema_cols_right, vec!["id", "val", "note"]);
    assert!(val_report.added_columns.is_empty());
    assert!(val_report.removed_columns.is_empty());
    assert_eq!(val_report.common_columns, vec!["id", "val", "note"]);
    assert_eq!(val_report.row_diffs.len(), 1, "{:?}", val_report.row_diffs);
    let diff = &val_report.row_diffs[0];
    assert_eq!(diff.row_key, "p1:a");
    assert_eq!(diff.column, "val");
    assert_eq!(diff.left_value, "1");
    assert_eq!(diff.right_value, "9");
    assert!(!val_report.equivalent);

    // Projecting "note" filters out the "val" difference entirely.
    let projected_note = vec!["note".to_string()];
    let note_report = compare_parquet_workbench(&left, &right, Some(projected_note.as_slice()))
        .expect("parquet note");
    assert!(note_report.row_diffs.is_empty());
    assert!(note_report.equivalent);

    // Without projection the single "val" diff is present.
    let full_report = compare_parquet_workbench(&left, &right, None).expect("parquet full");
    assert_eq!(full_report.row_diffs.len(), 1);
    assert_eq!(full_report.row_diffs[0].column, "val");
    assert!(!full_report.equivalent);

    // Partition changes move rows into different partition keys and are never
    // equivalent.
    let moved_partition =
        encode_parquet_bytes(&schema, &[parquet_group(Some("p2"), parquet_rows(1, 2))])
            .expect("encode moved partition");
    let partition_report =
        compare_parquet_workbench(&left, &moved_partition, Some(projected_val.as_slice()))
            .expect("parquet partition");
    assert!(!partition_report.row_diffs.is_empty());
    assert!(
        partition_report
            .row_diffs
            .iter()
            .any(|diff| diff.row_key == "p2:a"
                && diff.column == "val"
                && diff.left_value.is_empty()
                && diff.right_value == "1"),
        "{:?}",
        partition_report.row_diffs
    );
    assert!(!partition_report.equivalent);

    // Schema addition: added column is reported and breaks equivalence.
    let mut schema_extra = schema.clone();
    schema_extra.push(ColumnDef {
        name: "extra".to_string(),
        kind: ColKind::Utf8,
    });
    let extra_rows = vec![
        vec![
            CellDatum::Text("a".to_string()),
            CellDatum::Int64(1),
            CellDatum::Text("x".to_string()),
            CellDatum::Text("e1".to_string()),
        ],
        vec![
            CellDatum::Text("b".to_string()),
            CellDatum::Int64(2),
            CellDatum::Text("y".to_string()),
            CellDatum::Text("e2".to_string()),
        ],
    ];
    let right_extra = encode_parquet_bytes(&schema_extra, &[parquet_group(Some("p1"), extra_rows)])
        .expect("encode extra parquet");
    let schema_report =
        compare_parquet_workbench(&left, &right_extra, Some(projected_val.as_slice()))
            .expect("parquet schema diff");
    assert_eq!(
        schema_report.schema_cols_right,
        vec!["id", "val", "note", "extra"]
    );
    assert_eq!(schema_report.added_columns, vec!["extra"]);
    assert!(schema_report.removed_columns.is_empty());
    assert_eq!(schema_report.common_columns, vec!["id", "val", "note"]);
    assert!(schema_report.row_diffs.is_empty());
    assert!(!schema_report.equivalent);

    // Full projection surfaces the new column value for each row.
    let full_schema_report =
        compare_parquet_workbench(&left, &right_extra, None).expect("parquet extra full");
    assert!(full_schema_report
        .row_diffs
        .iter()
        .any(|diff| diff.column == "extra"
            && diff.left_value.is_empty()
            && diff.right_value == "e1"));
}

#[test]
fn parquet_workbench_reports_failures() {
    let schema = parquet_schema();
    let valid = encode_parquet_bytes(&schema, &[parquet_group(Some("p1"), parquet_rows(1, 2))])
        .expect("encode valid parquet");
    assert!(compare_parquet_workbench(b"not parquet", &valid, None).is_err());
    assert!(compare_parquet_workbench(&valid, b"not parquet", None).is_err());
}

// ---------------------------------------------------------------------------
// Three-way merge per-item choice and skip tests
// ---------------------------------------------------------------------------

fn merge_file(bytes: &[u8]) -> TreeNode {
    TreeNode::file(ContentRevision::of_bytes(bytes), BTreeMap::new())
}

fn merge_trees() -> (TreeSnapshot, TreeSnapshot, TreeSnapshot) {
    let mut base = TreeSnapshot::new();
    base.insert("shared.txt".to_string(), merge_file(b"base\n"));
    base.insert("gone.txt".to_string(), merge_file(b"gone\n"));
    let mut left = TreeSnapshot::new();
    left.insert("shared.txt".to_string(), merge_file(b"left\n"));
    left.insert("gone.txt".to_string(), merge_file(b"left-modified\n"));
    let mut right = TreeSnapshot::new();
    right.insert("shared.txt".to_string(), merge_file(b"right\n"));
    (base, left, right)
}

#[test]
fn merge_resolution_skip_keeps_all_resolved_false() {
    let (base, left, right) = merge_trees();
    let mut choices = BTreeMap::new();
    choices.insert("shared.txt".to_string(), MergeConflictChoice::TakeLeft);
    choices.insert("gone.txt".to_string(), MergeConflictChoice::Skip);

    let resolution = resolve_three_way_merge_items(&base, &left, &right, &choices);
    assert_eq!(resolution.skipped_conflicts, vec!["gone.txt".to_string()]);
    assert!(resolution.unresolved_conflicts.is_empty());
    assert!(!resolution.all_conflicts_resolved);

    // Only the non-skipped conflict produces a plan step.
    assert_eq!(
        resolution.plan.steps.len(),
        1,
        "{:?}",
        resolution.plan.steps
    );
    let step = &resolution.plan.steps[0];
    assert_eq!(step.target, "shared.txt");
    assert!(matches!(
        &step.action,
        MergeAction::Write { source, side }
            if source.as_str() == "shared.txt" && *side == Side::Left
    ));
    assert!(!resolution.plan.steps.iter().any(|s| s.target == "gone.txt"));
}

#[test]
fn merge_resolution_tracks_unchosen_and_all_resolved() {
    let (base, left, right) = merge_trees();

    // One conflict chosen, one omitted: the omitted conflict is unresolved
    // and keeps all_conflicts_resolved false.
    let mut partial = BTreeMap::new();
    partial.insert("shared.txt".to_string(), MergeConflictChoice::TakeLeft);
    let resolution = resolve_three_way_merge_items(&base, &left, &right, &partial);
    assert!(resolution.skipped_conflicts.is_empty());
    assert_eq!(
        resolution.unresolved_conflicts,
        vec!["gone.txt".to_string()]
    );
    assert!(!resolution.all_conflicts_resolved);
    assert_eq!(resolution.plan.steps.len(), 1);

    // Resolve every conflict with a non-skip choice.
    let mut all = BTreeMap::new();
    all.insert(
        "shared.txt".to_string(),
        MergeConflictChoice::KeepBothRenamed,
    );
    all.insert("gone.txt".to_string(), MergeConflictChoice::TakeLeft);
    let complete = resolve_three_way_merge_items(&base, &left, &right, &all);
    assert!(complete.skipped_conflicts.is_empty());
    assert!(complete.unresolved_conflicts.is_empty());
    assert!(complete.all_conflicts_resolved);
    assert!(complete
        .plan
        .steps
        .iter()
        .any(|step| step.target == "shared.right.txt"));
    assert!(complete
        .plan
        .steps
        .iter()
        .any(|step| step.target == "gone.txt"));
}

// ---------------------------------------------------------------------------
// Unified options entrypoint tests
// ---------------------------------------------------------------------------

fn inline_request(
    id: &str,
    format: Option<&str>,
    scope: &str,
    left: &[u8],
    right: &[u8],
) -> SdkRequest {
    SdkRequest {
        format: format.map(str::to_string),
        request: CompareRequest::new(
            id,
            scope,
            CompareMode::Semantic,
            SourceInput::new(format!("left/{scope}")),
            SourceInput::new(format!("right/{scope}")),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left),
            right: ByteInput::bytes(right),
        },
    }
}

#[test]
fn unified_options_entrypoint_forwards_and_enriches_image() {
    let left_pixels = vec![[0u8, 0, 0]; 4];
    let mut right_pixels = left_pixels.clone();
    right_pixels[3] = [20, 0, 0]; // pixel (1,1)
    let left = encode_ppm_rgb(2, 2, &left_pixels);
    let right = encode_ppm_rgb(2, 2, &right_pixels);
    let request = inline_request("wb-image", Some("image"), "frame.ppm", &left, &right);
    let options = WorkbenchFormatOptions {
        image_tolerance: 5,
        image_roi: None,
        ..WorkbenchFormatOptions::default()
    };

    let result = compare_with_workbench_options(&request, &options);
    assert_eq!(result.response, compare(&request));
    assert_eq!(result.response.status, ResponseStatus::Completed);
    assert_eq!(result.specialized_format.as_deref(), Some("image"));
    assert!(result.error.is_none());
    let direct = compare_images_workbench(&left, &right, 5, None).expect("direct image");
    match result.report.as_ref() {
        Some(WorkbenchReport::Image(report)) => assert_eq!(report, &direct),
        other => panic!("expected image workbench report, got {other:?}"),
    }
    assert_eq!(result.base_response(), &result.response);

    // The alias delegates identically.
    let alias = compare_with_options(&request, &options);
    assert_eq!(alias, result);

    // Options actually reach the workbench: raising tolerance to 25 within
    // the same max delta makes the pair equivalent.
    let tolerant = WorkbenchFormatOptions {
        image_tolerance: 25,
        image_roi: Some(ImageRoi {
            x: 0,
            y: 0,
            width: 2,
            height: 2,
        }),
        ..WorkbenchFormatOptions::default()
    };
    let tolerant_result = compare_with_workbench_options(&request, &tolerant);
    match tolerant_result.report.as_ref() {
        Some(WorkbenchReport::Image(report)) => {
            assert!(report.equivalent_within_tolerance);
            assert_eq!(report.max_channel_delta, 20);
            assert_eq!(report.total_compared_pixels, 4);
        }
        other => panic!("expected image report, got {other:?}"),
    }
}

#[test]
fn unified_options_entrypoint_dispatches_xlsx_and_parquet() {
    // XLSX dispatch honors sheet selection and key alignment.
    let sheet1_left = format!(
        "{}{}{}",
        inline_row(1, &[("A1", "id"), ("B1", "name")]),
        inline_row(2, &[("A2", "1"), ("B2", "alice")]),
        inline_row(3, &[("A3", "2"), ("B3", "bob")]),
    );
    let sheet1_right = format!(
        "{}{}{}",
        inline_row(1, &[("A1", "id"), ("B1", "name")]),
        inline_row(2, &[("A2", "2"), ("B2", "bob")]),
        inline_row(3, &[("A3", "1"), ("B3", "alice2")]),
    );
    let sheet2_left = format!(
        "{}{}",
        inline_row(1, &[("A1", "note")]),
        inline_row(2, &[("A2", "same")])
    );
    let sheet2_right = format!(
        "{}{}",
        inline_row(1, &[("A1", "note")]),
        inline_row(2, &[("A2", "changed")])
    );
    let xlsx_left = build_xlsx_bytes(false, &sheet1_left, &sheet2_left, false);
    let xlsx_right = build_xlsx_bytes(false, &sheet1_right, &sheet2_right, false);
    let xlsx_request = inline_request(
        "wb-xlsx",
        Some("xlsx"),
        "book.xlsx",
        &xlsx_left,
        &xlsx_right,
    );
    let xlsx_options = WorkbenchFormatOptions {
        xlsx_selected_sheets: Some(vec!["Sheet1".to_string()]),
        xlsx_key_column: Some("id".to_string()),
        ..WorkbenchFormatOptions::default()
    };
    let xlsx_result = compare_with_workbench_options(&xlsx_request, &xlsx_options);
    assert_eq!(xlsx_result.specialized_format.as_deref(), Some("xlsx"));
    assert!(xlsx_result.error.is_none());
    let direct_xlsx = compare_xlsx_workbench(
        &xlsx_left,
        &xlsx_right,
        Some(&["Sheet1".to_string()][..]),
        Some("id"),
    )
    .expect("direct xlsx");
    match xlsx_result.report.as_ref() {
        Some(WorkbenchReport::Xlsx(report)) => assert_eq!(report, &direct_xlsx),
        other => panic!("expected xlsx workbench report, got {other:?}"),
    }

    // Parquet dispatch honors projected columns.
    let schema = parquet_schema();
    let left = encode_parquet_bytes(&schema, &[parquet_group(Some("p1"), parquet_rows(1, 2))])
        .expect("encode left parquet");
    let right = encode_parquet_bytes(&schema, &[parquet_group(Some("p1"), parquet_rows(9, 2))])
        .expect("encode right parquet");
    let parquet_request =
        inline_request("wb-parquet", Some("parquet"), "data.parquet", &left, &right);
    let parquet_options = WorkbenchFormatOptions {
        projected_columns: Some(vec!["note".to_string()]),
        ..WorkbenchFormatOptions::default()
    };
    let parquet_result = compare_with_workbench_options(&parquet_request, &parquet_options);
    assert_eq!(
        parquet_result.specialized_format.as_deref(),
        Some("parquet")
    );
    assert!(parquet_result.error.is_none());
    match parquet_result.report.as_ref() {
        Some(WorkbenchReport::Parquet(report)) => {
            assert!(report.row_diffs.is_empty());
            assert!(report.equivalent);
        }
        other => panic!("expected parquet workbench report, got {other:?}"),
    }
}

#[test]
fn unified_options_entrypoint_reports_specialized_failure_without_losing_response() {
    let valid_image = encode_ppm_rgb(2, 2, &[[0u8, 0, 0]; 4]);
    let request = inline_request(
        "wb-image-error",
        Some("image"),
        "broken.ppm",
        b"not-an-image",
        &valid_image,
    );
    let result = compare_with_workbench_options(&request, &WorkbenchFormatOptions::default());
    assert_eq!(result.response, compare(&request));
    assert_eq!(result.response.status, ResponseStatus::Failed);
    assert_eq!(result.specialized_format.as_deref(), Some("image"));
    assert!(result.report.is_none());
    let error = result.error.expect("specialized error must be reported");
    assert!(error.contains("left image"), "{error}");
}
