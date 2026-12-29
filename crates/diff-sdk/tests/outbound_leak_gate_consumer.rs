#![forbid(unsafe_code)]
//! Real on-disk `TempDir` consumer tests for the outbound leak gate.
//!
//! Builds genuine `.zip`, `.tar.gz`, `.docx`, and `.xlsx` files inside
//! self-cleaning temporary directories using only direct dependencies, then
//! drives `scan_outbound_path` end to end with no feature gates.

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use diff_formats::archive::ArchiveLimits;
use diff_formats::document::{extract_docx_parts, DocumentExtractLimits};
use diff_formats::xlsx::{read_workbook, XlsxLimits, XlsxSide};
use diff_sdk::agent_context_guard::LiveFileGuardOptions;
use diff_sdk::leak_detectors::{
    validate_cn_resident_id_checksum, validate_luhn_digits, LeakCategory,
};
use diff_sdk::outbound_leak_gate::{
    export_sanitized_ooxml_file, export_sanitized_ooxml_file_guarded, sanitize_ooxml_bytes,
    scan_outbound_bytes, scan_outbound_path, OoxmlSanitizeOptions, OutboundGateOptions,
};
use diff_sdk::proof_bundle::verify_proof_bundle;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

struct TempDir {
    root: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("diff-sdk-leak-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp dir");
        Self { root }
    }
    fn path(&self) -> &Path {
        &self.root
    }
    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.root.join(name);
        fs::write(&path, bytes).expect("write temp file");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, payload) in entries {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file(*name, options).expect("start zip entry");
        writer.write_all(payload).expect("write zip entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn zip_bytes_deflated(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, payload) in entries {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer.start_file(*name, options).expect("start zip entry");
        writer.write_all(payload).expect("write zip entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3];
    let chunks: Vec<&[u8]> = data.chunks(65_535).collect();
    if chunks.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        for (index, chunk) in chunks.iter().copied().enumerate() {
            let last = index + 1 == chunks.len();
            out.push(u8::from(last));
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn tar_octal(value: u64, width: usize) -> Vec<u8> {
    let mut bytes = format!("{:0width$o}", value, width = width - 1).into_bytes();
    bytes.push(0);
    assert_eq!(bytes.len(), width);
    bytes
}

fn tar_header(name: &str, size: usize) -> [u8; 512] {
    let mut header = [0u8; 512];
    let name = name.as_bytes();
    assert!(name.len() <= 100);
    header[..name.len()].copy_from_slice(name);
    header[100..108].copy_from_slice(&tar_octal(0o644, 8));
    header[108..116].copy_from_slice(&tar_octal(0, 8));
    header[116..124].copy_from_slice(&tar_octal(0, 8));
    header[124..136].copy_from_slice(&tar_octal(size as u64, 12));
    header[136..148].copy_from_slice(&tar_octal(0, 12));
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    let checksum = format!("{sum:06o}\0 ");
    assert_eq!(checksum.len(), 8);
    header[148..156].copy_from_slice(checksum.as_bytes());
    header
}

fn tar_gz_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, payload) in entries {
        tar.extend_from_slice(&tar_header(name, payload.len()));
        tar.extend_from_slice(payload);
        let pad = (512 - payload.len() % 512) % 512;
        tar.extend(std::iter::repeat_n(0u8, pad));
    }
    tar.extend_from_slice(&[0u8; 1024]);
    gzip_stored(&tar)
}

fn valid_cn_resident_id(prefix17: &str) -> String {
    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECK: &[u8; 11] = b"10X98765432";
    assert_eq!(prefix17.len(), 17);
    let sum: u32 = prefix17
        .bytes()
        .zip(WEIGHTS)
        .map(|(b, w)| u32::from(b - b'0') * w)
        .sum();
    format!("{prefix17}{}", char::from(CHECK[(sum % 11) as usize]))
}

fn xlsx_bytes(workbook: &str, rels: &str, sheets: &[(&str, &[u8])]) -> Vec<u8> {
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
    ];
    entries.extend(sheets.iter().copied());
    zip_bytes(&entries)
}

#[test]
fn tempdir_zip_and_targz_secrets_pii_masked_without_raw_leak() {
    let cn_id = valid_cn_resident_id("11010519900307001");
    assert!(validate_cn_resident_id_checksum(&cn_id));
    const CARD: &str = "4539578763621486";
    const PHONE: &str = "13800138000";
    const TOKEN: &str = "sk_live_CanarySecret998877";
    const ENV_SECRET: &str = "UltraSecretPass99";
    const PEM: &str = "-----BEGIN RSA PRIVATE KEY-----";
    const WINDOWS_PATH: &str = r"C:\Users\alice\Desktop\payroll.xlsx";
    assert!(validate_luhn_digits(CARD));
    assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);

    let env_body = format!(
        "API_KEY={TOKEN}\nDB_PASSWORD={ENV_SECRET}\nresident_id {cn_id}\ncard {CARD}\nphone {PHONE}\n{PEM}\npath {WINDOWS_PATH}\n"
    );
    let body = env_body.as_bytes();

    let dir = TempDir::new("archives");
    let zip_path = dir.write("leak.zip", &zip_bytes(&[("config/.env", body)]));
    let tgz_path = dir.write("leak.tar.gz", &tar_gz_bytes(&[("config/.env", body)]));

    let canaries = [
        cn_id.as_str(),
        CARD,
        PHONE,
        TOKEN,
        ENV_SECRET,
        PEM,
        WINDOWS_PATH,
    ];
    for (label, path) in [("zip", zip_path), ("tar.gz", tgz_path)] {
        let report = scan_outbound_path(&path, &OutboundGateOptions::default())
            .unwrap_or_else(|error| panic!("scan {label}: {error}"));
        assert!(!report.passed, "{label} must fail the gate");
        assert!(
            !report.coverage_incomplete,
            "{label}: {:?}",
            report.proof_bundle.errors
        );
        for (category, line) in [
            (LeakCategory::ApiSecretOrToken, 1),
            (LeakCategory::ApiSecretOrToken, 2),
            (LeakCategory::ChineseNationalId, 3),
            (LeakCategory::BankCardLuhn, 4),
            (LeakCategory::PhoneNumber, 5),
            (LeakCategory::PrivateKeyPem, 6),
            (LeakCategory::LocalMachinePath, 7),
        ] {
            let suffix = format!("!config/.env:line:{line}");
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.category == category && f.location.ends_with(&suffix)),
                "{label}: missing {category:?} at {suffix}: {:?}",
                report.findings
            );
        }

        let serialized = serde_json::to_string(&report).expect("serialize report");
        let masked_view = report.masked_bundle_view.to_string();
        for secret in canaries {
            let escaped = secret.replace('\\', "\\\\");
            assert!(
                !serialized.contains(secret) && !serialized.contains(&escaped),
                "{label}: leaked {secret}"
            );
            assert!(
                !masked_view.contains(secret) && !masked_view.contains(&escaped),
                "{label}: view leaked {secret}"
            );
            assert!(report
                .findings
                .iter()
                .all(|f| !f.location.contains(secret) && !f.masked_excerpt.contains(secret)));
        }
    }
}

#[test]
fn tempdir_docx_uncleaned_comments_revisions_and_paths() {
    let document = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:ins w:author="Bob"><w:r><w:t>Draft clause</w:t></w:r></w:ins></w:p><w:p><w:del w:author="Alice"><w:r><w:delText>Old clause</w:delText></w:r></w:del></w:p></w:body></w:document>"#;
    let comments = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="0" w:author="Reviewer"><w:p><w:r><w:t>Remove client SSN</w:t></w:r></w:p></w:comment></w:comments>"#;
    let core = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"><dc:title xmlns:dc="http://purl.org/dc/elements/1.1/">/Users/alice/private/draft.docx</dc:title></cp:coreProperties>"#;
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;

    let dir = TempDir::new("docx");
    let path = dir.write(
        "draft.docx",
        &zip_bytes(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", rels.as_bytes()),
            ("docProps/core.xml", core.as_bytes()),
            ("word/document.xml", document.as_bytes()),
            ("word/comments.xml", comments.as_bytes()),
        ]),
    );
    let report = scan_outbound_path(&path, &OutboundGateOptions::default()).expect("scan docx");
    assert!(!report.passed);
    assert!(
        !report.coverage_incomplete,
        "{:?}",
        report.proof_bundle.errors
    );
    assert!(report.findings.iter().any(|f| {
        f.category == LeakCategory::DocxUncleanedComment
            && f.location.ends_with("!word/comments.xml#comment:1")
    }));
    for tag in ["w:ins", "w:del"] {
        let suffix = format!("!word/document.xml#{tag}");
        assert!(
            report.findings.iter().any(|f| {
                f.category == LeakCategory::DocxTrackedRevision && f.location.ends_with(&suffix)
            }),
            "missing tracked revision {tag}: {:?}",
            report.findings
        );
    }
    assert!(report.findings.iter().any(|f| {
        f.category == LeakCategory::LocalMachinePath && f.location.contains("!docProps/core.xml")
    }));
}

#[test]
fn tempdir_xlsx_very_hidden_external_ref_and_formula_overwritten() {
    let ns = r#"xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;
    let rel_ns = r#"xmlns="http://schemas.openxmlformats.org/package/2006/relationships""#;
    let sheet_type =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";
    let baseline_workbook = format!(
        r#"<workbook {ns}><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#
    );
    let baseline_rels = format!(
        r#"<Relationships {rel_ns}><Relationship Id="rId1" Type="{sheet_type}" Target="worksheets/sheet1.xml"/></Relationships>"#
    );
    let baseline_sheet = format!(
        r#"<worksheet {ns}><sheetData><row r="1"><c r="B1"><v>50</v></c></row><row r="2"><c r="B2"><v>50</v></c></row><row r="3"><c r="B3"><v>50</v></c></row><row r="4"><c r="B4"><f>SUM(B1:B3)</f><v>150</v></c></row></sheetData></worksheet>"#
    );
    let outbound_workbook = format!(
        r#"<workbook {ns}><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="InternalMargins" sheetId="2" state="veryHidden" r:id="rId2"/></sheets></workbook>"#
    );
    let outbound_rels = format!(
        r#"<Relationships {rel_ns}><Relationship Id="rId1" Type="{sheet_type}" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="{sheet_type}" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" Target="file:///C:/Users/bob/cost.xlsx"/></Relationships>"#
    );
    let outbound_sheet1 = format!(
        r#"<worksheet {ns}><sheetData><row r="1"><c r="B1"><v>50</v></c></row><row r="2"><c r="B2"><v>50</v></c></row><row r="3"><c r="B3"><v>50</v></c></row><row r="4"><c r="B4"><v>150</v></c></row></sheetData></worksheet>"#
    );
    let outbound_sheet2 = format!(
        r#"<worksheet {ns}><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Internal</t></is></c></row></sheetData></worksheet>"#
    );

    let dir = TempDir::new("xlsx");
    let baseline_path = dir.write(
        "baseline.xlsx",
        &xlsx_bytes(
            &baseline_workbook,
            &baseline_rels,
            &[("xl/worksheets/sheet1.xml", baseline_sheet.as_bytes())],
        ),
    );
    let baseline_bytes = fs::read(&baseline_path).expect("read baseline xlsx");
    let outbound_path = dir.write(
        "outbound.xlsx",
        &xlsx_bytes(
            &outbound_workbook,
            &outbound_rels,
            &[
                ("xl/worksheets/sheet1.xml", outbound_sheet1.as_bytes()),
                ("xl/worksheets/sheet2.xml", outbound_sheet2.as_bytes()),
            ],
        ),
    );

    let opts = OutboundGateOptions {
        baseline_xlsx_bytes: Some(baseline_bytes),
        ..OutboundGateOptions::default()
    };
    let report = scan_outbound_path(&outbound_path, &opts).expect("scan outbound xlsx");
    assert!(!report.passed);
    assert!(
        !report.coverage_incomplete,
        "{:?}",
        report.proof_bundle.errors
    );
    for category in [
        LeakCategory::XlsxHiddenSheet,
        LeakCategory::XlsxExternalWorkbookRef,
        LeakCategory::XlsxFormulaOverwritten,
        LeakCategory::LocalMachinePath,
    ] {
        assert!(
            report.findings.iter().any(|f| f.category == category),
            "missing {category:?}"
        );
    }
    let located = |category: LeakCategory, suffix: &str| {
        report
            .findings
            .iter()
            .any(|f| f.category == category && f.location.ends_with(suffix))
    };
    assert!(located(
        LeakCategory::XlsxHiddenSheet,
        "!sheet:InternalMargins"
    ));
    assert!(located(
        LeakCategory::XlsxExternalWorkbookRef,
        "!xl/_rels/workbook.xml.rels"
    ));
    assert!(located(
        LeakCategory::XlsxFormulaOverwritten,
        "!sheet:Sheet1!cell:B4"
    ));
}

#[test]
fn tempdir_clean_bundle_passes_with_verified_proof_bundle() {
    let clean_docx = zip_bytes(&[
        ("[Content_Types].xml", r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#.as_bytes()),
        ("_rels/.rels", r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#.as_bytes()),
        ("word/document.xml", r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Meeting notes for the team</w:t></w:r></w:p></w:body></w:document>"#.as_bytes()),
    ]);
    let clean_xlsx = xlsx_bytes(
        r#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#,
        r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#,
        &[(
            "xl/worksheets/sheet1.xml",
            r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Budget</t></is></c><c r="B1"><v>120</v></c></row></sheetData></worksheet>"#.as_bytes(),
        )],
    );

    let dir = TempDir::new("clean");
    let bundle = dir.path().join("bundle");
    fs::create_dir_all(&bundle).expect("create clean bundle dir");
    fs::write(
        bundle.join("clean.zip"),
        zip_bytes(&[("notes/readme.txt", b"Quarterly notes are ready.\n")]),
    )
    .expect("write clean zip");
    fs::write(bundle.join("clean.docx"), clean_docx).expect("write clean docx");
    fs::write(bundle.join("clean.xlsx"), clean_xlsx).expect("write clean xlsx");

    let report =
        scan_outbound_path(&bundle, &OutboundGateOptions::default()).expect("scan clean bundle");
    assert!(report.passed, "unexpected findings: {:?}", report.findings);
    assert!(report.findings.is_empty());
    let verdict = verify_proof_bundle(&report.proof_bundle, true);
    assert!(
        verdict.integrity_ok,
        "integrity failures: {:?}",
        verdict.integrity_failures
    );
    assert!(
        verdict.recomputable_ok,
        "recompute blockers: {:?}",
        verdict.recompute_blockers
    );
}

fn zip_member_names(bytes: &[u8]) -> Vec<String> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("open zip archive");
    let mut names = Vec::new();
    for index in 0..archive.len() {
        let entry = archive.by_index(index).expect("zip entry");
        names.push(entry.name().expect("zip entry name").to_string());
    }
    names
}

#[test]
fn tempdir_sanitized_docx_export_strips_comments_revisions_and_metadata() {
    let document = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:commentRangeStart w:id="0"/><w:ins w:id="1" w:author="Bob"><w:r><w:t>Draft clause</w:t></w:r></w:ins><w:commentRangeEnd w:id="0"/><w:r><w:commentReference w:id="0"/></w:r></w:p><w:p><w:del w:id="2" w:author="Alice"><w:r><w:delText>Old clause</w:delText></w:r></w:del></w:p></w:body></w:document>"#;
    let comments = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="0" w:author="Reviewer"><w:p><w:r><w:t>Remove client SSN</w:t></w:r></w:p></w:comment></w:comments>"#;
    let settings = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:trackRevisions/></w:settings>"#;
    let core = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"><dc:title xmlns:dc="http://purl.org/dc/elements/1.1/">/Users/alice/private/draft.docx</dc:title></cp:coreProperties>"#;
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/><Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>"#;
    let document_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/></Relationships>"#;

    let dir = TempDir::new("docx-sanitize");
    let dirty_bytes = zip_bytes(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", rels.as_bytes()),
        ("docProps/core.xml", core.as_bytes()),
        ("word/document.xml", document.as_bytes()),
        ("word/comments.xml", comments.as_bytes()),
        ("word/settings.xml", settings.as_bytes()),
        ("word/_rels/document.xml.rels", document_rels.as_bytes()),
    ]);
    let dirty_path = dir.write("dirty.docx", &dirty_bytes);

    let pre = scan_outbound_bytes("dirty.docx", &dirty_bytes, &OutboundGateOptions::default());
    assert!(!pre.passed);
    assert!(!pre.coverage_incomplete, "{:?}", pre.proof_bundle.errors);
    for category in [
        LeakCategory::DocxUncleanedComment,
        LeakCategory::DocxTrackedRevision,
        LeakCategory::LocalMachinePath,
    ] {
        assert!(
            pre.findings.iter().any(|f| f.category == category),
            "missing pre-sanitization finding {category:?}: {:?}",
            pre.findings
        );
    }

    let clean_path = dir.path().join("clean.docx");
    let opts = OoxmlSanitizeOptions::default();
    let receipt = export_sanitized_ooxml_file(&dirty_path, &clean_path, &opts)
        .expect("export sanitized docx");
    assert_eq!(receipt.source_format.as_str(), "docx");
    assert!(
        receipt.verification_passed,
        "verification findings: {:?} errors: {:?}",
        receipt.verification_report.findings, receipt.verification_report.proof_bundle.errors
    );
    assert!(receipt.verification_report.passed);
    assert!(!receipt.verification_report.coverage_incomplete);
    assert!(receipt.stripped_comment_elements > 0);
    assert!(receipt.stripped_tracked_revisions > 0);
    assert!(!receipt.stripped_metadata_parts.is_empty());
    assert!(receipt
        .removed_parts
        .iter()
        .any(|part| part == "word/comments.xml"));
    assert!(receipt
        .removed_parts
        .iter()
        .any(|part| part == "docProps/core.xml"));

    let clean_bytes = fs::read(&clean_path).expect("read clean docx");
    let names = zip_member_names(&clean_bytes);
    assert!(!names.iter().any(|name| name.starts_with("word/comments")));
    assert!(!names.iter().any(|name| name == "docProps/core.xml"));

    let extraction = extract_docx_parts(&clean_bytes, &DocumentExtractLimits::default())
        .expect("extract clean docx");
    let document_text = extraction
        .parts
        .iter()
        .filter(|part| part.part_name == "word/document.xml")
        .map(|part| part.visible_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let all_text = extraction
        .parts
        .iter()
        .map(|part| part.visible_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        document_text.contains("Draft clause"),
        "accepted insertion lost: {document_text:?}"
    );
    assert!(
        !all_text.contains("Old clause"),
        "deleted text survived: {all_text:?}"
    );
    assert!(
        !all_text.contains("Remove client SSN"),
        "comment text survived: {all_text:?}"
    );
    assert!(!extraction
        .parts
        .iter()
        .any(|part| part.part_name == "word/comments.xml"));

    let post =
        scan_outbound_path(&clean_path, &OutboundGateOptions::default()).expect("scan clean docx");
    assert!(post.passed, "clean docx findings: {:?}", post.findings);
    assert!(post.findings.is_empty());
    assert!(!post.coverage_incomplete);
}

#[test]
fn tempdir_sanitized_xlsx_export_strips_hidden_sheet_comments_and_external_links() {
    let ns = r#"xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;
    let rel_ns = r#"xmlns="http://schemas.openxmlformats.org/package/2006/relationships""#;
    let sheet_type =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";
    let workbook = format!(
        r#"<workbook {ns}><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="InternalMargins" sheetId="2" state="veryHidden" r:id="rId2"/></sheets><definedNames><definedName name="HiddenRange">InternalMargins!$A$1</definedName></definedNames></workbook>"#
    );
    let workbook_rels = format!(
        r#"<Relationships {rel_ns}><Relationship Id="rId1" Type="{sheet_type}" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="{sheet_type}" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" Target="file:///C:/Users/bob/cost.xlsx"/></Relationships>"#
    );
    let sheet1 = format!(
        r#"<worksheet {ns}><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Budget</t></is></c><c r="B1"><v>120</v></c></row></sheetData></worksheet>"#
    );
    let sheet2 = format!(
        r#"<worksheet {ns}><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>InternalSecret</t></is></c></row></sheetData></worksheet>"#
    );
    let sheet1_rels = format!(
        r#"<Relationships {rel_ns}><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments1.xml"/></Relationships>"#
    );
    let comments = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><authors><author>Reviewer</author></authors><commentList><comment ref="A1" authorId="0"><text><t>Internal comment</t></text></comment></commentList></comments>"#;
    let external_link = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><externalBook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" r:id="rId1"/></externalLink>"#;
    let external_link_rels = format!(
        r#"<Relationships {rel_ns}><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLinkPath" Target="file:///C:/Users/bob/cost.xlsx" TargetMode="External"/></Relationships>"#
    );
    let core = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"><dc:title xmlns:dc="http://purl.org/dc/elements/1.1/">/Users/bob/private/cost.xlsx</dc:title></cp:coreProperties>"#;
    let package_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>"#;
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/comments1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/><Override PartName="/xl/externalLinks/externalLink1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.externalLink+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>"#;

    let dir = TempDir::new("xlsx-sanitize");
    let dirty_path = dir.write(
        "dirty.xlsx",
        &zip_bytes(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", package_rels.as_bytes()),
            ("docProps/core.xml", core.as_bytes()),
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
            ("xl/worksheets/sheet2.xml", sheet2.as_bytes()),
            (
                "xl/worksheets/_rels/sheet1.xml.rels",
                sheet1_rels.as_bytes(),
            ),
            ("xl/comments1.xml", comments.as_bytes()),
            (
                "xl/externalLinks/externalLink1.xml",
                external_link.as_bytes(),
            ),
            (
                "xl/externalLinks/_rels/externalLink1.xml.rels",
                external_link_rels.as_bytes(),
            ),
        ]),
    );

    let pre =
        scan_outbound_path(&dirty_path, &OutboundGateOptions::default()).expect("scan dirty xlsx");
    assert!(!pre.passed);
    for category in [
        LeakCategory::XlsxHiddenSheet,
        LeakCategory::XlsxExternalWorkbookRef,
        LeakCategory::LocalMachinePath,
    ] {
        assert!(
            pre.findings.iter().any(|f| f.category == category),
            "missing pre-sanitization finding {category:?}: {:?}",
            pre.findings
        );
    }

    let clean_path = dir.path().join("clean.xlsx");
    let opts = OoxmlSanitizeOptions::default();
    let receipt = export_sanitized_ooxml_file(&dirty_path, &clean_path, &opts)
        .expect("export sanitized xlsx");
    assert_eq!(receipt.source_format.as_str(), "xlsx");
    assert!(
        receipt.verification_passed,
        "verification findings: {:?} errors: {:?}",
        receipt.verification_report.findings, receipt.verification_report.proof_bundle.errors
    );
    assert!(receipt.verification_report.passed);
    assert!(!receipt.verification_report.coverage_incomplete);
    assert_eq!(
        receipt.stripped_hidden_sheets,
        vec!["InternalMargins".to_string()]
    );
    assert!(!receipt.stripped_external_links.is_empty());
    assert!(receipt
        .stripped_external_links
        .iter()
        .any(|target| target.contains("cost.xlsx")));
    assert!(receipt
        .removed_parts
        .iter()
        .any(|part| part == "xl/worksheets/sheet2.xml"));
    assert!(receipt
        .removed_parts
        .iter()
        .any(|part| part == "xl/comments1.xml"));
    assert!(!receipt.stripped_metadata_parts.is_empty());

    let clean_bytes = fs::read(&clean_path).expect("read clean xlsx");
    let names = zip_member_names(&clean_bytes);
    assert!(!names.iter().any(|name| name == "xl/worksheets/sheet2.xml"));
    assert!(!names.iter().any(|name| name.starts_with("xl/comments")));
    assert!(!names
        .iter()
        .any(|name| name.starts_with("xl/externalLinks/")));
    assert!(!names.iter().any(|name| name == "docProps/core.xml"));

    let workbook = read_workbook(&clean_bytes, &XlsxLimits::default(), XlsxSide::Left)
        .expect("read clean xlsx");
    assert!(workbook.sheet("InternalMargins").is_none());
    let sheet1 = workbook.sheet("Sheet1").expect("Sheet1 preserved");
    let values: Vec<String> = sheet1
        .cells
        .iter()
        .filter_map(|cell| cell.display_value())
        .collect();
    assert!(
        values.iter().any(|value| value == "Budget"),
        "Budget cell missing: {values:?}"
    );
    assert!(
        values.iter().any(|value| value == "120"),
        "120 cell missing: {values:?}"
    );

    let post =
        scan_outbound_path(&clean_path, &OutboundGateOptions::default()).expect("scan clean xlsx");
    assert!(post.passed, "clean xlsx findings: {:?}", post.findings);
    assert!(post.findings.is_empty());
    assert!(!post.coverage_incomplete);
}

#[test]
fn sanitize_ooxml_rejects_unreadable_unsafe_and_all_hidden_inputs() {
    let opts = OoxmlSanitizeOptions::default();

    let err = sanitize_ooxml_bytes("notes.txt", b"not a zip", &opts)
        .expect_err("non-OOXML bytes must fail");
    assert!(!err.is_empty());

    let unsafe_zip = zip_bytes(&[("../escape.xml", b"<x/>")]);
    let err = sanitize_ooxml_bytes("evil.docx", &unsafe_zip, &opts)
        .expect_err("unsafe ZIP member path must fail");
    assert!(err.contains("unsafe"), "{err}");

    let ns = r#"xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;
    let rel_ns = r#"xmlns="http://schemas.openxmlformats.org/package/2006/relationships""#;
    let workbook = format!(
        r#"<workbook {ns}><sheets><sheet name="OnlySheet" sheetId="1" state="hidden" r:id="rId1"/></sheets></workbook>"#
    );
    let rels = format!(
        r#"<Relationships {rel_ns}><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#
    );
    let sheet = format!(
        r#"<worksheet {ns}><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>"#
    );
    let all_hidden = xlsx_bytes(
        &workbook,
        &rels,
        &[("xl/worksheets/sheet1.xml", sheet.as_bytes())],
    );
    let err = sanitize_ooxml_bytes("all-hidden.xlsx", &all_hidden, &opts)
        .expect_err("all-hidden workbook must fail");
    assert_eq!(err, "cannot sanitize xlsx: all worksheets are hidden");

    let tiny_budget = OoxmlSanitizeOptions {
        archive_limits: ArchiveLimits {
            max_uncompressed_bytes: 16,
            ..ArchiveLimits::default()
        },
        ..OoxmlSanitizeOptions::default()
    };
    let oversized_docx = zip_bytes(&[(
        "word/document.xml",
        br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>"#,
    )]);
    let err = sanitize_ooxml_bytes("clean.docx", &oversized_docx, &tiny_budget)
        .expect_err("over-budget archive must fail");
    assert!(err.contains("budget"), "{err}");
}

mod p7_1_positive_tests {
    use super::*;
    use diff_formats::document::extract_pptx_parts;
    use diff_sdk::outbound_leak_gate::OutboundGateReport;
    use std::io::Read;

    pub(super) fn build_pptx_package(
        slide_text: &str,
        notes_text: Option<&str>,
        legacy_comment: Option<&str>,
        modern_comment: Option<&str>,
        include_macro: bool,
    ) -> Vec<u8> {
        let mut parts: Vec<(String, Vec<u8>)> = Vec::new();

        let mut content_types = String::from(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>
<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
<Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
"#,
        );
        if notes_text.is_some() {
            content_types.push_str(
                r#"<Override PartName="/ppt/notesSlides/notesSlide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>"#,
            );
            content_types.push('\n');
        }
        if legacy_comment.is_some() {
            content_types.push_str(
                r#"<Override PartName="/ppt/comments/comment1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.comments+xml"/>"#,
            );
            content_types.push('\n');
        }
        if modern_comment.is_some() {
            content_types.push_str(
                r#"<Override PartName="/ppt/comments/modernComment_1.xml" ContentType="application/vnd.ms-powerpoint.comments+xml"/>"#,
            );
            content_types.push('\n');
        }
        if include_macro {
            content_types.push_str(
                r#"<Override PartName="/ppt/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>"#,
            );
            content_types.push('\n');
        }
        content_types.push_str("</Types>");
        parts.push((
            "[Content_Types].xml".to_string(),
            content_types.into_bytes(),
        ));

        parts.push((
            "_rels/.rels".to_string(),
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>"#
                .to_vec(),
        ));

        parts.push((
            "ppt/presentation.xml".to_string(),
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<p:sldIdLst><p:sldId id="256" r:id="rId2"/></p:sldIdLst>
</p:presentation>"#
                .to_vec(),
        ));

        parts.push((
            "ppt/_rels/presentation.xml.rels".to_string(),
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
</Relationships>"#
                .to_vec(),
        ));

        let modern_ext = if modern_comment.is_some() {
            r#"<p:extLst><p:ext uri="{C639FFA4-8B4A-4B28-9B3C-1234567890AB}"><p188:commentRel xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main" r:id="rId3"/></p:ext></p:extLst>"#
        } else {
            ""
        };
        let slide = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US"/><a:t>{slide_text}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>{modern_ext}</p:sld>"#
        );
        parts.push(("ppt/slides/slide1.xml".to_string(), slide.into_bytes()));

        let mut slide_rels = String::from(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
        );
        if legacy_comment.is_some() {
            slide_rels.push_str(
                r#"<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments/comment1.xml"/>"#,
            );
        }
        if notes_text.is_some() {
            slide_rels.push_str(
                r#"<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/>"#,
            );
        }
        if modern_comment.is_some() {
            slide_rels.push_str(
                r#"<Relationship Id="rId3" Type="http://schemas.microsoft.com/office/2018/10/relationships/comments" Target="../comments/modernComment_1.xml"/>"#,
            );
        }
        slide_rels.push_str("</Relationships>");
        parts.push((
            "ppt/slides/_rels/slide1.xml.rels".to_string(),
            slide_rels.into_bytes(),
        ));

        if let Some(notes) = notes_text {
            let notes_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US"/><a:t>{notes}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>"#
            );
            parts.push((
                "ppt/notesSlides/notesSlide1.xml".to_string(),
                notes_xml.into_bytes(),
            ));
            parts.push((
                "ppt/notesSlides/_rels/notesSlide1.xml.rels".to_string(),
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="../slides/slide1.xml"/>
</Relationships>"#
                    .to_vec(),
            ));
        }

        if let Some(legacy) = legacy_comment {
            let legacy_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:cmLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cm authorId="0" dt="2024-01-01T00:00:00.000Z" idx="1"><p:pos x="10" y="10"/><p:text>{legacy}</p:text></p:cm></p:cmLst>"#
            );
            parts.push((
                "ppt/comments/comment1.xml".to_string(),
                legacy_xml.into_bytes(),
            ));
            parts.push((
                "ppt/commentAuthors.xml".to_string(),
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:cmAuthorLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cmAuthor id="0" name="Reviewer" initials="R" lastIdx="1" clrIdx="0"/></p:cmAuthorLst>"#
                    .to_vec(),
            ));
        }

        if let Some(modern) = modern_comment {
            let modern_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p188:cmLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p188:cm id="{{1}}"><p188:txBody><a:p><a:r><a:t>{modern}</a:t></a:r></a:p></p188:txBody></p188:cm></p188:cmLst>"#
            );
            parts.push((
                "ppt/comments/modernComment_1.xml".to_string(),
                modern_xml.into_bytes(),
            ));
        }

        if include_macro {
            parts.push((
                "ppt/vbaProject.bin".to_string(),
                b"VBA project payload".to_vec(),
            ));
        }

        let refs: Vec<(&str, &[u8])> = parts
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
            .collect();
        zip_bytes(&refs)
    }

    pub(super) fn build_hybrid_text_and_image_pdf(
        visible_text: &str,
        rgb: &[u8],
        width: u32,
        height: u32,
    ) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        let mut offsets: Vec<usize> = Vec::with_capacity(6);

        offsets.push(out.len());
        out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        offsets.push(out.len());
        out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");

        offsets.push(out.len());
        let obj3 = format!(
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> /XObject << /Im0 4 0 R >> >> /Contents [5 0 R 6 0 R] >>\nendobj\n"
        );
        out.extend_from_slice(obj3.as_bytes());

        offsets.push(out.len());
        let obj4_header = format!(
            "4 0 obj\n<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length {} >>\nstream\n",
            rgb.len()
        );
        out.extend_from_slice(obj4_header.as_bytes());
        out.extend_from_slice(rgb);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        offsets.push(out.len());
        let image_content = format!("q {width} 0 0 {height} 0 0 cm /Im0 Do Q");
        let obj5 = format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{image_content}\nendstream\nendobj\n",
            image_content.len()
        );
        out.extend_from_slice(obj5.as_bytes());

        offsets.push(out.len());
        let text_content = format!("BT /F1 12 Tf 10 10 Td ({visible_text}) Tj ET");
        let obj6 = format!(
            "6 0 obj\n<< /Length {} >>\nstream\n{text_content}\nendstream\nendobj\n",
            text_content.len()
        );
        out.extend_from_slice(obj6.as_bytes());

        let xref_offset = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", offsets.len() + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        let trailer = format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            offsets.len() + 1
        );
        out.extend_from_slice(trailer.as_bytes());
        out
    }

    pub(super) fn build_image_only_pdf(rgb: &[u8], width: u32, height: u32) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        let mut offsets: Vec<usize> = Vec::with_capacity(5);

        offsets.push(out.len());
        out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        offsets.push(out.len());
        out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");

        offsets.push(out.len());
        let obj3 = format!(
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        );
        out.extend_from_slice(obj3.as_bytes());

        offsets.push(out.len());
        let obj4_header = format!(
            "4 0 obj\n<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length {} >>\nstream\n",
            rgb.len()
        );
        out.extend_from_slice(obj4_header.as_bytes());
        out.extend_from_slice(rgb);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        offsets.push(out.len());
        let content = format!("q {width} 0 0 {height} 0 0 cm /Im0 Do Q");
        let obj5 = format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{content}\nendstream\nendobj\n",
            content.len()
        );
        out.extend_from_slice(obj5.as_bytes());

        let xref_offset = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", offsets.len() + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        let trailer = format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            offsets.len() + 1
        );
        out.extend_from_slice(trailer.as_bytes());
        out
    }

    fn has_category(report: &OutboundGateReport, expected: &LeakCategory) -> bool {
        report
            .findings
            .iter()
            .any(|finding| &finding.category == expected)
    }

    fn strip_opts() -> OoxmlSanitizeOptions {
        OoxmlSanitizeOptions {
            strip_comments: true,
            strip_speaker_notes: true,
            deflate_output: false,
            ..OoxmlSanitizeOptions::default()
        }
    }

    fn build_xlsx_with_benign_comment() -> Vec<u8> {
        zip_bytes(&[
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/comments1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/>
</Types>"#,
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
            ),
            (
                "xl/workbook.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Visible sheet</t></is></c></row></sheetData></worksheet>"#,
            ),
            (
                "xl/worksheets/_rels/sheet1.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments1.xml"/>
</Relationships>"#,
            ),
            (
                "xl/comments1.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><authors><author>Reviewer</author></authors><commentList><comment ref="A1" authorId="0"><text><t>Looks good to me</t></text></comment></commentList></comments>"#,
            ),
        ])
    }

    fn build_docx_with_extended_comments() -> Vec<u8> {
        zip_bytes(&[
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/word/commentsExtended.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.commentsExtended+xml"/>
</Types>"#,
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#,
            ),
            (
                "word/document.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Visible document</w:t></w:r></w:p></w:body></w:document>"#,
            ),
            (
                "word/_rels/document.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.microsoft.com/office/2011/relationships/commentsExtended" Target="commentsExtended.xml"/>
</Relationships>"#,
            ),
            (
                "word/commentsExtended.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w15:commentsEx xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml"><w15:commentEx w15:paraId="00000001" w15:done="0"/></w15:commentsEx>"#,
            ),
        ])
    }

    #[test]
    fn tempdir_pptx_scan_and_sanitize_strips_notes_legacy_and_modern_comments() {
        let dir = TempDir::new("pptx-strip");
        let secret = concat!("sk", "_live_", "PptxNotesCanary0123456789");
        let notes = format!("Speaker secret {secret}");
        let pptx = build_pptx_package(
            "Public Q4 Roadmap",
            Some(notes.as_str()),
            Some("Legacy reviewer note"),
            Some("Modern 365 reviewer comment"),
            false,
        );
        let dirty_path = dir.write("dirty.pptx", &pptx);

        let pre = scan_outbound_path(&dirty_path, &OutboundGateOptions::default())
            .expect("dirty pptx scan should return a report");
        assert!(!pre.passed);
        assert!(has_category(&pre, &LeakCategory::PptxSpeakerNotes));
        assert!(has_category(&pre, &LeakCategory::PptxUncleanedComment));
        assert!(has_category(&pre, &LeakCategory::ApiSecretOrToken));

        let clean_path = dir.path().join("clean.pptx");
        let receipt = export_sanitized_ooxml_file(&dirty_path, &clean_path, &strip_opts())
            .expect("pptx sanitize export should succeed");
        assert_eq!(receipt.source_format, "pptx");
        assert!(receipt.is_clean_export());
        assert!(receipt.stripped_speaker_notes >= 1);
        assert!(receipt.stripped_comment_elements >= 1);
        assert!(!receipt.hidden_content_override_active);

        let mut clean_bytes = Vec::new();
        let mut clean_file = std::fs::File::open(&clean_path).expect("clean pptx should open");
        clean_file
            .read_to_end(&mut clean_bytes)
            .expect("clean pptx should be readable");

        let names = zip_member_names(&clean_bytes);
        assert!(names.iter().all(|name| !name.contains("notesSlides")));
        assert!(names.iter().all(|name| !name.contains("ppt/comments/")));
        assert!(names.iter().all(|name| !name.contains("commentAuthors")));
        assert!(!String::from_utf8_lossy(&clean_bytes).contains("commentRel"));

        let extraction = extract_pptx_parts(&clean_bytes, &DocumentExtractLimits::default())
            .expect("clean pptx should extract");
        assert!(extraction
            .parts
            .iter()
            .any(|part| part.visible_text.contains("Public Q4 Roadmap")));
        assert!(extraction
            .parts
            .iter()
            .all(|part| !part.part_name.contains("notesSlide")));
        assert!(extraction.parts.iter().all(|part| {
            let name = part.part_name.to_ascii_lowercase();
            !name.contains("comment")
        }));

        let post = scan_outbound_path(&clean_path, &OutboundGateOptions::default())
            .expect("clean pptx scan should return a report");
        assert!(post.passed);
        assert!(post.findings.is_empty());
        assert!(!post.coverage_incomplete);
    }

    #[test]
    fn tempdir_xlsx_benign_comment_and_docx_extended_comments_blocked_until_stripped() {
        let xlsx = build_xlsx_with_benign_comment();
        let pre_xlsx = scan_outbound_bytes("book.xlsx", &xlsx, &OutboundGateOptions::default());
        assert!(!pre_xlsx.passed);
        assert!(has_category(&pre_xlsx, &LeakCategory::XlsxUncleanedComment));

        let (clean_xlsx, _receipt) = sanitize_ooxml_bytes("book.xlsx", &xlsx, &strip_opts())
            .expect("xlsx sanitize should succeed");
        let post_xlsx =
            scan_outbound_bytes("book.xlsx", &clean_xlsx, &OutboundGateOptions::default());
        assert!(post_xlsx.passed);
        assert!(post_xlsx.findings.is_empty());
        assert!(!post_xlsx.coverage_incomplete);

        let docx = build_docx_with_extended_comments();
        let pre_docx = scan_outbound_bytes("doc.docx", &docx, &OutboundGateOptions::default());
        assert!(!pre_docx.passed);
        assert!(has_category(&pre_docx, &LeakCategory::DocxUncleanedComment));

        let (clean_docx, _receipt) = sanitize_ooxml_bytes("doc.docx", &docx, &strip_opts())
            .expect("docx sanitize should succeed");
        let clean_names = zip_member_names(&clean_docx);
        assert!(clean_names
            .iter()
            .all(|name| !name.contains("commentsExtended")));
        let post_docx =
            scan_outbound_bytes("doc.docx", &clean_docx, &OutboundGateOptions::default());
        assert!(post_docx.passed);
        assert!(post_docx.findings.is_empty());
        assert!(!post_docx.coverage_incomplete);
    }

    #[test]
    fn tempdir_deflated_pptx_with_authors_and_dangling_modern_rel_strips_cleanly() {
        let dirty_bytes = super::zip_bytes_deflated(&[
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/><Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/><Override PartName="/ppt/notesSlides/notesSlide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/><Override PartName="/ppt/comments/comment1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.comments+xml"/><Override PartName="/ppt/commentAuthors.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.commentAuthors+xml"/><Override PartName="/ppt/authors.xml" ContentType="application/vnd.ms-powerpoint.authors+xml"/><Override PartName="/ppt/comments/modernComment_1.xml" ContentType="application/vnd.ms-powerpoint.comments+xml"/><Override PartName="/ppt/notesMasters/notesMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesMaster+xml"/></Types>"#,
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#,
            ),
            (
                "ppt/presentation.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:notesMasterIdLst><p:notesMasterId r:id="rId5"/></p:notesMasterIdLst><p:sldIdLst><p:sldId id="256" r:id="rId2"/></p:sldIdLst></p:presentation>"#,
            ),
            (
                "ppt/_rels/presentation.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/commentAuthors" Target="commentAuthors.xml"/><Relationship Id="rId4" Type="http://schemas.microsoft.com/office/2017/10/relationships/authors" Target="authors.xml"/><Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesMaster" Target="notesMasters/notesMaster1.xml"/></Relationships>"#,
            ),
            (
                "ppt/slides/slide1.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US"/><a:t>Visible K48 Body</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld><p:extLst><p:ext uri="{C639FFA4-8B4A-4B28-9B3C-1234567890AB}"><p188:commentRel xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main" r:id="rId3"/></p:ext></p:extLst></p:sld>"#,
            ),
            (
                "ppt/slides/_rels/slide1.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments/comment1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/><Relationship Id="rId3" Type="http://schemas.microsoft.com/office/2018/10/relationships/comments" Target="../comments/modernComment_1.xml"/></Relationships>"#,
            ),
            (
                "ppt/notesSlides/notesSlide1.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US"/><a:t>PROSE_NOTES_SENTINEL_K48</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>"#,
            ),
            (
                "ppt/notesSlides/_rels/notesSlide1.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="../slides/slide1.xml"/></Relationships>"#,
            ),
            (
                "ppt/comments/comment1.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:cmLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cm authorId="0" dt="2024-01-01T00:00:00.000Z" idx="1"><p:pos x="10" y="10"/><p:text>PROSE_LEGACY_SENTINEL_K48</p:text></p:cm></p:cmLst>"#,
            ),
            (
                "ppt/commentAuthors.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:cmAuthorLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cmAuthor id="0" name="AUTHOR_LEGACY_SENTINEL_K48" initials="AL" lastIdx="1" clrIdx="0"/></p:cmAuthorLst>"#,
            ),
            (
                "ppt/authors.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p188:authorLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main"><p188:author id="{1}" name="AUTHOR_MODERN_SENTINEL_K48"/></p188:authorLst>"#,
            ),
            (
                "ppt/comments/modernComment_1.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p188:cmLst xmlns:p188="http://schemas.microsoft.com/office/powerpoint/2018/8/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p188:cm id="{1}"><p188:txBody><a:p><a:r><a:t>PROSE_MODERN_SENTINEL_K48</a:t></a:r></a:p></p188:txBody></p188:cm></p188:cmLst>"#,
            ),
            (
                "ppt/notesMasters/notesMaster1.xml",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:notesMaster xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes Master"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US"/><a:t>PROSE_NOTES_MASTER_SENTINEL_K48</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notesMaster>"#,
            ),
            (
                "ppt/notesMasters/_rels/notesMaster1.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"></Relationships>"#,
            ),
        ]);

        let mut dirty_archive =
            ZipArchive::new(Cursor::new(&dirty_bytes)).expect("dirty zip should parse");
        assert_eq!(
            dirty_archive.len(),
            14,
            "dirty K48 fixture must contain exactly 14 parts"
        );
        let expected_dirty_parts = [
            "[Content_Types].xml",
            "_rels/.rels",
            "ppt/presentation.xml",
            "ppt/_rels/presentation.xml.rels",
            "ppt/slides/slide1.xml",
            "ppt/slides/_rels/slide1.xml.rels",
            "ppt/notesSlides/notesSlide1.xml",
            "ppt/notesSlides/_rels/notesSlide1.xml.rels",
            "ppt/comments/comment1.xml",
            "ppt/commentAuthors.xml",
            "ppt/authors.xml",
            "ppt/comments/modernComment_1.xml",
            "ppt/notesMasters/notesMaster1.xml",
            "ppt/notesMasters/_rels/notesMaster1.xml.rels",
        ];
        let mut observed_names = Vec::new();
        for index in 0..dirty_archive.len() {
            let entry = dirty_archive.by_index(index).expect("dirty entry");
            let name = entry.name().expect("zip entry name").to_string();
            observed_names.push(name.clone());
            assert_eq!(
                entry.compression(),
                CompressionMethod::Deflated,
                "entry {name} should be deflated"
            );
        }
        assert_eq!(observed_names.len(), 14);
        for expected in expected_dirty_parts {
            assert!(
                observed_names.iter().any(|name| name == expected),
                "dirty K48 fixture missing expected part {expected}; observed {observed_names:?}"
            );
        }

        let dir = TempDir::new("pptx-k48-deflated");
        let dirty_path = dir.write("dirty_k48.pptx", &dirty_bytes);
        let pre = scan_outbound_path(&dirty_path, &OutboundGateOptions::default())
            .expect("dirty deflated pptx scan should return a report");
        assert!(
            !pre.passed,
            "dirty K48 pptx must not pass pre-sanitization scan: {:?}",
            pre.findings
        );
        let has_notes_master_finding = pre.findings.iter().any(|finding| {
            finding.category == LeakCategory::PptxSpeakerNotes
                && finding
                    .location
                    .to_ascii_lowercase()
                    .contains("notesmaster1.xml")
        });
        assert!(
            has_notes_master_finding,
            "pre scan must report PptxSpeakerNotes referencing notesMaster1.xml/notesMasters: {:?}",
            pre.findings
        );
        let clean_path = dir.path().join("clean_k48.pptx");
        let opts = OoxmlSanitizeOptions {
            deflate_output: true,
            ..OoxmlSanitizeOptions::default()
        };
        let receipt = export_sanitized_ooxml_file(&dirty_path, &clean_path, &opts)
            .expect("deflated pptx sanitize export should succeed");
        assert_eq!(receipt.source_format, "pptx");
        assert!(receipt.is_clean_export());

        let clean_bytes = std::fs::read(&clean_path).expect("clean pptx should be readable");
        let mut clean_archive =
            ZipArchive::new(Cursor::new(&clean_bytes)).expect("clean zip should parse");
        let forbidden_names = [
            "notesslides",
            "notesmasters",
            "ppt/comments/",
            "commentauthors.xml",
            "authors.xml",
        ];
        let forbidden_content = [
            "PROSE_NOTES_SENTINEL_K48",
            "PROSE_NOTES_MASTER_SENTINEL_K48",
            "PROSE_LEGACY_SENTINEL_K48",
            "PROSE_MODERN_SENTINEL_K48",
            "AUTHOR_LEGACY_SENTINEL_K48",
            "AUTHOR_MODERN_SENTINEL_K48",
            "notesMasterIdLst",
            "commentRel",
        ];
        let mut kept_parts: Vec<String> = Vec::with_capacity(clean_archive.len());
        for index in 0..clean_archive.len() {
            let mut entry = clean_archive.by_index(index).expect("clean entry");
            let name = entry.name().expect("zip entry name").to_string();
            kept_parts.push(name.clone());
            let lower = name.to_ascii_lowercase();
            for forbidden in forbidden_names {
                assert!(
                    !lower.contains(forbidden),
                    "clean pptx retained forbidden part {name}"
                );
            }
            let mut content = Vec::new();
            entry
                .read_to_end(&mut content)
                .unwrap_or_else(|err| panic!("clean entry {name} should decompress: {err}"));
            let text = String::from_utf8_lossy(&content);
            for sentinel in forbidden_content {
                assert!(
                    !text.contains(sentinel),
                    "clean entry {name} leaked sentinel {sentinel}"
                );
            }
        }

        assert!(
            observed_names
                .iter()
                .any(|p| p == "ppt/notesMasters/notesMaster1.xml"),
            "dirty K48 fixture must contain notesMaster1.xml: {observed_names:?}"
        );
        assert!(
            receipt
                .removed_parts
                .iter()
                .any(|p| p == "ppt/notesMasters/notesMaster1.xml"),
            "sanitize receipt must report notesMaster1.xml as removed: {:?}",
            receipt.removed_parts
        );
        assert!(
            !kept_parts
                .iter()
                .any(|p| p == "ppt/notesMasters/notesMaster1.xml"),
            "clean pptx must not keep notesMaster1.xml: {kept_parts:?}"
        );
        assert_eq!(
            observed_names.len(),
            kept_parts.len() + receipt.removed_parts.len(),
            "part conservation mismatch: observed={observed_names:?} kept={kept_parts:?} removed={:?}",
            receipt.removed_parts
        );

        let extraction = extract_pptx_parts(&clean_bytes, &DocumentExtractLimits::default())
            .expect("clean deflated pptx should extract");
        assert!(
            extraction.parts.iter().any(|part| {
                part.part_name == "ppt/slides/slide1.xml"
                    && part.visible_text.contains("Visible K48 Body")
            }),
            "ppt/slides/slide1.xml must carry Visible K48 Body: {:?}",
            extraction
                .parts
                .iter()
                .map(|part| part.part_name.clone())
                .collect::<Vec<_>>()
        );
        assert!(extraction.parts.iter().all(|part| {
            let name = part.part_name.to_ascii_lowercase();
            !name.contains("notesslide")
                && !name.contains("notesmaster")
                && !name.contains("comment")
                && !name.contains("author")
        }));

        let post = scan_outbound_path(&clean_path, &OutboundGateOptions::default())
            .expect("clean deflated pptx scan should return a report");
        assert!(post.passed);
        assert!(post.findings.is_empty());
        assert!(!post.coverage_incomplete);
    }

    #[test]
    fn tempdir_scanned_pdf_ocr_missing_and_corrupt_models_fail_closed() {
        let pixels = vec![255u8; 8 * 8 * 3];
        let pdf = build_image_only_pdf(&pixels, 8, 8);

        let missing_dir = TempDir::new("ocr-missing");
        let missing_opts = OutboundGateOptions {
            ocr_model_dir: Some(missing_dir.path().to_path_buf()),
            ..OutboundGateOptions::default()
        };
        let missing_report = scan_outbound_bytes("scan.pdf", &pdf, &missing_opts);
        assert!(missing_report.coverage_incomplete);
        assert!(!missing_report.passed);

        let missing_details = missing_report
            .findings
            .iter()
            .map(|finding| format!("{}: {}", finding.rule_id, finding.masked_excerpt))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !missing_details.trim().is_empty(),
            "missing-model report must surface diagnostic detail"
        );

        let corrupt_dir = TempDir::new("ocr-corrupt");
        for name in [
            "ppocr_det.onnx",
            "ppocr_rec.onnx",
            "ppocr_dict.txt",
            "text-detection.rten",
            "text-recognition.rten",
        ] {
            corrupt_dir.write(name, b"not-a-valid-model");
        }
        let corrupt_opts = OutboundGateOptions {
            ocr_model_dir: Some(corrupt_dir.path().to_path_buf()),
            ..OutboundGateOptions::default()
        };
        let corrupt_report = scan_outbound_bytes("scan.pdf", &pdf, &corrupt_opts);
        assert!(corrupt_report.coverage_incomplete);
        assert!(!corrupt_report.passed);

        let corrupt_details = corrupt_report
            .findings
            .iter()
            .map(|finding| format!("{}: {}", finding.rule_id, finding.masked_excerpt))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !corrupt_details.trim().is_empty(),
            "corrupt-model report must surface diagnostic detail"
        );

        assert_ne!(
            missing_details, corrupt_details,
            "missing and corrupt model failures must be diagnostically distinguishable"
        );

        let missing_lower = missing_details.to_ascii_lowercase();
        assert!(
            ["missing", "not found", "unavailable"]
                .iter()
                .any(|needle| missing_lower.contains(needle)),
            "missing-model diagnostics should mention missing/not found/unavailable: {missing_details}"
        );

        let corrupt_lower = corrupt_details.to_ascii_lowercase();
        assert!(
            ["corrupt", "invalid", "failed", "load", "malformed"]
                .iter()
                .any(|needle| corrupt_lower.contains(needle)),
            "corrupt-model diagnostics should mention corrupt/invalid/failed/load/malformed: {corrupt_details}"
        );
    }
}

mod p7_1_contrast_tests {
    use super::p7_1_positive_tests::{build_hybrid_text_and_image_pdf, build_pptx_package};
    use super::*;
    use diff_formats::document::extract_pptx_parts;
    use diff_sdk::outbound_leak_gate::{HiddenContentOutboundPolicy, OriginalDisposition};

    fn dir_is_empty_or_missing(dir: &std::path::Path) -> bool {
        !dir.exists()
            || std::fs::read_dir(dir)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(false)
    }

    #[test]
    fn dead_law_5_original_retention_separated_from_hidden_content_outbound_policy() {
        let pptx = build_pptx_package(
            "Public Deck",
            Some("Internal speaker talking point"),
            Some("Draft comment"),
            None,
            false,
        );

        let retain_strip_opts = OoxmlSanitizeOptions {
            original_disposition: OriginalDisposition::RetainOriginal,
            hidden_content_policy: HiddenContentOutboundPolicy::StripAll,
            ..Default::default()
        };
        let (_clean_bytes, receipt) =
            sanitize_ooxml_bytes("dead_law.pptx", &pptx, &retain_strip_opts)
                .expect("retain original + strip all should succeed");
        assert!(receipt.is_clean_export());
        assert!(!receipt.hidden_content_override_active);
        assert!(receipt.stripped_speaker_notes >= 1);
        assert!(receipt.stripped_comment_elements >= 1);

        let keep_notes_opts = OoxmlSanitizeOptions {
            original_disposition: OriginalDisposition::RetainOriginal,
            strip_speaker_notes: false,
            hidden_content_policy: HiddenContentOutboundPolicy::StripAll,
            ..Default::default()
        };
        assert!(sanitize_ooxml_bytes("keep_notes.pptx", &pptx, &keep_notes_opts).is_err());

        let unconfirmed_opts = OoxmlSanitizeOptions {
            hidden_content_policy: HiddenContentOutboundPolicy::AllowWithExplicitConfirmation {
                confirmed_high_risk: false,
                reason: "approved".to_string(),
                allowed_categories: vec![LeakCategory::PptxSpeakerNotes],
            },
            ..Default::default()
        };
        assert!(sanitize_ooxml_bytes("unconfirmed.pptx", &pptx, &unconfirmed_opts).is_err());

        let blank_reason_opts = OoxmlSanitizeOptions {
            hidden_content_policy: HiddenContentOutboundPolicy::AllowWithExplicitConfirmation {
                confirmed_high_risk: true,
                reason: "   ".to_string(),
                allowed_categories: vec![LeakCategory::PptxSpeakerNotes],
            },
            ..Default::default()
        };
        assert!(sanitize_ooxml_bytes("blank_reason.pptx", &pptx, &blank_reason_opts).is_err());

        let confirmed_opts = OoxmlSanitizeOptions {
            hidden_content_policy: HiddenContentOutboundPolicy::AllowWithExplicitConfirmation {
                confirmed_high_risk: true,
                reason: "approved by reviewer".to_string(),
                allowed_categories: vec![LeakCategory::PptxSpeakerNotes],
            },
            ..Default::default()
        };
        let (out_bytes, override_receipt) =
            sanitize_ooxml_bytes("confirmed.pptx", &pptx, &confirmed_opts)
                .expect("explicit confirmation should succeed");
        assert!(override_receipt.hidden_content_override_active);
        assert!(!override_receipt.is_clean_export());
        assert!(override_receipt.ensure_clean_export().is_err());
        assert_eq!(override_receipt.stripped_speaker_notes, 0);
        assert!(override_receipt.stripped_comment_elements >= 1);

        let extraction = extract_pptx_parts(
            &out_bytes,
            &diff_formats::document::DocumentExtractLimits::default(),
        )
        .expect("extract");
        assert!(extraction
            .parts
            .iter()
            .any(|p| p.visible_text.contains("Internal speaker talking point")));
        assert!(!extraction
            .parts
            .iter()
            .any(|p| p.part_name.to_ascii_lowercase().contains("comment")));
    }

    #[test]
    fn fail_closed_pptm_corrupt_zip_unknown_binary_and_no_dirty_export_on_disk() {
        let pptm = build_pptx_package("Macro Deck", None, None, None, true);
        let pptm_report = scan_outbound_bytes("deck.pptm", &pptm, &OutboundGateOptions::default());
        assert!(pptm_report.coverage_incomplete);
        assert!(!pptm_report.passed);
        assert!(pptm_report
            .findings
            .iter()
            .any(|f| f.category == LeakCategory::UnsupportedOrUnverifiedFormat));

        let tmp = TempDir::new("p7_1_fail_closed");
        let pptm_in = tmp.write("deck.pptm", &pptm);
        let pptm_out_dir = tmp.path().join("out_pptm");
        let pptm_out = pptm_out_dir.join("clean.pptm");
        assert!(
            export_sanitized_ooxml_file(&pptm_in, &pptm_out, &OoxmlSanitizeOptions::default())
                .is_err()
        );
        assert!(!pptm_out.exists());
        assert!(dir_is_empty_or_missing(&pptm_out_dir));

        let corrupt = b"PK\x03\x04corrupted";
        let corrupt_report =
            scan_outbound_bytes("corrupt.pptx", corrupt, &OutboundGateOptions::default());
        assert!(corrupt_report.coverage_incomplete);
        assert!(!corrupt_report.passed);

        let corrupt_in = tmp.write("corrupt.pptx", corrupt);
        let corrupt_out_dir = tmp.path().join("out_corrupt");
        let corrupt_out = corrupt_out_dir.join("clean.pptx");
        assert!(export_sanitized_ooxml_file(
            &corrupt_in,
            &corrupt_out,
            &OoxmlSanitizeOptions::default()
        )
        .is_err());
        assert!(!corrupt_out.exists());
        assert!(dir_is_empty_or_missing(&corrupt_out_dir));

        let unknown_cases: [(&str, &[u8]); 2] = [
            ("photo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"),
            ("blob.bin", b"hello\x00world"),
        ];
        for (name, data) in unknown_cases {
            let report = scan_outbound_bytes(name, data, &OutboundGateOptions::default());
            assert!(report.coverage_incomplete, "{name}");
            assert!(!report.passed, "{name}");
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.category == LeakCategory::UnsupportedOrUnverifiedFormat),
                "{name}"
            );
        }

        let leaky = build_pptx_package(
            &format!(
                "Slide secret {}",
                concat!("sk", "_live_", "VisibleSlideCanary0123456789")
            ),
            None,
            None,
            None,
            false,
        );
        let leaky_in = tmp.write("leaky.pptx", &leaky);
        let leaky_out_dir = tmp.path().join("out_leaky");
        let leaky_out = leaky_out_dir.join("clean.pptx");
        assert!(export_sanitized_ooxml_file(
            &leaky_in,
            &leaky_out,
            &OoxmlSanitizeOptions::default()
        )
        .is_err());
        assert!(!leaky_out.exists());
        assert!(dir_is_empty_or_missing(&leaky_out_dir));
    }

    #[test]
    fn disallowed_allowed_categories_rejected_with_zero_disk_writes() {
        let secret = concat!("sk", "_live_", "B4BypassCanary0123456789");
        let notes = format!("Speaker notes with {secret} and /home/synthetic/private/config.toml");
        let pptx = build_pptx_package(
            "Visible quarterly body",
            Some(notes.as_str()),
            None,
            None,
            false,
        );
        let tmp = TempDir::new("p7_1_disallowed_allowed_categories");
        let in_path = tmp.write("dirty.pptx", &pptx);

        let cases = [
            ("private_key_pem", LeakCategory::PrivateKeyPem),
            ("api_secret_or_token", LeakCategory::ApiSecretOrToken),
            ("chinese_national_id", LeakCategory::ChineseNationalId),
            ("bank_card_luhn", LeakCategory::BankCardLuhn),
            ("sensitive_pii", LeakCategory::SensitivePii),
            ("phone_number", LeakCategory::PhoneNumber),
            ("local_machine_path", LeakCategory::LocalMachinePath),
            (
                "xlsx_formula_overwritten",
                LeakCategory::XlsxFormulaOverwritten,
            ),
            (
                "uncovered_archive_budget",
                LeakCategory::UncoveredArchiveBudget,
            ),
            (
                "unsupported_or_unverified_format",
                LeakCategory::UnsupportedOrUnverifiedFormat,
            ),
        ];
        for (label, cat) in cases {
            let opts = OoxmlSanitizeOptions {
                hidden_content_policy: HiddenContentOutboundPolicy::AllowWithExplicitConfirmation {
                    confirmed_high_risk: true,
                    reason: "attempted non-hidden bypass".to_string(),
                    allowed_categories: vec![cat],
                },
                ..Default::default()
            };

            let plain_dir = tmp.path().join(format!("out_plain_{label}"));
            let plain_out = plain_dir.join("clean.pptx");
            let plain_err = match export_sanitized_ooxml_file(&in_path, &plain_out, &opts) {
                Ok(_) => panic!("non-hidden allowed category must not bypass policy ({label})"),
                Err(err) => err,
            };
            let plain_msg = plain_err.to_string();
            assert!(
                plain_msg.to_ascii_lowercase().contains("cannot exempt"),
                "{label}: expected B-4 category-domain hard denial containing `cannot exempt`, got `{plain_msg}`"
            );
            assert!(!plain_out.exists(), "{label}");
            assert!(dir_is_empty_or_missing(&plain_dir), "{label}");

            let guarded_dir = tmp.path().join(format!("out_guarded_{label}"));
            let guarded_out = guarded_dir.join("clean_guarded.pptx");
            let guarded_err = match export_sanitized_ooxml_file_guarded(
                &in_path,
                &guarded_out,
                &opts,
                &LiveFileGuardOptions::default(),
            ) {
                Ok(_) => {
                    panic!("guarded export must reject non-hidden allowed category ({label})")
                }
                Err(err) => err,
            };
            let guarded_msg = guarded_err.to_string();
            assert!(
                guarded_msg.to_ascii_lowercase().contains("cannot exempt"),
                "{label}: guarded export expected B-4 category-domain hard denial containing `cannot exempt`, got `{guarded_msg}`"
            );
            assert!(!guarded_out.exists(), "{label}");
            assert!(dir_is_empty_or_missing(&guarded_dir), "{label}");
        }
    }

    #[test]
    fn allowed_hidden_content_categories_permitted_with_explicit_confirmation() {
        fn pptx_with_speaker_notes() -> Vec<u8> {
            super::zip_bytes_deflated(&[
                (
                    "[Content_Types].xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/><Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/><Override PartName="/ppt/notesSlides/notesSlide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/></Types>"##,
                ),
                (
                    "_rels/.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"##,
                ),
                (
                    "ppt/presentation.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId2"/></p:sldIdLst></p:presentation>"##,
                ),
                (
                    "ppt/_rels/presentation.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships>"##,
                ),
                (
                    "ppt/slides/slide1.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US"/><a:t>Visible audit slide body</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"##,
                ),
                (
                    "ppt/slides/_rels/slide1.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/></Relationships>"##,
                ),
                (
                    "ppt/notesSlides/notesSlide1.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US"/><a:t>Approved audit speaker note</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>"##,
                ),
                (
                    "ppt/notesSlides/_rels/notesSlide1.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="../slides/slide1.xml"/></Relationships>"##,
                ),
            ])
        }

        fn pptx_with_comment() -> Vec<u8> {
            super::zip_bytes_deflated(&[
                (
                    "[Content_Types].xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/><Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/><Override PartName="/ppt/comments/comment1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.comments+xml"/><Override PartName="/ppt/commentAuthors.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.commentAuthors+xml"/></Types>"##,
                ),
                (
                    "_rels/.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"##,
                ),
                (
                    "ppt/presentation.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId2"/></p:sldIdLst></p:presentation>"##,
                ),
                (
                    "ppt/_rels/presentation.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/commentAuthors" Target="commentAuthors.xml"/></Relationships>"##,
                ),
                (
                    "ppt/slides/slide1.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US"/><a:t>Visible audit comment slide body</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"##,
                ),
                (
                    "ppt/slides/_rels/slide1.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments/comment1.xml"/></Relationships>"##,
                ),
                (
                    "ppt/comments/comment1.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:cmLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cm authorId="0" dt="2024-01-01T00:00:00.000Z" idx="1"><p:pos x="10" y="10"/><p:text>Approved audit comment</p:text></p:cm></p:cmLst>"##,
                ),
                (
                    "ppt/commentAuthors.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:cmAuthorLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cmAuthor id="0" name="AuditTeam" initials="AT" lastIdx="1" clrIdx="0"/></p:cmAuthorLst>"##,
                ),
            ])
        }

        fn docx_with_comment() -> Vec<u8> {
            super::zip_bytes_deflated(&[
                (
                    "[Content_Types].xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/></Types>"##,
                ),
                (
                    "_rels/.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"##,
                ),
                (
                    "word/document.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body><w:p><w:r><w:t>Visible audit document body</w:t></w:r><w:commentRangeStart w:id="0"/><w:r><w:t>commented audit text</w:t></w:r><w:commentRangeEnd w:id="0"/><w:r><w:commentReference w:id="0"/></w:r></w:p></w:body></w:document>"##,
                ),
                (
                    "word/_rels/document.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/></Relationships>"##,
                ),
                (
                    "word/comments.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="0" w:author="AuditTeam" w:date="2024-01-01T00:00:00Z" w:initials="AT"><w:p><w:r><w:t>Approved audit DOCX comment</w:t></w:r></w:p></w:comment></w:comments>"##,
                ),
            ])
        }

        fn docx_with_tracked_revision() -> Vec<u8> {
            super::zip_bytes_deflated(&[
                (
                    "[Content_Types].xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"##,
                ),
                (
                    "_rels/.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"##,
                ),
                (
                    "word/document.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body><w:p><w:r><w:t>Visible tracked revision body</w:t></w:r><w:ins w:id="1" w:author="AuditTeam" w:date="2024-01-01T00:00:00Z"><w:r><w:t>inserted audit text</w:t></w:r></w:ins><w:del w:id="2" w:author="AuditTeam" w:date="2024-01-01T00:00:00Z"><w:r><w:delText>deleted audit text</w:delText></w:r></w:del></w:p></w:body></w:document>"##,
                ),
            ])
        }

        fn xlsx_with_hidden_sheet() -> Vec<u8> {
            super::zip_bytes_deflated(&[
                (
                    "[Content_Types].xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"##,
                ),
                (
                    "_rels/.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"##,
                ),
                (
                    "xl/workbook.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Visible" sheetId="1" r:id="rId1"/><sheet name="HiddenAudit" sheetId="2" state="hidden" r:id="rId2"/></sheets></workbook>"##,
                ),
                (
                    "xl/_rels/workbook.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/></Relationships>"##,
                ),
                (
                    "xl/worksheets/sheet1.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Visible audit workbook body</t></is></c></row></sheetData></worksheet>"##,
                ),
                (
                    "xl/worksheets/sheet2.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Approved hidden sheet audit data</t></is></c></row></sheetData></worksheet>"##,
                ),
            ])
        }

        fn xlsx_with_comment() -> Vec<u8> {
            super::zip_bytes_deflated(&[
                (
                    "[Content_Types].xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/comments1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/></Types>"##,
                ),
                (
                    "_rels/.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"##,
                ),
                (
                    "xl/workbook.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Visible" sheetId="1" r:id="rId1"/></sheets></workbook>"##,
                ),
                (
                    "xl/_rels/workbook.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"##,
                ),
                (
                    "xl/worksheets/sheet1.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Visible comment workbook body</t></is></c></row></sheetData></worksheet>"##,
                ),
                (
                    "xl/worksheets/_rels/sheet1.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="../comments1.xml"/></Relationships>"##,
                ),
                (
                    "xl/comments1.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><authors><author>AuditTeam</author></authors><commentList><comment ref="A1" authorId="0"><text><t>Approved audit XLSX comment</t></text></comment></commentList></comments>"##,
                ),
            ])
        }

        fn xlsx_with_external_workbook_ref() -> Vec<u8> {
            super::zip_bytes_deflated(&[
                (
                    "[Content_Types].xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/externalLinks/externalLink1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.externalLink+xml"/></Types>"##,
                ),
                (
                    "_rels/.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"##,
                ),
                (
                    "xl/workbook.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Visible" sheetId="1" r:id="rId1"/></sheets><externalReferences><externalReference r:id="rId2"/></externalReferences></workbook>"##,
                ),
                (
                    "xl/_rels/workbook.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" Target="externalLinks/externalLink1.xml"/></Relationships>"##,
                ),
                (
                    "xl/worksheets/sheet1.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Visible external reference body</t></is></c></row></sheetData></worksheet>"##,
                ),
                (
                    "xl/externalLinks/externalLink1.xml",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><externalBook r:id="rId1"><sheetNames><sheetName val="Budget"/></sheetNames><sheetDataSet><sheetData sheetId="0" refreshError="0"><row r="1"><cell r="A1" t="str"><v>100</v></cell></row></sheetData></sheetDataSet></externalBook></externalLink>"##,
                ),
                (
                    "xl/externalLinks/_rels/externalLink1.xml.rels",
                    br##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLinkPath" Target="https://example.invalid/budget.xlsx" TargetMode="External"/></Relationships>"##,
                ),
            ])
        }

        fn run_case<F>(label: &str, ext: &str, bytes: &[u8], cat: LeakCategory, configure: F)
        where
            F: FnOnce(&mut OoxmlSanitizeOptions),
        {
            let dir_name = format!("p7_1_allowed_{label}");
            let dir = TempDir::new(&dir_name);
            let in_path = dir.write(&format!("input.{ext}"), bytes);
            let out_path = dir.path().join(format!("clean.{ext}"));
            let mut opts = OoxmlSanitizeOptions::default();
            configure(&mut opts);
            opts.hidden_content_policy =
                HiddenContentOutboundPolicy::AllowWithExplicitConfirmation {
                    confirmed_high_risk: true,
                    reason: "approved audit".to_string(),
                    allowed_categories: vec![cat],
                };

            let receipt = export_sanitized_ooxml_file(&in_path, &out_path, &opts)
                .unwrap_or_else(|err| panic!("allowed category {label} should export: {err}"));
            assert!(
                receipt.hidden_content_override_active,
                "{label}: expected hidden_content_override_active receipt"
            );
            assert!(
                !receipt.is_clean_export(),
                "{label}: retained hidden content must not report clean export"
            );
            assert!(out_path.exists(), "{label}: sanitized output must exist");
        }

        run_case(
            "pptx_speaker_notes",
            "pptx",
            &pptx_with_speaker_notes(),
            LeakCategory::PptxSpeakerNotes,
            |opts| opts.strip_speaker_notes = false,
        );
        run_case(
            "pptx_uncleaned_comment",
            "pptx",
            &pptx_with_comment(),
            LeakCategory::PptxUncleanedComment,
            |opts| opts.strip_comments = false,
        );
        run_case(
            "docx_uncleaned_comment",
            "docx",
            &docx_with_comment(),
            LeakCategory::DocxUncleanedComment,
            |opts| opts.strip_comments = false,
        );
        run_case(
            "docx_tracked_revision",
            "docx",
            &docx_with_tracked_revision(),
            LeakCategory::DocxTrackedRevision,
            |opts| opts.accept_tracked_revisions = false,
        );
        run_case(
            "xlsx_hidden_sheet",
            "xlsx",
            &xlsx_with_hidden_sheet(),
            LeakCategory::XlsxHiddenSheet,
            |opts| opts.strip_hidden_sheets = false,
        );
        run_case(
            "xlsx_uncleaned_comment",
            "xlsx",
            &xlsx_with_comment(),
            LeakCategory::XlsxUncleanedComment,
            |opts| opts.strip_comments = false,
        );
        run_case(
            "xlsx_external_workbook_ref",
            "xlsx",
            &xlsx_with_external_workbook_ref(),
            LeakCategory::XlsxExternalWorkbookRef,
            |opts| opts.strip_external_links = false,
        );
    }

    #[test]
    fn hybrid_text_and_image_pdf_missing_ocr_model_fails_closed() {
        let rgb = vec![128u8; 8 * 8 * 3];
        let pdf = build_hybrid_text_and_image_pdf("Visible hybrid text", &rgb, 8, 8);
        let empty_dir = TempDir::new("hybrid-ocr-missing");
        let missing_opts = OutboundGateOptions {
            ocr_model_dir: Some(empty_dir.path().to_path_buf()),
            ..OutboundGateOptions::default()
        };
        let report = scan_outbound_bytes("hybrid.pdf", &pdf, &missing_opts);
        assert!(
            report.coverage_incomplete,
            "hybrid PDF with missing OCR model must report incomplete coverage"
        );
        assert!(!report.passed);
        assert!(!report.findings.is_empty());
    }

    #[test]
    fn hybrid_text_and_decorative_image_pdf_remains_decodable_with_ocr_models() {
        fn has_any_file(dir: &std::path::Path) -> bool {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return false;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if has_any_file(&path) {
                        return true;
                    }
                } else if path.is_file() {
                    return true;
                }
            }
            false
        }

        let model_dir = std::env::var_os("DIFFSPAN_OCR_MODEL_DIR")
            .map(std::path::PathBuf::from)
            .filter(|path| path.is_dir() && has_any_file(path))
            .or_else(|| {
                let path = std::path::PathBuf::from("../../../../scratch/p1b-ocr-models");
                (path.is_dir() && has_any_file(&path)).then_some(path)
            })
            .or_else(|| {
                let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../../../scratch/p1b-ocr-models");
                (path.is_dir() && has_any_file(&path)).then_some(path)
            });
        let Some(model_dir) = model_dir else {
            return;
        };

        let white = vec![255u8; 64 * 64 * 3];
        let pdf = build_hybrid_text_and_image_pdf("Quarterly decorative summary", &white, 64, 64);
        let opts = OutboundGateOptions {
            ocr_model_dir: Some(model_dir),
            ..OutboundGateOptions::default()
        };
        let report = scan_outbound_bytes("hybrid_decor.pdf", &pdf, &opts);
        assert!(
            !report.coverage_incomplete,
            "hybrid text plus decorative image must not be marked undecodable/coverage_incomplete: {:?}",
            report
        );
        assert!(
            report.passed,
            "hybrid text plus decorative image PDF should pass: {:?}",
            report
        );
    }

    #[test]
    fn empty_and_clean_pptx_boundary_cases_and_recursive_export_refused() {
        let clean_pptx = build_pptx_package("Clean Quarterly Update", None, None, None, false);
        let clean_report =
            scan_outbound_bytes("clean.pptx", &clean_pptx, &OutboundGateOptions::default());
        assert!(clean_report.passed);
        assert!(!clean_report.coverage_incomplete);
        assert!(clean_report.findings.is_empty());

        let empty_txt = scan_outbound_bytes("empty.txt", b"", &OutboundGateOptions::default());
        assert!(empty_txt.passed);

        for name in ["empty.pptx", "empty.pdf", "empty.bin"] {
            let report = scan_outbound_bytes(name, b"", &OutboundGateOptions::default());
            assert!(report.coverage_incomplete, "{name}");
            assert!(!report.passed, "{name}");
        }

        let tmp = TempDir::new("p7_1_recursive");
        let nested_dir = tmp.path().join("_clean_export");
        std::fs::create_dir_all(&nested_dir).expect("create nested dir");
        let recursive_in = nested_dir.join("deck.pptx");
        std::fs::write(&recursive_in, &clean_pptx).expect("write nested pptx");

        let out_dir = tmp.path().join("out_recursive");
        let out_file = out_dir.join("clean_recursive.pptx");
        assert!(export_sanitized_ooxml_file(
            &recursive_in,
            &out_file,
            &OoxmlSanitizeOptions::default()
        )
        .is_err());
        assert!(!out_file.exists());
        assert!(dir_is_empty_or_missing(&out_dir));
    }
}
