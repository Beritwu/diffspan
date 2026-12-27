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
use diff_sdk::leak_detectors::{
    validate_cn_resident_id_checksum, validate_luhn_digits, LeakCategory,
};
use diff_sdk::outbound_leak_gate::{
    export_sanitized_ooxml_file, sanitize_ooxml_bytes, scan_outbound_bytes, scan_outbound_path,
    OoxmlSanitizeOptions, OutboundGateOptions,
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
