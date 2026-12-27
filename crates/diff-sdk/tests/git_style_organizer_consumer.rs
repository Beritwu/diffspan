//! Consumer coverage for the Git-style workspace organizer facade.
//!
//! Isolation note: these tests exercise `diff_sdk::git_style_organizer` only on
//! real temporary workspaces; host wiring and integration are reported in the
//! handoff, not claimed here.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::git_style_organizer::{
    organize_workspace, undo_organize, AssociationEdgeKind, CodeRepoMarker, ExemptReason,
    OrganizerOptions, OrganizerSnapshotInput,
};
use diff_sdk::proof_bundle::{MaskingPolicy, REDACTION_PLACEHOLDER};
use diff_sdk::ContentRevision;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[cfg(feature = "directory")]
use diff_sdk::workspace_lifecycle::{MountState, WorkspaceRegistry};

/// Self-cleaning temporary directory on the real filesystem.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "diffspan-organizer-{tag}-{}-{stamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&path).expect("create temp test directory");
        Self(path)
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fixture parent dir");
    }
    fs::write(&path, bytes).unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
}

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::<u8>::new()));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for (name, body) in entries {
        writer.start_file(*name, options).expect("start zip entry");
        writer.write_all(body).expect("write zip entry");
    }
    writer.finish().expect("finish zip").get_ref().clone()
}

fn docx_bytes(modified: &str, paragraphs: &[&str]) -> Vec<u8> {
    let core = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dcterms="http://purl.org/dc/terms/"><dcterms:modified>{modified}</dcterms:modified></cp:coreProperties>"#
    );
    let body: String = paragraphs
        .iter()
        .map(|paragraph| format!("<w:p><w:r><w:t>{paragraph}</w:t></w:r></w:p>"))
        .collect();
    let document = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{body}</w:body></w:document>"#
    );
    zip_bytes(&[
        ("docProps/core.xml", core.as_bytes()),
        ("word/document.xml", document.as_bytes()),
    ])
}

fn xlsx_bytes(sheet1: &str, external_link: bool) -> Vec<u8> {
    const WORKBOOK: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    const WORKBOOK_EXT: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets><externalReferences><externalReference r:id="rId2"/></externalReferences></workbook>"#;
    const RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    const RELS_EXT: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" Target="externalLinks/externalLink1.xml"/></Relationships>"#;
    const EXTERNAL_LINK: &str = r#"<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><externalBook r:id="rId1"><sheetNames><sheetName val="Sheet1"/></sheetNames></externalBook></externalLink>"#;
    const EXTERNAL_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLinkPath" Target="Rates.xlsx" TargetMode="External"/></Relationships>"#;
    let (workbook, rels) = if external_link {
        (WORKBOOK_EXT, RELS_EXT)
    } else {
        (WORKBOOK, RELS)
    };
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
    ];
    if external_link {
        entries.extend([
            (
                "xl/externalLinks/externalLink1.xml",
                EXTERNAL_LINK.as_bytes(),
            ),
            (
                "xl/externalLinks/_rels/externalLink1.xml.rels",
                EXTERNAL_RELS.as_bytes(),
            ),
        ]);
    }
    zip_bytes(&entries)
}

fn xlsx_versioned(sheet1: &str, external_target: Option<&str>, modified: Option<&str>) -> Vec<u8> {
    const WORKBOOK: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    const WORKBOOK_EXT: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets><externalReferences><externalReference r:id="rId2"/></externalReferences></workbook>"#;
    const RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    const RELS_EXT: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" Target="externalLinks/externalLink1.xml"/></Relationships>"#;
    const EXTERNAL_LINK: &str = r#"<externalLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><externalBook r:id="rId1"><sheetNames><sheetName val="Sheet1"/></sheetNames></externalBook></externalLink>"#;
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (
            "xl/workbook.xml".to_string(),
            if external_target.is_some() {
                WORKBOOK_EXT.as_bytes().to_vec()
            } else {
                WORKBOOK.as_bytes().to_vec()
            },
        ),
        (
            "xl/_rels/workbook.xml.rels".to_string(),
            if external_target.is_some() {
                RELS_EXT.as_bytes().to_vec()
            } else {
                RELS.as_bytes().to_vec()
            },
        ),
        (
            "xl/worksheets/sheet1.xml".to_string(),
            sheet1.as_bytes().to_vec(),
        ),
    ];
    if let Some(target) = external_target {
        entries.push((
            "xl/externalLinks/externalLink1.xml".to_string(),
            EXTERNAL_LINK.as_bytes().to_vec(),
        ));
        let external_rels = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLinkPath" Target="{target}" TargetMode="External"/></Relationships>"#
        );
        entries.push((
            "xl/externalLinks/_rels/externalLink1.xml.rels".to_string(),
            external_rels.into_bytes(),
        ));
    }
    if let Some(modified) = modified {
        let core = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dcterms="http://purl.org/dc/terms/"><dcterms:modified>{modified}</dcterms:modified></cp:coreProperties>"#
        );
        entries.push(("docProps/core.xml".to_string(), core.into_bytes()));
    }
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    zip_bytes(&refs)
}

#[cfg(feature = "directory")]
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = if crc & 1 != 0 { 0xEDB8_8320 } else { 0 };
            crc = (crc >> 1) ^ mask;
        }
    }
    !crc
}

#[cfg(feature = "directory")]
fn adler32(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in bytes {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

#[cfg(feature = "directory")]
fn push_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(kind);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

/// Minimal 16x16 uncompressed RGB PNG with a smooth non-flat gradient.
#[cfg(feature = "directory")]
fn png_16x16(delta_pixel: u8) -> Vec<u8> {
    const SIZE: u8 = 16;
    let delta = i32::from(delta_pixel);
    let mut raw = Vec::with_capacity(usize::from(SIZE) * (1 + usize::from(SIZE) * 3));
    for y in 0..SIZE {
        raw.push(0); // filter type 0 (None)
        for x in 0..SIZE {
            let (xf, yf) = (i32::from(x), i32::from(y));
            let r = 64 + (xf - 8).pow(2) * 2 + yf * 2 + delta;
            let g = 64 + (yf - 8).pow(2) * 2 + xf * 2 + delta;
            let b = 64 + (xf + yf - 15).pow(2) / 2 + delta;
            raw.extend_from_slice(&[r as u8, g as u8, b as u8]);
        }
    }
    let len = raw.len() as u16;
    let mut zlib = vec![0x78, 0x01, 0x01];
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&(!len).to_le_bytes());
    zlib.extend_from_slice(&raw);
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&16u32.to_be_bytes());
    ihdr.extend_from_slice(&16u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB, no interlace
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    push_png_chunk(&mut out, b"IDAT", &zlib);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

#[test]
fn tempdir_organize_multi_draft_office_contract_edges_and_atomic_undo() {
    let temp = TempDir::new("multi-draft");
    let root = temp.join("workspace");
    fs::create_dir_all(&root).expect("create workspace");
    let (a, b, c) = (
        "This agreement governs the pricing appendix and the contract schedule for all parties.",
        "Section four defines payment milestones and delivery acceptance criteria.",
        "Section six covers confidentiality obligations and governing law for the engagement.",
    );
    let shared_ref = "Reference CON-2026-8841 and 《Pricing Appendix》 for pricing schedules.";
    let contract_v1 = docx_bytes(
        "2026-01-10T10:00:00Z",
        &[
            a,
            b,
            c,
            shared_ref,
            "Arbitration carve-out 9B preserved only in v1. CANARY_SECRET must never leak.",
        ],
    );
    let contract_v2 = docx_bytes("2026-01-12T10:00:00Z", &[a, b, c, shared_ref]);
    let pricing_appendix =
        format!("{a}\n{b}\n{c}\nReference CON-2026-8841 and 《Contract》 for pricing schedules.\n")
            .into_bytes();
    let budget_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="B1"/><sheetData><row r="1"><c r="B1"><f>[Rates.xlsx]Sheet1!A1</f><v>10</v></c></row></sheetData></worksheet>"#;
    let rates_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><dimension ref="A1"/><sheetData><row r="1"><c r="A1"><v>10</v></c></row></sheetData></worksheet>"#;
    let budget = xlsx_bytes(budget_sheet, true);
    let rates = xlsx_bytes(rates_sheet, false);
    let terms_v1 = b"Line 1 base\nLine 2 base\nLine 3 base\n".to_vec();
    let terms_v2_alice = b"Line 1 alice\nLine 2 base\nLine 3 base\n".to_vec();
    let terms_v2_bob = b"Line 1 base\nLine 2 base\nLine 3 bob\n".to_vec();
    let originals: [(&str, &Vec<u8>); 8] = [
        ("Contract_v1.docx", &contract_v1),
        ("Contract_v2.docx", &contract_v2),
        ("Pricing_Appendix.md", &pricing_appendix),
        ("Budget.xlsx", &budget),
        ("Rates.xlsx", &rates),
        ("Terms_v1.txt", &terms_v1),
        ("Terms_v2_alice.txt", &terms_v2_alice),
        ("Terms_v2_bob.txt", &terms_v2_bob),
    ];
    for &(rel, bytes) in &originals {
        write_file(&root, rel, bytes);
    }

    #[cfg(feature = "directory")]
    {
        let (leaf, nested): (&[u8], &[u8]) = (b"duplicate tree leaf\n", b"duplicate nested leaf\n");
        for (rel, bytes) in [
            ("dup_one/a.txt", leaf),
            ("dup_two/a.txt", leaf),
            ("dup_one/nested/b.txt", nested),
            ("dup_two/nested/b.txt", nested),
        ] {
            write_file(&root, rel, bytes);
        }
        write_file(&root, "media/img_a.png", &png_16x16(0));
        write_file(&root, "media/img_b.png", &png_16x16(3));
    }

    let options = OrganizerOptions {
        apply_changes: true,
        minhash_jaccard_per_mille: 250,
        masking_policy: Some(MaskingPolicy {
            sensitive_markers: vec!["CANARY_SECRET".to_string()],
            authorized_ref_token: String::new(),
        }),
        ..OrganizerOptions::default()
    };
    let report = organize_workspace(&root, &options).expect("organize workspace");
    assert!(report.applied);
    assert!(report.exempt_workspace.is_none());

    for kind in [
        AssociationEdgeKind::ExcelExternalLink,
        AssociationEdgeKind::TitleMention,
        AssociationEdgeKind::IdentifierRef,
        AssociationEdgeKind::MinHash128Cluster,
    ] {
        assert!(
            report.association_edges.iter().any(|e| e.kind == kind),
            "missing association edge kind {kind:?}"
        );
    }
    assert!(report.association_edges.iter().any(|e| {
        e.kind == AssociationEdgeKind::ExcelExternalLink
            && e.from_rel_path == "Budget.xlsx"
            && e.to_rel_path == "Rates.xlsx"
    }));
    assert!(report.association_edges.iter().any(|e| {
        e.kind == AssociationEdgeKind::TitleMention
            && e.to_rel_path == "Pricing_Appendix.md"
            && e.evidence.contains("Pricing Appendix")
    }));
    assert!(report.association_edges.iter().any(|e| {
        e.kind == AssociationEdgeKind::IdentifierRef && e.evidence.contains("CON-2026-8841")
    }));

    let contract = report
        .groups
        .iter()
        .find(|g| g.group_id == "contract")
        .expect("contract group");
    assert_eq!(contract.folded_dir_rel_path, "_历史版本_contract");
    assert_eq!(
        contract.history_doc_rel_path,
        "_历史版本_contract/_版本演进记录.md"
    );
    assert_eq!(contract.head_rel_path, "Contract_v2.docx");
    assert!(!root.join("Contract_v1.docx").exists());
    let folded = root
        .join(&contract.folded_dir_rel_path)
        .join("Contract_v1.docx");
    assert_eq!(
        fs::read(&folded).expect("read folded Contract_v1.docx"),
        contract_v1
    );

    let history = fs::read_to_string(root.join(&contract.history_doc_rel_path));
    let history = history.expect("read Contract history document");
    assert!(history.contains("Arbitration carve-out 9B"));
    assert!(history.contains("jump_to_unique"));
    assert!(history.contains(REDACTION_PLACEHOLDER));
    assert!(!history.contains("CANARY_SECRET"));
    assert!(contract
        .unique_clause_warnings
        .iter()
        .any(|w| w.contains("Arbitration carve-out 9B")));
    assert!(contract
        .unique_clause_warnings
        .iter()
        .all(|w| !w.contains("CANARY_SECRET")));

    let terms = report
        .groups
        .iter()
        .find(|g| g.group_id == "terms")
        .expect("terms group");
    assert!(terms.parallel_branches_detected);
    assert_eq!(terms.folded_dir_rel_path, "_历史版本_terms");
    assert_eq!(terms.head_rel_path, "Terms_v2_bob.txt");
    assert!(!root.join("Terms_v1.txt").exists());
    assert!(!root.join("Terms_v2_alice.txt").exists());
    assert!(root.join("_历史版本_terms/Terms_v1.txt").is_file());
    assert!(root.join("_历史版本_terms/Terms_v2_alice.txt").is_file());
    assert!(root.join("Terms_v2_bob.txt").is_file());

    let index_path = root.join("_目录索引.md");
    assert!(index_path.is_file());
    let index_bytes = fs::read(&index_path).expect("read root index");
    assert!(index_bytes.len() < 4096);
    assert_eq!(report.index_byte_len, index_bytes.len());
    assert_eq!(report.generated_index_path.as_deref(), Some("_目录索引.md"));

    assert!(report.move_receipts.iter().any(|r| {
        r.from_rel_path == "Contract_v1.docx"
            && r.to_rel_path == "_历史版本_contract/Contract_v1.docx"
    }));
    assert!(report
        .move_receipts
        .iter()
        .any(|r| matches!(r.move_status.as_str(), "UniqueMove" | "unique_move")));

    #[cfg(feature = "directory")]
    {
        assert!(!report.duplicate_trees.is_empty());
        assert!(!report.visual_duplicate_clusters.is_empty());
        let cluster = &report.visual_duplicate_clusters[0];
        let members: Vec<&str> = std::iter::once(cluster.anchor_path.as_str())
            .chain(cluster.member_paths.iter().map(String::as_str))
            .collect();
        assert!(members.contains(&"media/img_a.png"));
        assert!(members.contains(&"media/img_b.png"));
    }

    assert!(report
        .undo_manifest
        .as_ref()
        .is_some_and(|m| !m.moves.is_empty()));
    let undo_path = root.join(report.undo_log_path.clone().expect("undo log path"));
    assert!(undo_path.is_file());
    let undo = undo_organize(&undo_path).expect("undo organize");
    assert!(undo.restored_files >= 3 && undo.verified_digests >= 3);
    assert!(undo.removed_generated_files >= 2 && undo.removed_dirs >= 2);

    for &(rel, expected) in &originals {
        let actual = fs::read(root.join(rel))
            .unwrap_or_else(|error| panic!("missing restored file {rel}: {error}"));
        assert_eq!(&actual, expected, "restored bytes differ for {rel}");
    }
    assert!(!root.join("_目录索引.md").exists());
    assert!(!root.join("_历史版本_contract").exists());
    assert!(!root.join("_历史版本_terms").exists());
    assert!(!root.join("_历史版本_contract/_版本演进记录.md").exists());
    assert!(!root.join("_历史版本_terms/_版本演进记录.md").exists());

    #[cfg(feature = "directory")]
    {
        let (leaf, nested): (&[u8], &[u8]) = (b"duplicate tree leaf\n", b"duplicate nested leaf\n");
        for (rel, bytes) in [
            ("dup_one/a.txt", leaf),
            ("dup_two/a.txt", leaf),
            ("dup_one/nested/b.txt", nested),
            ("dup_two/nested/b.txt", nested),
        ] {
            assert_eq!(fs::read(root.join(rel)).expect(rel), bytes);
        }
        assert_eq!(
            fs::read(root.join("media/img_a.png")).expect("img_a"),
            png_16x16(0)
        );
        assert_eq!(
            fs::read(root.join("media/img_b.png")).expect("img_b"),
            png_16x16(3)
        );
    }
}

fn assert_root_code_repo_exempt(root: &Path, marker: CodeRepoMarker) {
    write_file(root, "Draft_v1.txt", b"draft version one\n");
    write_file(root, "Draft_v2.txt", b"draft version two\n");
    let options = OrganizerOptions {
        apply_changes: true,
        ..OrganizerOptions::default()
    };
    let report = organize_workspace(root, &options).expect("organize code-repo workspace");
    let expected = ExemptReason::CodeRepository {
        marker,
        rel_path: ".".to_string(),
    };
    assert_eq!(report.exempt_workspace, Some(expected));
    assert!(!report.applied && report.groups.is_empty());
    assert_eq!(
        fs::read(root.join("Draft_v1.txt")).expect("Draft_v1.txt"),
        b"draft version one\n"
    );
    assert!(!root.join("_目录索引.md").exists());
}

#[test]
fn tempdir_code_repo_exemption_ai_cache_protection_and_cold_drive() {
    let temp = TempDir::new("exemptions");
    let cargo_root = temp.join("cargo_repo");
    write_file(
        &cargo_root,
        "Cargo.toml",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    assert_root_code_repo_exempt(&cargo_root, CodeRepoMarker::CargoToml);
    let git_root = temp.join("git_repo");
    write_file(&git_root, ".git/HEAD", b"ref: refs/heads/main\n");
    assert_root_code_repo_exempt(&git_root, CodeRepoMarker::Git);
    let node_root = temp.join("node_repo");
    write_file(
        &node_root,
        "package.json",
        b"{\"name\":\"demo\",\"version\":\"1.0.0\"}",
    );
    assert_root_code_repo_exempt(&node_root, CodeRepoMarker::PackageJson);

    let root = temp.join("cache_workspace");
    fs::create_dir_all(&root).expect("create protected workspace");
    let notes = b"ordinary workspace note\n".to_vec();
    let hf_bytes = b"hf weights fixture\n".to_vec();
    let ollama_bytes = b"ollama blob fixture\n".to_vec();
    let notes_revision = ContentRevision::of_bytes(&notes);
    write_file(&root, "Notes.txt", &notes);
    write_file(
        &root,
        ".cache/huggingface/hub/models--demo/weights.bin",
        &hf_bytes,
    );
    write_file(&root, ".ollama/models/blobs/sha256-deadbeef", &ollama_bytes);
    write_file(
        &root,
        "sub_pkg/Cargo.toml",
        b"[package]\nname = \"sub\"\nversion = \"0.1.0\"\n",
    );
    write_file(&root, "sub_pkg/src/main.rs", b"fn main() {}\n");
    write_file(&root, "sub_pkg/target/debug/demo.rlib", &[b'r'; 64]);
    write_file(&root, "Draft_v1.txt", b"draft version one\n");
    write_file(&root, "Draft_v2.txt", b"draft version two\n");

    let cold_target = root.join("missing-cold-drive");
    #[cfg(feature = "directory")]
    let (reg_path, project_id) = {
        let old_dir = temp.join("prior_location");
        fs::create_dir_all(&old_dir).unwrap();
        let reg_path = temp.join("registry.json");
        let mut registry = WorkspaceRegistry::default();
        let project_id = registry.register_project("ws", &old_dir).expect("register");
        registry.save_atomic(&reg_path).expect("save registry");
        (reg_path, project_id)
    };
    #[cfg(feature = "directory")]
    let options = OrganizerOptions {
        apply_changes: true,
        cold_drive_targets: vec![cold_target.clone()],
        project_registry_file: Some(reg_path.clone()),
        project_id: Some(project_id.clone()),
        ..OrganizerOptions::default()
    };
    #[cfg(not(feature = "directory"))]
    let options = OrganizerOptions {
        apply_changes: true,
        cold_drive_targets: vec![cold_target.clone()],
        ..OrganizerOptions::default()
    };
    let report = organize_workspace(&root, &options).expect("organize protected workspace");
    assert!(report.exempt_workspace.is_none());
    assert!(report.exempted_subtrees.iter().any(|reason| matches!(
        reason,
        ExemptReason::AiModelCache { provider, rel_path }
            if provider == "huggingface" && rel_path == ".cache/huggingface/hub"
    )));
    assert!(report.exempted_subtrees.iter().any(|reason| matches!(
        reason,
        ExemptReason::AiModelCache { provider, rel_path }
            if provider == "ollama" && rel_path == ".ollama/models/blobs"
    )));
    assert!(report.exempted_subtrees.iter().any(|reason| matches!(
        reason,
        ExemptReason::CodeRepository { marker: CodeRepoMarker::CargoToml, rel_path }
            if rel_path == "sub_pkg"
    )));
    let hf_path = root.join(".cache/huggingface/hub/models--demo/weights.bin");
    assert_eq!(
        fs::read(hf_path).expect("cache weights untouched"),
        hf_bytes
    );
    let ollama_path = root.join(".ollama/models/blobs/sha256-deadbeef");
    assert_eq!(
        fs::read(ollama_path).expect("ollama blob untouched"),
        ollama_bytes
    );
    assert!(root.join("sub_pkg/src/main.rs").is_file());
    assert!(report
        .kondo_caches
        .iter()
        .any(|k| !k.hard_protected && k.estimated_bytes >= 64));
    assert!(report
        .kondo_caches
        .iter()
        .any(|k| k.hard_protected && k.project_type == "huggingface"));
    assert!(report
        .kondo_caches
        .iter()
        .any(|k| k.hard_protected && k.project_type == "ollama"));

    #[cfg(feature = "directory")]
    {
        assert!(!report.move_receipts.is_empty());
        assert!(report.move_receipts.iter().all(|r| r.registry_rebound));
        let registry = WorkspaceRegistry::load_or_default(&reg_path).expect("reload registry");
        let project = registry.project(&project_id).expect("registered project");
        assert_eq!(project.mount_state, MountState::Online);
        assert_eq!(project.root_path, fs::canonicalize(&root).unwrap());
    }

    assert_eq!(report.cold_drive_checks.len(), 1);
    let check = &report.cold_drive_checks[0];
    assert!(check.target_path.contains("missing-cold-drive"));
    assert!(!check.reachable);
    assert!(check.detached);
    assert!(check.safe_stub_only);
    assert!(report.waterfall_history_insufficient);

    let previous = OrganizerSnapshotInput {
        day_index: 0,
        file_digests: vec![("Notes.txt".to_string(), notes.len() as u64, notes_revision)],
    };
    let snapshot_options = OrganizerOptions {
        apply_changes: false,
        previous_snapshot: Some(previous),
        ..OrganizerOptions::default()
    };
    let report_with_history =
        organize_workspace(&root, &snapshot_options).expect("organize with prior snapshot");
    assert!(!report_with_history.waterfall_history_insufficient);
}

#[test]
fn git_repo_exemption_writes_masked_workspace_manual_and_not_root_index() {
    let temp = TempDir::new("git-manual");
    let root = temp.join("git_repo");
    write_file(&root, ".git/HEAD", b"ref: refs/heads/main\n");
    write_file(&root, "Draft_v1.txt", b"draft version one\n");
    write_file(&root, "Draft_v2.txt", b"draft version two\n");
    let options = OrganizerOptions {
        apply_changes: true,
        masking_policy: Some(MaskingPolicy {
            sensitive_markers: vec!["CANARY_SECRET".to_string()],
            authorized_ref_token: String::new(),
        }),
        ..OrganizerOptions::default()
    };
    let report = organize_workspace(&root, &options).expect("organize git repo");
    assert_eq!(
        report.exempt_workspace,
        Some(ExemptReason::CodeRepository {
            marker: CodeRepoMarker::Git,
            rel_path: ".".to_string(),
        })
    );
    assert!(!report.applied && report.groups.is_empty());
    assert!(report.move_receipts.is_empty());
    assert!(!root.join("_目录索引.md").exists());
    assert!(!root.join("_历史版本_draft").exists());
    assert_eq!(
        fs::read(root.join("Draft_v1.txt")).expect("Draft_v1.txt untouched"),
        b"draft version one\n"
    );
    assert_eq!(
        fs::read(root.join("Draft_v2.txt")).expect("Draft_v2.txt untouched"),
        b"draft version two\n"
    );

    let manual_path = root.join(".diffspan/WORKSPACE_MANUAL.md");
    assert!(
        manual_path.is_file(),
        "git repo must receive workspace manual"
    );
    assert_eq!(
        report.generated_index_path.as_deref(),
        Some(".diffspan/WORKSPACE_MANUAL.md")
    );
    let manual = fs::read_to_string(&manual_path).expect("read workspace manual");
    assert_eq!(report.index_byte_len, manual.len());
    assert!(manual.contains(".git"));
    assert!(manual.contains(".diffspan/WORKSPACE_MANUAL.md"));
    assert!(!manual.contains("CANARY_SECRET"));
}

#[test]
fn cross_sheet_excel_link_protects_linked_draft_from_directory_breaking_move() {
    let temp = TempDir::new("cross-sheet-protect");
    let root = temp.join("workspace");
    fs::create_dir_all(&root).expect("create workspace");
    let budget_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="B1"/><sheetData><row r="1"><c r="B1"><f>[Rates_v1.xlsx]Sheet1!A1</f><v>10</v></c></row></sheetData></worksheet>"#;
    let rates_v1_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><dimension ref="A1"/><sheetData><row r="1"><c r="A1"><v>11</v></c></row></sheetData></worksheet>"#;
    let rates_v2_sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><dimension ref="A1"/><sheetData><row r="1"><c r="A1"><v>22</v></c></row></sheetData></worksheet>"#;
    write_file(
        &root,
        "Budget.xlsx",
        &xlsx_versioned(
            budget_sheet,
            Some("Rates_v1.xlsx"),
            Some("2026-01-05T10:00:00Z"),
        ),
    );
    write_file(
        &root,
        "Rates_v1.xlsx",
        &xlsx_versioned(rates_v1_sheet, None, Some("2026-01-10T10:00:00Z")),
    );
    write_file(
        &root,
        "Rates_v2.xlsx",
        &xlsx_versioned(rates_v2_sheet, None, Some("2026-01-12T10:00:00Z")),
    );
    let options = OrganizerOptions {
        apply_changes: true,
        ..OrganizerOptions::default()
    };
    let report = organize_workspace(&root, &options).expect("organize workspace");
    assert!(report.association_edges.iter().any(|edge| {
        edge.kind == AssociationEdgeKind::ExcelExternalLink
            && edge.from_rel_path == "Budget.xlsx"
            && edge.to_rel_path == "Rates_v1.xlsx"
    }));

    let rates = report
        .groups
        .iter()
        .find(|group| group.group_id == "rates")
        .expect("rates group");
    assert_eq!(rates.head_rel_path, "Rates_v2.xlsx");
    assert!(
        root.join("Rates_v1.xlsx").is_file(),
        "linked draft target must remain co-located"
    );
    assert!(!root.join("_历史版本_rates/Rates_v1.xlsx").exists());
    assert!(report
        .move_receipts
        .iter()
        .all(|receipt| receipt.from_rel_path != "Rates_v1.xlsx"));
    assert!(
        rates.unique_clause_warnings.iter().any(|warning| {
            warning.contains("protected relative reference")
                && warning.contains("Budget.xlsx")
                && warning.contains("Rates_v1.xlsx")
                && warning.contains("xlsx external link")
        }),
        "expected protection warning, got {:?}",
        rates.unique_clause_warnings
    );
    assert!(root.join("Rates_v2.xlsx").is_file());
}
