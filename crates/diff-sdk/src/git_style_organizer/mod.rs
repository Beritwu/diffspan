//! Git-style workspace organizer facade.
//!
//! Orchestrates the deterministic organizer pipeline in four stages:
//! workspace validation and code-repository exemption, document extraction and
//! association-graph construction, version-group planning, and finally
//! dry-run planning or on-disk execution with undo support.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::path::Path;

/// Shared public and crate-internal models for the Git-style workspace organizer.
pub mod types;

mod extract_graph;
mod space_undo;
mod version_merge;

pub use types::*;

/// Organize a workspace using the Git-style draft-folding pipeline.
///
/// The workspace root must be an existing directory; otherwise an error string
/// is returned before any filesystem work begins. When the root itself carries
/// a code-repository marker (`.git`, `Cargo.toml`, `package.json`,
/// `pyproject.toml`, or a `*.sln` file), the workspace is exempted immediately
/// and an empty report is returned without scanning, moving, or rewriting
/// repository files. A `.git` repository applied with `opts.apply_changes`
/// receives a masked `.diffspan/WORKSPACE_MANUAL.md` instead of a root
/// `_目录索引.md`.
///
/// Otherwise documents are extracted with their association graph, multi-version
/// draft groups are planned with the masking policy in `opts`, and the plan is
/// either dry-run planned or applied according to `opts.apply_changes`.
pub fn organize_workspace(
    workspace_root: &Path,
    opts: &OrganizerOptions,
) -> Result<OrganizeReport, String> {
    if !workspace_root.is_dir() {
        return Err(format!(
            "workspace root is not a directory: {}",
            workspace_root.display()
        ));
    }
    if let Some(marker) = detect_code_repo_marker(workspace_root) {
        return code_repo_exempt_report(workspace_root, marker, opts);
    }
    let extracted = extract_graph::collect_workspace_and_graph(workspace_root, opts);
    let plans = version_merge::plan_version_groups(
        &extracted.docs,
        &extracted.edges,
        opts.masking_policy.as_ref(),
    );
    space_undo::execute_or_plan_organization(workspace_root, extracted, &plans, opts)
}

/// Discover multi-version document families and association edges in strictly
/// read-only mode, including inside code repositories.
///
/// Unlike [`organize_workspace`], this entry point never mutates the filesystem
/// (`opts.apply_changes` is forced to `false`), never writes
/// `.diffspan/WORKSPACE_MANUAL.md` or `_目录索引.md`, and still runs document
/// extraction and version-group planning when `.git`, `Cargo.toml`,
/// `package.json`, `pyproject.toml`, or `*.sln` markers are present at the root
/// or in subdirectories. Heavy code/build directories (`.git`, `target`,
/// `node_modules`, `.venv`, `venv`, `dist`, `build`, `__pycache__`,
/// `Intermediate`, `DerivedDataCache`, `offline-cache`, `.next`, `.turbo`,
/// `.diffspan`) and non-document files are skipped for fast scanning.
///
/// When `workspace_root` carries a code-repository marker, `exempt_workspace`
/// is populated with [`ExemptReason::CodeRepository`] so callers know physical
/// folding remains exempt while still receiving full `groups` and
/// `association_edges`.
pub fn discover_document_families_readonly(
    workspace_root: &Path,
    opts: &OrganizerOptions,
) -> Result<OrganizeReport, String> {
    if !workspace_root.is_dir() {
        return Err(format!(
            "workspace root is not a directory: {}",
            workspace_root.display()
        ));
    }
    let mut readonly_opts = opts.clone();
    readonly_opts.apply_changes = false;
    let extracted =
        extract_graph::collect_workspace_and_graph_readonly(workspace_root, &readonly_opts);
    let plans = version_merge::plan_version_groups(
        &extracted.docs,
        &extracted.edges,
        readonly_opts.masking_policy.as_ref(),
    );
    let exempt_workspace =
        detect_code_repo_marker(workspace_root).map(|marker| ExemptReason::CodeRepository {
            marker,
            rel_path: ".".to_string(),
        });
    Ok(OrganizeReport {
        workspace_root: workspace_root.to_string_lossy().into_owned(),
        exempt_workspace,
        exempted_subtrees: extracted.exempted,
        groups: plans.into_iter().map(|plan| plan.summary).collect(),
        association_edges: extracted.edges,
        kondo_caches: Vec::new(),
        duplicate_trees: Vec::new(),
        visual_duplicate_clusters: Vec::new(),
        cold_drive_checks: Vec::new(),
        move_receipts: Vec::new(),
        waterfall_history_insufficient: true,
        waterfall_net_bytes: 0,
        generated_index_path: None,
        index_byte_len: 0,
        undo_log_path: None,
        undo_manifest: None,
        applied: false,
    })
}

/// Build the zero-mutation report returned for a code-repository workspace.
///
/// For `.git` repositories applied with `opts.apply_changes`, a concise masked
/// workspace manual is written to `.diffspan/WORKSPACE_MANUAL.md` instead of a
/// root `_目录索引.md`; repository source files are never moved or rewritten.
fn code_repo_exempt_report(
    workspace_root: &Path,
    marker: CodeRepoMarker,
    opts: &OrganizerOptions,
) -> Result<OrganizeReport, String> {
    let mut generated_index_path = None;
    let mut index_byte_len = 0usize;
    if marker == CodeRepoMarker::Git && opts.apply_changes {
        let rel_path = space_undo::workspace_manual_rel_path(workspace_root);
        let manual = render_code_repo_workspace_manual();
        let masked = space_undo::apply_organizer_mask(opts.masking_policy.as_ref(), &manual);
        let manual_path = workspace_root.join(rel_path);
        if let Some(parent) = manual_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "create workspace manual directory {}: {e}",
                    parent.display()
                )
            })?;
        }
        fs::write(&manual_path, masked.as_bytes())
            .map_err(|e| format!("write workspace manual {}: {e}", manual_path.display()))?;
        index_byte_len = masked.len();
        generated_index_path = Some(rel_path.to_string());
    }
    Ok(OrganizeReport {
        workspace_root: workspace_root.to_string_lossy().into_owned(),
        exempt_workspace: Some(ExemptReason::CodeRepository {
            marker,
            rel_path: ".".to_string(),
        }),
        exempted_subtrees: Vec::new(),
        groups: Vec::new(),
        association_edges: Vec::new(),
        kondo_caches: Vec::new(),
        duplicate_trees: Vec::new(),
        visual_duplicate_clusters: Vec::new(),
        cold_drive_checks: Vec::new(),
        move_receipts: Vec::new(),
        waterfall_history_insufficient: false,
        waterfall_net_bytes: 0,
        generated_index_path,
        index_byte_len,
        undo_log_path: None,
        undo_manifest: None,
        applied: false,
    })
}

/// Render the concise workspace manual written for `.git` repositories.
fn render_code_repo_workspace_manual() -> String {
    let mut text = String::new();
    text.push_str("# 工作区说明\n\n");
    text.push_str("- 仓库类型: 检测到 `.git` 代码仓库标记\n");
    text.push_str("- 组织策略: 豁免 Git 风格折叠，未移动或改写任何仓库文件\n");
    text.push_str("- 豁免原因: CodeRepository (Git, \".\")\n");
    text.push_str("- 索引位置: `.diffspan/WORKSPACE_MANUAL.md`\n");
    text.push_str("- 目录索引: 不在仓库根目录生成 `_目录索引.md`\n");
    text
}

/// Undo a previously applied organizer run from its persisted undo manifest.
///
/// Restores folded files to their original relative paths, removes generated
/// history documents, indexes and directories, and returns digest-verification
/// counts for the restored files.
pub fn undo_organize(undo_manifest_path: &Path) -> Result<UndoExecutionReport, String> {
    space_undo::execute_undo(undo_manifest_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{Cursor, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "diffspan-readonly-deck-{tag}-{}-{stamp}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_fixture(root: &Path, rel: &str, bytes: &[u8]) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create fixture parent dir");
        }
        fs::write(&path, bytes).expect("write fixture file");
    }

    fn zip_fixture(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::<u8>::new()));
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, body) in entries {
            writer.start_file(*name, opts).expect("start zip entry");
            writer.write_all(body).expect("write zip entry");
        }
        writer.finish().expect("finish zip").get_ref().clone()
    }

    fn core_props_xml(modified: &str) -> String {
        const HEAD: &str = concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            r#"<cp:coreProperties "#,
            r#"xmlns:cp="http://schemas.openxmlformats.org/package/"#,
            r#"2006/metadata/core-properties" "#,
            r#"xmlns:dcterms="http://purl.org/dc/terms/"><dcterms:modified>"#,
        );
        const TAIL: &str = "</dcterms:modified></cp:coreProperties>";
        format!("{HEAD}{modified}{TAIL}")
    }

    fn docx_fixture(modified: &str, text: &str) -> Vec<u8> {
        let core = core_props_xml(modified);
        const HEAD: &str = concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            r#"<w:document xmlns:w="http://schemas.openxmlformats.org/"#,
            r#"wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>"#,
        );
        const TAIL: &str = "</w:t></w:r></w:p></w:body></w:document>";
        let doc = format!("{HEAD}{text}{TAIL}");
        zip_fixture(&[
            ("docProps/core.xml", core.as_bytes()),
            ("word/document.xml", doc.as_bytes()),
        ])
    }

    fn xlsx_fixture(modified: &str, value: &str) -> Vec<u8> {
        let core = core_props_xml(modified);
        let workbook = concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            r#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" "#,
            r#"xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">"#,
            r#"<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#
        );
        let rels = concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            r#"<Relationships xmlns="http://schemas.openxmlformats.org/"#,
            r#"package/2006/relationships">"#,
            r#"<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/"#,
            r#"officeDocument/2006/relationships/worksheet" "#,
            r#"Target="worksheets/sheet1.xml"/></Relationships>"#
        );
        const SHEET_HEAD: &str = concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">"#,
            r#"<sheetData><row r="1"><c r="A1"><v>"#,
        );
        const SHEET_TAIL: &str = "</v></c></row></sheetData></worksheet>";
        let sheet = format!("{SHEET_HEAD}{value}{SHEET_TAIL}");
        zip_fixture(&[
            ("docProps/core.xml", core.as_bytes()),
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
        ])
    }

    fn pptx_fixture(modified: &str, text: &str) -> Vec<u8> {
        let core = core_props_xml(modified);
        const SLIDE_HEAD: &str = concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            r#"<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" "#,
            r#"xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">"#,
            r#"<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>"#,
        );
        const SLIDE_TAIL: &str = "</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>";
        let slide = format!("{SLIDE_HEAD}{text}{SLIDE_TAIL}");
        zip_fixture(&[
            ("docProps/core.xml", core.as_bytes()),
            ("ppt/slides/slide1.xml", slide.as_bytes()),
        ])
    }

    fn snapshot_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
            let mut entries: Vec<_> = fs::read_dir(dir)
                .expect("read snapshot dir")
                .flatten()
                .collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).expect("stat snapshot entry");
                if meta.is_dir() {
                    walk(root, &path, out);
                } else if meta.is_file() {
                    let rel = path
                        .strip_prefix(root)
                        .expect("strip root")
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.insert(rel, fs::read(&path).expect("read snapshot file"));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    #[test]
    fn ai_model_cache_and_canonical_stem_smoke() {
        assert_eq!(
            is_ai_model_cache_path(Path::new(".cache/huggingface/hub")),
            Some("huggingface")
        );
        assert_eq!(
            is_ai_model_cache_path(Path::new(".ollama/models/blobs")),
            Some("ollama")
        );
        let (key, hint) = parse_canonical_doc_stem("docs/Terms_v2_alice.txt");
        assert_eq!(key, "docs/terms");
        assert_eq!(hint.as_deref(), Some("v2_alice"));
    }

    #[test]
    fn readonly_discovery_rejects_non_directory() {
        let dir = TempDir::new("non-dir");
        let file = dir.0.join("single.md");
        fs::write(&file, b"hello").expect("write single file");
        let err = discover_document_families_readonly(&file, &OrganizerOptions::default())
            .expect_err("non-directory must fail");
        assert!(err.contains("not a directory"));
    }

    #[test]
    fn readonly_discovery_scans_code_repo_without_mutation_while_organize_stays_exempt() {
        let dir = TempDir::new("code-repo");
        let root = &dir.0;

        // Root code-repo markers: both .git/ and Cargo.toml.
        write_fixture(root, ".git/HEAD", b"ref: refs/heads/main\n");
        write_fixture(root, "Cargo.toml", b"[package]\nname = \"demo\"\n");
        write_fixture(root, "src/main.rs", b"fn main() {}\n");

        // Multi-version document, sheet, slide, markdown, and config families.
        let docx_v1 = docx_fixture("2026-05-01T10:00:00Z", "CONTRACT-2026-01 draft clause");
        let docx_v2 = docx_fixture("2026-05-02T10:00:00Z", "CONTRACT-2026-01 final clause");
        write_fixture(root, "docs/Contract_v1.docx", &docx_v1);
        write_fixture(root, "docs/Contract_v2.docx", &docx_v2);

        let xlsx_v1 = xlsx_fixture("2026-05-01T10:00:00Z", "100");
        let xlsx_v2 = xlsx_fixture("2026-05-02T10:00:00Z", "250");
        write_fixture(root, "finance/Budget_v1.xlsx", &xlsx_v1);
        write_fixture(root, "finance/Budget_v2.xlsx", &xlsx_v2);

        let pptx_v1 = pptx_fixture("2026-05-01T10:00:00Z", "Slide alpha CONTRACT-2026-01");
        let pptx_v2 = pptx_fixture("2026-05-02T10:00:00Z", "Slide beta CONTRACT-2026-01");
        write_fixture(root, "decks/Pitch_v1.pptx", &pptx_v1);
        write_fixture(root, "decks/Pitch_v2.pptx", &pptx_v2);

        write_fixture(root, "docs/Notes_v1.md", b"notes v1\n");
        write_fixture(root, "docs/Notes_v2.md", b"notes v2\n");
        write_fixture(root, "config/app_v1.toml", b"timeout = 10\n");
        write_fixture(root, "config/app_v2.toml", b"timeout = 20\n");

        // Nested code-repo subdir should still be scanned in readonly mode
        // while remaining recorded in exempted_subtrees.
        write_fixture(root, "packages/web/package.json", b"{\"name\":\"web\"}\n");
        write_fixture(root, "packages/web/Spec_v1.md", b"spec v1\n");
        write_fixture(root, "packages/web/Spec_v2.md", b"spec v2\n");

        // Heavy/build/cache directories must be skipped.
        for skip_dir in [
            ".git",
            "target",
            "node_modules",
            ".venv",
            "dist",
            "build",
            "__pycache__",
            ".diffspan",
        ] {
            write_fixture(root, &format!("{skip_dir}/Ignored_v1.md"), b"ignored v1\n");
            write_fixture(root, &format!("{skip_dir}/Ignored_v2.md"), b"ignored v2\n");
        }

        let before = snapshot_tree(root);
        let opts = OrganizerOptions {
            apply_changes: true,
            ..OrganizerOptions::default()
        };

        let report = discover_document_families_readonly(root, &opts)
            .expect("readonly discovery should succeed on code repo");
        let after_readonly = snapshot_tree(root);

        // Strictly zero mutation on disk (even with apply_changes: true passed in).
        assert_eq!(after_readonly, before);
        assert!(!report.applied);
        assert!(report.generated_index_path.is_none());
        assert_eq!(report.index_byte_len, 0);
        assert!(report.undo_log_path.is_none());
        assert!(report.undo_manifest.is_none());
        assert!(report.move_receipts.is_empty());

        // Still reports root code-repository exemption marker.
        assert_eq!(
            report.exempt_workspace,
            Some(ExemptReason::CodeRepository {
                marker: CodeRepoMarker::Git,
                rel_path: ".".to_string(),
            })
        );
        let expected_sub = ExemptReason::CodeRepository {
            marker: CodeRepoMarker::PackageJson,
            rel_path: "packages/web".to_string(),
        };
        assert!(report.exempted_subtrees.contains(&expected_sub));

        // All document families discovered; skipped dirs absent.
        let group_ids: Vec<&str> = report.groups.iter().map(|g| g.group_id.as_str()).collect();
        for expected in [
            "config/app",
            "decks/pitch",
            "docs/contract",
            "docs/notes",
            "finance/budget",
            "packages/web/spec",
        ] {
            assert!(
                group_ids.contains(&expected),
                "missing group {expected} in {group_ids:?}"
            );
        }
        assert!(
            !group_ids.iter().any(|id| id.ends_with("/ignored")),
            "heavy/cache dirs must be skipped: {group_ids:?}"
        );
        assert!(
            report
                .association_edges
                .iter()
                .any(|edge| edge.kind == AssociationEdgeKind::IdentifierRef),
            "expected shared CONTRACT-2026-01 identifier edge"
        );

        // Physical organizer remains hard-exempt on the same code repo.
        let organize_report = organize_workspace(root, &opts)
            .expect("organize_workspace should stay exempt on code repo");
        assert!(organize_report.groups.is_empty());
        assert!(!organize_report.applied);
        assert_eq!(
            organize_report.exempt_workspace,
            Some(ExemptReason::CodeRepository {
                marker: CodeRepoMarker::Git,
                rel_path: ".".to_string(),
            })
        );
        let after_organize = snapshot_tree(root);
        for (rel, bytes) in &before {
            assert_eq!(
                after_organize.get(rel),
                Some(bytes),
                "pre-existing repo file changed or moved: {rel}"
            );
        }
    }
}
