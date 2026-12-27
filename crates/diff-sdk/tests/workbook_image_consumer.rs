//! Consumer-side integration tests for workbook (`xlsx`), HTML table
//! (`html_table`), raster image (`image`), and structured record (`records`)
//! formats through the public `diff_sdk` surface.
//!
//! Each group covers four contracts:
//! * Capability advertisement matches real `compare()` dispatch and refuses
//!   unknown explicit formats before execution.
//! * Malformed or corrupt inputs fail with `DecodeError` and non-complete
//!   coverage under both fallback policies, never claiming `Equivalent`.
//! * Byte-different but semantically equivalent inputs preserve
//!   `BytesVerdict::Different` alongside `SemanticVerdict::Equivalent`, while
//!   real differences carry located evidence and re-slicable spans/positions.
//! * Local directory comparison agrees with single-file comparison and degrades
//!   to `Partial` when bounded by tight read budgets.

#![forbid(unsafe_code)]

#[cfg(feature = "directory")]
use std::path::{Path, PathBuf};
#[cfg(feature = "directory")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "directory")]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use diff_sdk::wire::WireEvent;
use diff_sdk::{
    capabilities, compare, AdapterCapability, Basis, ByteInput, ByteSpan, BytesVerdict, ChangeKind,
    CompareError, CompareInput, CompareMode, CompareOutcome, CompareRequest, CompareResponse,
    CompareResult, CoverageState, ErrorCode, Fallbacks, FormatCapability, Importance,
    ResponseStatus, RunState, SdkErrorCode, SdkRequest, SemanticVerdict, Side, SourceInput,
};
#[cfg(feature = "directory")]
use diff_sdk::{GapReason, LimitKind, Limits, SCHEMA_VERSION};
use serde_json::json;

// ---------------------------------------------------------------------------
// Minimal valid fixture builders (pure Rust, no external files)
// ---------------------------------------------------------------------------

const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const CENTRAL_HEADER_SIGNATURE: u32 = 0x0201_4b50;
const LOCAL_HEADER_SIGNATURE: u32 = 0x0403_4b50;

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let lsb = crc & 1;
            crc >>= 1;
            if lsb == 1 {
                crc ^= 0xEDB8_8320;
            }
        }
    }
    !crc
}

/// Build a valid stored (method 0) ZIP archive in memory for `.xlsx` fixtures.
fn build_stored_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    struct EntryMeta {
        name: String,
        crc: u32,
        size: u32,
        local_offset: u32,
    }

    let mut out = Vec::new();
    let mut entries = Vec::with_capacity(members.len());

    for (name, content) in members {
        let name_bytes = name.as_bytes();
        let crc = crc32(content);
        let size = content.len() as u32;
        let local_offset = out.len() as u32;

        out.extend_from_slice(&LOCAL_HEADER_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored (method 0)
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(content);

        entries.push(EntryMeta {
            name: (*name).to_string(),
            crc,
            size,
            local_offset,
        });
    }

    let cd_start = out.len() as u32;
    for m in &entries {
        out.extend_from_slice(&CENTRAL_HEADER_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored (method 0)
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&m.crc.to_le_bytes());
        out.extend_from_slice(&m.size.to_le_bytes());
        out.extend_from_slice(&m.size.to_le_bytes());
        out.extend_from_slice(&(m.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&m.local_offset.to_le_bytes());
        out.extend_from_slice(m.name.as_bytes());
    }

    let cd_size = (out.len() - cd_start as usize) as u32;
    out.extend_from_slice(&EOCD_SIGNATURE.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

const WORKBOOK_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="Sheet2" sheetId="2" r:id="rId2"/></sheets></workbook>"#;

const WORKBOOK_XML_SWAPPED: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet2" sheetId="2" r:id="rId2"/><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;

const RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#;

const SHARED_STRINGS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2"><si><t>alpha</t></si><si><t>beta</t></si></sst>"#;

const SHEET1_XML: &str = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="A1"/><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="3"><c r="B3"><v>42</v></c></row></sheetData></worksheet>"#;

const SHEET1_XML_B3_CHANGED: &str = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="A1"/><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="3"><c r="B3"><v>43</v></c></row></sheetData></worksheet>"#;

const SHEET2_XML: &str = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><dimension ref="A1"/><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>hello</t></is></c></row><row r="2"><c r="C2" t="b"><v>1</v></c></row></sheetData></worksheet>"#;

fn build_xlsx(workbook_xml: &str, sheet1_xml: &str, sheet2_xml: &str) -> Vec<u8> {
    build_stored_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", RELS_XML.as_bytes()),
        ("xl/sharedStrings.xml", SHARED_STRINGS_XML.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1_xml.as_bytes()),
        ("xl/worksheets/sheet2.xml", sheet2_xml.as_bytes()),
    ])
}

fn empty_zip_bytes() -> Vec<u8> {
    let mut empty = vec![0u8; 22];
    empty[0..4].copy_from_slice(&EOCD_SIGNATURE.to_le_bytes());
    empty
}

const HTML_LEFT: &str = "<html><body><!-- baseline --><table id=\"t1\"><tr><th>Item</th><th>Qty</th></tr><tr><td>widget</td><td>10</td></tr></table></body></html>";
const HTML_EQUIV_WRAPPED: &str = "<html><body><!-- candidate --><p>notes</p><table id=\"t1\" class=\"alt\"><tr><th>Item</th><th>Qty</th></tr><tr><td>widget</td><td>10</td></tr></table></body></html>";
const HTML_VALUE_CHANGED: &str = "<html><body><!-- baseline --><table id=\"t1\"><tr><th>Item</th><th>Qty</th></tr><tr><td>widget</td><td>25</td></tr></table></body></html>";

/// Build a valid 24-bit uncompressed `BI_RGB` BMP from RGB pixels in top-to-bottom
/// raster order (`width * height` pixels).
fn build_bmp24(
    width: u32,
    height: u32,
    top_down: bool,
    pixels_top_to_bottom: &[[u8; 3]],
) -> Vec<u8> {
    assert_eq!(
        pixels_top_to_bottom.len(),
        (width as usize) * (height as usize)
    );
    let row_stride = (width as usize * 3).div_ceil(4) * 4;
    let image_size = row_stride * height as usize;
    let file_size = 54 + image_size;
    let height_i32 = if top_down {
        -(height as i32)
    } else {
        height as i32
    };

    let mut out = Vec::with_capacity(file_size);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&height_i32.to_le_bytes());
    out.extend_from_slice(&[1u8, 0]);
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(image_size as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);

    for file_row in 0..height as usize {
        let y = if top_down {
            file_row
        } else {
            height as usize - 1 - file_row
        };
        for x in 0..width as usize {
            let [r, g, b] = pixels_top_to_bottom[y * width as usize + x];
            out.extend_from_slice(&[b, g, r]);
        }
        let row_bytes = width as usize * 3;
        out.resize(out.len() + row_stride.saturating_sub(row_bytes), 0);
    }
    out
}

fn compressed_bmp_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&1i32.to_le_bytes());
    out.extend_from_slice(&1i32.to_le_bytes());
    out.extend_from_slice(&[1u8, 0]);
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes()); // BI_BITFIELDS (unsupported)
    out.resize(54, 0);
    out
}

const REG_LEFT: &str = "Windows Registry Editor Version 5.00\r\n\r\n; baseline export\r\n[HKEY_LOCAL_MACHINE\\Software\\Example]\r\n\"Name\"=\"alpha\"\r\n\"Version\"=dword:00000001\r\n";
const REG_REORDERED: &str = "Windows Registry Editor Version 5.00\r\n\r\n; reordered candidate\r\n[HKEY_LOCAL_MACHINE\\Software\\Example]\r\n\"Version\"=dword:00000001\r\n\"Name\"=\"alpha\"\r\n";
const REG_CHANGED: &str = "Windows Registry Editor Version 5.00\r\n\r\n; baseline export\r\n[HKEY_LOCAL_MACHINE\\Software\\Example]\r\n\"Name\"=\"alpha\"\r\n\"Version\"=dword:00000002\r\n";

// ---------------------------------------------------------------------------
// Shared SDK helpers
// ---------------------------------------------------------------------------

fn sdk_request_bytes(
    id: &str,
    format: Option<&str>,
    mode: CompareMode,
    scope: &str,
    left: &[u8],
    right: &[u8],
) -> SdkRequest {
    SdkRequest {
        format: format.map(str::to_string),
        request: CompareRequest::new(
            id,
            scope,
            mode,
            SourceInput::new(format!("left/{scope}")),
            SourceInput::new(format!("right/{scope}")),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left),
            right: ByteInput::bytes(right),
        },
    }
}

fn pair_result(response: &CompareResponse) -> &CompareResult {
    match &response.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("expected a pair outcome, got {other:?}"),
    }
}

fn format_capability<'a>(caps: &'a diff_sdk::Capabilities, id: &str) -> &'a FormatCapability {
    caps.formats
        .iter()
        .find(|format| format.id == id)
        .unwrap_or_else(|| panic!("capability registry must advertise `{id}`"))
}

fn adapter_capability<'a>(caps: &'a diff_sdk::Capabilities, id: &str) -> &'a AdapterCapability {
    caps.adapters
        .iter()
        .find(|adapter| adapter.id == id)
        .unwrap_or_else(|| panic!("capability registry must advertise adapter `{id}`"))
}

fn assert_span_bounds(input_len: usize, span: &ByteSpan, label: &str) {
    let (start, end) = (span.start as usize, span.end as usize);
    assert!(
        start <= end && end <= input_len,
        "{label}: span [{start}, {end}) must fit inside {input_len} bytes"
    );
}

fn assert_decode_failure_never_equal(
    response: &CompareResponse,
    left_len: usize,
    right_len: usize,
    label: &str,
) {
    assert_eq!(response.status, ResponseStatus::Failed, "{label}");
    assert!(response.read_only, "{label}");
    assert!(!response.applicable, "{label}");
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            assert_eq!(result.validate(), Ok(()), "{label}");
            assert_eq!(result.state, RunState::Failed, "{label}");
            assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown, "{label}");
            assert_ne!(
                result.semantic.verdict,
                SemanticVerdict::Equivalent,
                "{label}: decode failure must never claim equality"
            );
            assert_eq!(result.semantic.basis, Basis::None, "{label}");
            assert_ne!(result.coverage.state, CoverageState::Complete, "{label}");
            assert_eq!(result.coverage.semantic, CoverageState::None, "{label}");
            let errors: Vec<&CompareError> = result
                .errors
                .iter()
                .filter(|error| error.code == ErrorCode::DecodeError)
                .collect();
            assert!(!errors.is_empty(), "{label}: got {:?}", result.errors);
            for err in errors {
                if let Some(span) = err.span {
                    let bound = match err.side {
                        Some(Side::Right) => right_len,
                        _ => left_len,
                    };
                    assert_span_bounds(bound, &span, label);
                }
            }
            assert!(result.changes.is_empty(), "{label}");
        }
        other => panic!("{label}: expected Pair outcome, got {other:?}"),
    }
}

#[cfg(feature = "directory")]
mod dir_support {
    use super::*;
    use diff_sdk::scan::{DirectoryReport, DirectoryState, PairOutcome, PairReport};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    pub struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        pub fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let seq = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "diff-sdk-wi-{label}-{}-{nonce}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    pub fn write_file(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dir");
        }
        std::fs::write(path, bytes).expect("write file");
    }

    #[cfg(windows)]
    fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
    }

    #[cfg(not(windows))]
    fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
        std::fs::File::open(path)?.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
    }

    pub fn stabilize_directory_mtimes(root: &Path) {
        fn walk(dir: &Path) {
            if let Ok(items) = std::fs::read_dir(dir) {
                for item in items.flatten() {
                    let Ok(file_type) = item.file_type() else {
                        continue;
                    };
                    if file_type.is_dir() && !file_type.is_symlink() {
                        let child = item.path();
                        walk(&child);
                        let _ = set_directory_mtime(&child, 1_700_000_000);
                    }
                }
            }
        }
        walk(root);
        let _ = set_directory_mtime(root, 1_700_000_000);
    }

    pub fn directory_request(id: &str, left: &Path, right: &Path, limits: Limits) -> SdkRequest {
        SdkRequest {
            format: None,
            request: CompareRequest::new(
                id,
                "dir",
                CompareMode::Semantic,
                SourceInput::new("left/dir"),
                SourceInput::new("right/dir"),
            )
            .with_limits(limits),
            input: CompareInput::LocalDirectory {
                left_root: left.to_string_lossy().into_owned(),
                right_root: right.to_string_lossy().into_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        }
    }

    pub fn report_of(response: &CompareResponse) -> &DirectoryReport {
        match &response.outcome {
            CompareOutcome::Directory { report } => report,
            other => panic!("expected Directory outcome, got {other:?}"),
        }
    }

    pub fn entry<'a>(report: &'a DirectoryReport, rel: &str) -> &'a PairReport {
        report
            .entries
            .iter()
            .find(|pair| pair.rel == rel)
            .unwrap_or_else(|| panic!("missing entry {rel}: {:?}", report.entries))
    }

    pub fn compared<'a>(report: &'a DirectoryReport, rel: &str) -> &'a CompareResult {
        match &entry(report, rel).outcome {
            PairOutcome::Compared { result, .. } => result,
            other => panic!("expected Compared for {rel}, got {other:?}"),
        }
    }

    pub fn assert_dir_matches_single(
        dir_result: &CompareResult,
        single: &CompareResult,
        rel: &str,
        expected_adapter: &str,
    ) {
        assert_eq!(dir_result.validate(), Ok(()), "{rel}");
        assert_eq!(dir_result.state, RunState::Completed, "{rel}");
        assert_eq!(dir_result.scope, rel, "{rel}");
        assert_eq!(dir_result.mode, CompareMode::Semantic, "{rel}");
        assert_eq!(
            dir_result.left.size_bytes, single.left.size_bytes,
            "{rel} left size"
        );
        assert_eq!(
            dir_result.right.size_bytes, single.right.size_bytes,
            "{rel} right size"
        );
        assert_eq!(dir_result.bytes, single.bytes, "{rel} bytes layer");
        assert_eq!(dir_result.semantic, single.semantic, "{rel} semantic layer");
        assert_eq!(dir_result.semantic.basis, Basis::Structured, "{rel}");
        assert_eq!(
            dir_result.adapter_version.as_deref(),
            Some(expected_adapter),
            "{rel} adapter version"
        );
        assert_eq!(
            dir_result.adapter_version, single.adapter_version,
            "{rel} adapter version parity"
        );
        assert_eq!(dir_result.coverage, single.coverage, "{rel} coverage");
        assert_eq!(dir_result.fallback_reason, None, "{rel} fallback");
        assert_eq!(dir_result.errors, single.errors, "{rel} errors");
        assert_eq!(
            dir_result.total_changes, single.total_changes,
            "{rel} total_changes"
        );
        assert_eq!(dir_result.changes, single.changes, "{rel} changes");
    }

    pub fn assert_budget_partial(
        budgeted: &CompareResponse,
        paired_rels: &[&str],
        left_only_rel: &str,
    ) {
        assert_eq!(budgeted.status, ResponseStatus::Partial);
        assert!(budgeted.read_only);
        assert!(!budgeted.applicable);
        let budget_report = report_of(budgeted);
        assert_eq!(budget_report.state, DirectoryState::Partial);
        assert!(budget_report.results_valid);
        assert_eq!(budget_report.adapter_calls.total, 0, "no adapter may run");
        for rel in paired_rels {
            let result = compared(budget_report, rel);
            assert_eq!(result.state, RunState::Failed, "{rel}");
            assert_eq!(result.bytes.verdict, BytesVerdict::Unknown, "{rel}");
            assert_eq!(
                result.semantic.verdict,
                SemanticVerdict::Unknown,
                "{rel} must never claim a semantic verdict"
            );
            assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
            assert_eq!(
                result.coverage.reason,
                Some(GapReason::LimitExceeded),
                "{rel}"
            );
            assert_eq!(result.fallback_reason, None, "{rel}");
            assert!(
                result.errors.iter().any(|error| {
                    error.code == ErrorCode::LimitExceeded
                        && error.limit == Some(LimitKind::ReadBytes)
                }),
                "{rel}: errors={:?}",
                result.errors
            );
        }
        match &entry(budget_report, left_only_rel).outcome {
            PairOutcome::LeftOnly { is_dir } => assert!(!is_dir),
            other => panic!("expected LeftOnly under budget, got {other:?}"),
        }
        assert!(budget_report
            .entries
            .iter()
            .all(|pair| match &pair.outcome {
                PairOutcome::Compared { result, .. } => {
                    result.semantic.verdict != SemanticVerdict::Equivalent
                }
                _ => true,
            }));
    }
}

// ===========================================================================
// Workbook (`xlsx`) + HTML table (`html_table`) consumer tests
// ===========================================================================

#[test]
fn workbook_html_consumer_matches_capabilities_and_dispatches() {
    let caps = capabilities();
    for (id, adapter) in [("xlsx", "xlsx-workbook/1"), ("html_table", "html-table/1")] {
        let format = format_capability(&caps, id);
        assert!(format.available, "format `{id}` must be available");
        assert_eq!(format.unavailable_reason, None);
        assert!(
            format.input_kinds.iter().any(|k| k == "inline"),
            "format `{id}` must accept inline inputs"
        );
        assert!(
            format.input_kinds.iter().any(|k| k == "files"),
            "format `{id}` must accept file inputs"
        );
        assert!(
            format.modes.iter().any(|m| m == "semantic"),
            "format `{id}` must accept semantic mode"
        );
        assert!(
            format.adapters.iter().any(|entry| entry == adapter),
            "format `{id}` must advertise `{adapter}`, got {:?}",
            format.adapters
        );
        assert!(adapter_capability(&caps, adapter).available);
    }

    let xlsx_left = build_xlsx(WORKBOOK_XML, SHEET1_XML, SHEET2_XML);
    let xlsx_swapped = build_xlsx(WORKBOOK_XML_SWAPPED, SHEET1_XML, SHEET2_XML);
    let xlsx_changed = build_xlsx(WORKBOOK_XML, SHEET1_XML_B3_CHANGED, SHEET2_XML);

    for (format, scope, left, right, adapter) in [
        (
            "xlsx",
            "workbook.xlsx",
            xlsx_left.as_slice(),
            xlsx_swapped.as_slice(),
            "xlsx-workbook/1",
        ),
        (
            "html_table",
            "tables.html",
            HTML_LEFT.as_bytes(),
            HTML_EQUIV_WRAPPED.as_bytes(),
            "html-table/1",
        ),
    ] {
        let response = compare(&sdk_request_bytes(
            &format!("caps-{format}-semantic"),
            Some(format),
            CompareMode::Semantic,
            scope,
            left,
            right,
        ));
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some(format));
        let result = pair_result(&response);
        assert_eq!(result.validate(), Ok(()));
        assert_eq!(result.adapter_version.as_deref(), Some(adapter));
        assert!(result.semantic_adapter_invoked);
        assert_eq!(result.semantic.basis, Basis::Structured);
        assert_eq!(result.semantic.coverage, CoverageState::Complete);
        assert_eq!(result.coverage.state, CoverageState::Complete);
    }

    for (format, scope, left, right) in [
        (
            "xlsx",
            "workbook.xlsx",
            xlsx_left.as_slice(),
            xlsx_changed.as_slice(),
        ),
        (
            "html_table",
            "tables.html",
            HTML_LEFT.as_bytes(),
            HTML_VALUE_CHANGED.as_bytes(),
        ),
    ] {
        let response = compare(&sdk_request_bytes(
            &format!("caps-{format}-exact"),
            Some(format),
            CompareMode::Exact,
            scope,
            left,
            right,
        ));
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some(format));
        let result = pair_result(&response);
        assert_eq!(result.validate(), Ok(()));
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.bytes.verdict, BytesVerdict::Different);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(result.semantic.basis, Basis::None);
        assert!(!result.semantic_adapter_invoked);
    }

    // Unknown explicit format must be rejected prior to execution.
    let unknown = compare(&sdk_request_bytes(
        "caps-unknown-odf",
        Some("odf"),
        CompareMode::Semantic,
        "unknown.odf",
        b"left",
        b"right",
    ));
    assert_eq!(unknown.status, ResponseStatus::Failed);
    assert_eq!(unknown.format.as_deref(), Some("odf"));
    match &unknown.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
            assert_eq!(error.format.as_deref(), Some("odf"));
        }
        other => panic!("unexpected outcome {other:?}"),
    }
}

#[test]
fn workbook_html_failure_rejects_malformed_inputs_never_equal() {
    let valid_xlsx = build_xlsx(WORKBOOK_XML, SHEET1_XML, SHEET2_XML);
    let empty_zip = empty_zip_bytes();
    let garbage_zip = b"not-a-valid-xlsx-zip";
    let invalid_utf8_html = b"<table id=\"t1\"><tr><td>\xff\xfe</td></tr></table>";
    let no_table_html = b"<div>plain text without any table element</div>";

    for allow_byte_fallback in [true, false] {
        let tag = if allow_byte_fallback {
            "fallback-on"
        } else {
            "fallback-off"
        };

        // Malformed XLSX on left, and identical corrupt ZIP bytes on both sides.
        for (case, left, right) in [
            (
                "xlsx-garbage-vs-valid",
                garbage_zip.as_slice(),
                valid_xlsx.as_slice(),
            ),
            (
                "xlsx-identical-garbage",
                garbage_zip.as_slice(),
                garbage_zip.as_slice(),
            ),
            (
                "xlsx-identical-empty-zip",
                empty_zip.as_slice(),
                empty_zip.as_slice(),
            ),
        ] {
            let mut req = sdk_request_bytes(
                &format!("{case}-{tag}"),
                Some("xlsx"),
                CompareMode::Semantic,
                "bad.xlsx",
                left,
                right,
            );
            req.request.fallbacks = Fallbacks {
                allow_byte_fallback_on_decode_error: allow_byte_fallback,
            };
            let resp = compare(&req);
            assert_eq!(resp.format.as_deref(), Some("xlsx"));
            assert_decode_failure_never_equal(
                &resp,
                left.len(),
                right.len(),
                &format!("{case}-{tag}"),
            );
        }

        // Malformed HTML (invalid UTF-8 and HTML with no valid table DOM),
        // including identical malformed bytes on both sides.
        for (case, left, right) in [
            (
                "html-invalid-utf8-vs-valid",
                invalid_utf8_html.as_slice(),
                HTML_LEFT.as_bytes(),
            ),
            (
                "html-identical-invalid-utf8",
                invalid_utf8_html.as_slice(),
                invalid_utf8_html.as_slice(),
            ),
            (
                "html-identical-no-table",
                no_table_html.as_slice(),
                no_table_html.as_slice(),
            ),
        ] {
            let mut req = sdk_request_bytes(
                &format!("{case}-{tag}"),
                Some("html_table"),
                CompareMode::Semantic,
                "bad.html",
                left,
                right,
            );
            req.request.fallbacks = Fallbacks {
                allow_byte_fallback_on_decode_error: allow_byte_fallback,
            };
            let resp = compare(&req);
            assert_eq!(resp.format.as_deref(), Some("html_table"));
            assert_decode_failure_never_equal(
                &resp,
                left.len(),
                right.len(),
                &format!("{case}-{tag}"),
            );
        }
    }

    // Valid wire JSON envelope carrying malformed workbook bytes must still fail cleanly.
    let envelope = serde_json::to_string(&sdk_request_bytes(
        "malformed-xlsx-wire",
        Some("xlsx"),
        CompareMode::Semantic,
        "bad.xlsx",
        garbage_zip,
        &valid_xlsx,
    ))
    .expect("serialize broken xlsx request");
    let decoded = diff_sdk::wire::compare_json(&envelope);
    assert!(decoded.framing_ok);
    assert_eq!(
        decoded.value.request_id.as_deref(),
        Some("malformed-xlsx-wire")
    );
    assert_decode_failure_never_equal(
        &decoded.value,
        garbage_zip.len(),
        valid_xlsx.len(),
        "wire-xlsx-malformed",
    );
}

#[test]
fn workbook_html_sdk_preserves_raw_byte_verdict_and_typed_spans() {
    // 1) Byte-different yet semantically equivalent pairs preserve BytesVerdict::Different.
    let xlsx_left = build_xlsx(WORKBOOK_XML, SHEET1_XML, SHEET2_XML);
    let xlsx_swapped = build_xlsx(WORKBOOK_XML_SWAPPED, SHEET1_XML, SHEET2_XML);
    assert_ne!(xlsx_left, xlsx_swapped);

    let xlsx_equiv = compare(&sdk_request_bytes(
        "xlsx-reordered-sheets",
        Some("xlsx"),
        CompareMode::Semantic,
        "sheets.xlsx",
        &xlsx_left,
        &xlsx_swapped,
    ));
    assert_eq!(xlsx_equiv.status, ResponseStatus::Completed);
    let xlsx_equiv_res = pair_result(&xlsx_equiv);
    assert_eq!(xlsx_equiv_res.validate(), Ok(()));
    assert_eq!(
        xlsx_equiv_res.adapter_version.as_deref(),
        Some("xlsx-workbook/1")
    );
    assert_eq!(xlsx_equiv_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(xlsx_equiv_res.bytes.basis, Basis::Bytewise);
    assert_eq!(xlsx_equiv_res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(xlsx_equiv_res.semantic.basis, Basis::Structured);
    assert_eq!(xlsx_equiv_res.coverage.state, CoverageState::Complete);
    assert!(xlsx_equiv_res.changes.is_empty());

    assert_ne!(HTML_LEFT.as_bytes(), HTML_EQUIV_WRAPPED.as_bytes());
    let html_equiv = compare(&sdk_request_bytes(
        "html-wrapped-equiv",
        Some("html_table"),
        CompareMode::Semantic,
        "wrapped.html",
        HTML_LEFT.as_bytes(),
        HTML_EQUIV_WRAPPED.as_bytes(),
    ));
    assert_eq!(html_equiv.status, ResponseStatus::Completed);
    let html_equiv_res = pair_result(&html_equiv);
    assert_eq!(html_equiv_res.validate(), Ok(()));
    assert_eq!(
        html_equiv_res.adapter_version.as_deref(),
        Some("html-table/1")
    );
    assert_eq!(html_equiv_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(html_equiv_res.bytes.basis, Basis::Bytewise);
    assert_eq!(html_equiv_res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(html_equiv_res.semantic.basis, Basis::Structured);
    assert_eq!(html_equiv_res.coverage.state, CoverageState::Complete);
    assert!(html_equiv_res.changes.is_empty());

    // 2) Real workbook value change carries cell coordinate and before/after values.
    let xlsx_b3_changed = build_xlsx(WORKBOOK_XML, SHEET1_XML_B3_CHANGED, SHEET2_XML);
    let xlsx_diff = compare(&sdk_request_bytes(
        "xlsx-b3-diff",
        Some("xlsx"),
        CompareMode::Semantic,
        "values.xlsx",
        &xlsx_left,
        &xlsx_b3_changed,
    ));
    assert_eq!(xlsx_diff.status, ResponseStatus::Completed);
    let xlsx_diff_res = pair_result(&xlsx_diff);
    assert_eq!(xlsx_diff_res.validate(), Ok(()));
    assert_eq!(xlsx_diff_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(xlsx_diff_res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(xlsx_diff_res.semantic.basis, Basis::Structured);
    assert_eq!(xlsx_diff_res.total_changes, Some(1));
    assert_eq!(xlsx_diff_res.changes.len(), 1);
    let cell_change = &xlsx_diff_res.changes[0];
    assert_eq!(cell_change.kind, ChangeKind::Changed);
    assert_eq!(cell_change.importance, Importance::Major);
    assert_eq!(cell_change.pointer.as_deref(), Some("Sheet1!B3"));
    assert_eq!(cell_change.column.as_deref(), Some("B3"));
    assert_eq!(cell_change.left_value.as_deref(), Some("42"));
    assert_eq!(cell_change.right_value.as_deref(), Some("43"));

    // Uncovered formula without cached values must keep partial coverage and never claim Equivalent.
    let formula_left = build_xlsx(
        WORKBOOK_XML,
        r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="1"><c r="A1"><f>SUM(B1:B2)</f></c></row></sheetData></worksheet>"#,
        SHEET2_XML,
    );
    let formula_right = build_xlsx(
        WORKBOOK_XML,
        r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheetData><row r="1"><c r="A1"><f>A1+1</f></c></row></sheetData></worksheet>"#,
        SHEET2_XML,
    );
    let formula_resp = compare(&sdk_request_bytes(
        "xlsx-uncovered-formula",
        Some("xlsx"),
        CompareMode::Semantic,
        "formula.xlsx",
        &formula_left,
        &formula_right,
    ));
    let formula_res = pair_result(&formula_resp);
    assert_eq!(formula_res.validate(), Ok(()));
    assert_ne!(formula_res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(formula_res.coverage.state, CoverageState::Partial);
    assert_eq!(formula_res.semantic.coverage, CoverageState::Partial);

    // 3) Real HTML table cell change carries re-slicable source byte spans.
    let html_diff = compare(&sdk_request_bytes(
        "html-cell-diff",
        Some("html_table"),
        CompareMode::Semantic,
        "cells.html",
        HTML_LEFT.as_bytes(),
        HTML_VALUE_CHANGED.as_bytes(),
    ));
    assert_eq!(html_diff.status, ResponseStatus::Completed);
    let html_diff_res = pair_result(&html_diff);
    assert_eq!(html_diff_res.validate(), Ok(()));
    assert_eq!(html_diff_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(html_diff_res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(html_diff_res.semantic.basis, Basis::Structured);
    assert_eq!(html_diff_res.total_changes, Some(1));
    assert_eq!(html_diff_res.changes.len(), 1);
    let html_change = &html_diff_res.changes[0];
    assert_eq!(html_change.kind, ChangeKind::Changed);
    assert_eq!(html_change.importance, Importance::Major);
    assert_eq!(html_change.pointer.as_deref(), Some("id:t1[r1,c1]"));
    assert_eq!(html_change.row_key.as_deref(), Some("id:t1"));
    assert_eq!(html_change.column.as_deref(), Some("r1,c1"));
    assert_eq!(html_change.left_value.as_deref(), Some("10"));
    assert_eq!(html_change.right_value.as_deref(), Some("25"));
    let left_loc = html_change.left.as_ref().expect("html left span");
    let right_loc = html_change.right.as_ref().expect("html right span");
    assert_eq!(left_loc.line, Some(1));
    assert_eq!(right_loc.line, Some(1));
    assert_span_bounds(HTML_LEFT.len(), &left_loc.span, "html left span");
    assert_span_bounds(HTML_VALUE_CHANGED.len(), &right_loc.span, "html right span");
    let left_slice = &HTML_LEFT[left_loc.span.start as usize..left_loc.span.end as usize];
    let right_slice =
        &HTML_VALUE_CHANGED[right_loc.span.start as usize..right_loc.span.end as usize];
    assert_eq!(left_slice, "<td>10</td>");
    assert_eq!(right_slice, "<td>25</td>");

    // 4) Both raw byte verdict and semantic verdict survive JSON & JSONL lifecycle transport.
    let serialized = serde_json::to_string(&xlsx_equiv).expect("serialize response");
    let round_tripped: CompareResponse =
        serde_json::from_str(&serialized).expect("deserialize response");
    assert_eq!(round_tripped, xlsx_equiv);
    let events = diff_sdk::wire::events_for_response(&html_diff);
    assert_eq!(events.len(), 3);
    let lines: Vec<String> = events
        .iter()
        .map(|ev| serde_json::to_string(ev).expect("serialize event"))
        .collect();
    let rebuilt = diff_sdk::wire::reassemble_jsonl(&lines.join("\n")).expect("reassemble JSONL");
    assert_eq!(rebuilt, vec![html_diff.clone()]);
    if let WireEvent::Item { response, .. } = &events[1] {
        let value = serde_json::to_value(response).expect("value");
        assert_eq!(value["read_only"], json!(true));
        assert_eq!(value["applicable"], json!(false));
        assert_eq!(
            value["outcome"]["result"]["adapter_version"],
            json!("html-table/1")
        );
    } else {
        panic!("expected WireEvent::Item");
    }
}

#[cfg(feature = "directory")]
#[test]
fn workbook_html_directory_agrees_with_single_file_results() {
    use diff_sdk::scan::{DirectoryState, PairOutcome};
    use dir_support::*;

    let dir = TempDir::new("workbook-html");
    let left_root = dir.path().join("left");
    let right_root = dir.path().join("right");

    let xlsx_base = build_xlsx(WORKBOOK_XML, SHEET1_XML, SHEET2_XML);
    let xlsx_swapped = build_xlsx(WORKBOOK_XML_SWAPPED, SHEET1_XML, SHEET2_XML);
    let xlsx_changed = build_xlsx(WORKBOOK_XML, SHEET1_XML_B3_CHANGED, SHEET2_XML);

    write_file(&left_root.join("report.xlsx"), &xlsx_base);
    write_file(&right_root.join("report.xlsx"), &xlsx_changed);
    write_file(&left_root.join("reordered.xlsx"), &xlsx_base);
    write_file(&right_root.join("reordered.xlsx"), &xlsx_swapped);
    write_file(&left_root.join("summary.html"), HTML_LEFT.as_bytes());
    write_file(
        &right_root.join("summary.html"),
        HTML_VALUE_CHANGED.as_bytes(),
    );
    write_file(&left_root.join("wrapped.html"), HTML_LEFT.as_bytes());
    write_file(
        &right_root.join("wrapped.html"),
        HTML_EQUIV_WRAPPED.as_bytes(),
    );
    write_file(
        &left_root.join("left-only.html"),
        b"<table id=\"only\"><tr><td>x</td></tr></table>",
    );
    stabilize_directory_mtimes(&left_root);
    stabilize_directory_mtimes(&right_root);

    let dir_resp = compare(&directory_request(
        "wh-dir-agree",
        &left_root,
        &right_root,
        Limits::default(),
    ));
    assert_eq!(dir_resp.schema_version, SCHEMA_VERSION);
    assert_eq!(dir_resp.format.as_deref(), Some("local_directory"));
    assert_eq!(dir_resp.status, ResponseStatus::Completed);
    assert!(dir_resp.read_only && !dir_resp.applicable);

    let report = report_of(&dir_resp);
    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.results_valid);
    assert!(report.drift.is_none());
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
    assert_eq!(report.entries.len(), 5);

    for (rel, format, adapter, left_bytes, right_bytes) in [
        (
            "report.xlsx",
            "xlsx",
            "xlsx-workbook/1",
            xlsx_base.as_slice(),
            xlsx_changed.as_slice(),
        ),
        (
            "reordered.xlsx",
            "xlsx",
            "xlsx-workbook/1",
            xlsx_base.as_slice(),
            xlsx_swapped.as_slice(),
        ),
        (
            "summary.html",
            "html_table",
            "html-table/1",
            HTML_LEFT.as_bytes(),
            HTML_VALUE_CHANGED.as_bytes(),
        ),
        (
            "wrapped.html",
            "html_table",
            "html-table/1",
            HTML_LEFT.as_bytes(),
            HTML_EQUIV_WRAPPED.as_bytes(),
        ),
    ] {
        let single_resp = compare(&sdk_request_bytes(
            &format!("single-{rel}"),
            Some(format),
            CompareMode::Semantic,
            rel,
            left_bytes,
            right_bytes,
        ));
        assert_eq!(single_resp.status, ResponseStatus::Completed, "{rel}");
        assert_dir_matches_single(
            compared(report, rel),
            pair_result(&single_resp),
            rel,
            adapter,
        );
    }

    match &entry(report, "left-only.html").outcome {
        PairOutcome::LeftOnly { is_dir } => assert!(!is_dir),
        other => panic!("expected LeftOnly for left-only.html, got {other:?}"),
    }

    // Tight read_bytes budget degrades cleanly to Partial without false equality.
    let tight = Limits {
        read_bytes: 1,
        ..Limits::default()
    };
    let budgeted = compare(&directory_request(
        "wh-dir-budget",
        &left_root,
        &right_root,
        tight,
    ));
    assert_budget_partial(
        &budgeted,
        &[
            "report.xlsx",
            "reordered.xlsx",
            "summary.html",
            "wrapped.html",
        ],
        "left-only.html",
    );
}

#[cfg(not(feature = "directory"))]
#[test]
fn workbook_html_directory_agrees_with_single_file_results() {
    let caps = capabilities();
    assert!(!caps.features.directory_inputs);
    let dir_req = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "wh-dir-disabled",
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        ),
        input: CompareInput::LocalDirectory {
            left_root: "C:/diff-sdk-wh-left-absent".to_string(),
            right_root: "C:/diff-sdk-wh-right-absent".to_string(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    };
    let resp = compare(&dir_req);
    assert_eq!(resp.status, ResponseStatus::Failed);
    match &resp.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
            assert_eq!(error.format.as_deref(), Some("local_directory"));
        }
        other => panic!("expected Error outcome, got {other:?}"),
    }

    let xlsx_base = build_xlsx(WORKBOOK_XML, SHEET1_XML, SHEET2_XML);
    let xlsx_changed = build_xlsx(WORKBOOK_XML, SHEET1_XML_B3_CHANGED, SHEET2_XML);
    let single_xlsx = compare(&sdk_request_bytes(
        "wh-disabled-xlsx",
        Some("xlsx"),
        CompareMode::Semantic,
        "report.xlsx",
        &xlsx_base,
        &xlsx_changed,
    ));
    assert_eq!(single_xlsx.status, ResponseStatus::Completed);
    assert_eq!(
        pair_result(&single_xlsx).adapter_version.as_deref(),
        Some("xlsx-workbook/1")
    );

    let single_html = compare(&sdk_request_bytes(
        "wh-disabled-html",
        Some("html_table"),
        CompareMode::Semantic,
        "summary.html",
        HTML_LEFT.as_bytes(),
        HTML_VALUE_CHANGED.as_bytes(),
    ));
    assert_eq!(single_html.status, ResponseStatus::Completed);
    assert_eq!(
        pair_result(&single_html).adapter_version.as_deref(),
        Some("html-table/1")
    );
}

// ===========================================================================
// Raster image (`image`) + Structured records (`records`) consumer tests
// ===========================================================================

#[test]
fn image_records_consumer_matches_capabilities_and_dispatches() {
    let caps = capabilities();
    for (id, adapter) in [
        ("image", "image-raster/1"),
        ("records", "structured-records/1"),
    ] {
        let format = format_capability(&caps, id);
        assert!(format.available, "format `{id}` must be available");
        assert_eq!(format.unavailable_reason, None);
        assert!(
            format.input_kinds.iter().any(|k| k == "inline"),
            "format `{id}` must accept inline inputs"
        );
        assert!(
            format.input_kinds.iter().any(|k| k == "files"),
            "format `{id}` must accept file inputs"
        );
        assert!(
            format.modes.iter().any(|m| m == "semantic"),
            "format `{id}` must accept semantic mode"
        );
        assert!(
            format.adapters.iter().any(|entry| entry == adapter),
            "format `{id}` must advertise `{adapter}`, got {:?}",
            format.adapters
        );
        assert!(adapter_capability(&caps, adapter).available);
    }

    let bmp_bottom_up = build_bmp24(1, 2, false, &[[0, 100, 200], [200, 0, 28]]);
    let bmp_top_down = build_bmp24(1, 2, true, &[[0, 100, 200], [200, 0, 28]]);
    let bmp_changed = build_bmp24(1, 2, false, &[[0, 100, 200], [250, 0, 28]]);

    for (format, scope, left, right, adapter) in [
        (
            "image",
            "frame.bmp",
            bmp_bottom_up.as_slice(),
            bmp_top_down.as_slice(),
            "image-raster/1",
        ),
        (
            "records",
            "settings.reg",
            REG_LEFT.as_bytes(),
            REG_REORDERED.as_bytes(),
            "structured-records/1",
        ),
    ] {
        let response = compare(&sdk_request_bytes(
            &format!("caps-{format}-semantic"),
            Some(format),
            CompareMode::Semantic,
            scope,
            left,
            right,
        ));
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some(format));
        let result = pair_result(&response);
        assert_eq!(result.validate(), Ok(()));
        assert_eq!(result.adapter_version.as_deref(), Some(adapter));
        assert!(result.semantic_adapter_invoked);
        assert_eq!(result.semantic.basis, Basis::Structured);
        assert_eq!(result.semantic.coverage, CoverageState::Complete);
        assert_eq!(result.coverage.state, CoverageState::Complete);
    }

    for (format, scope, left, right) in [
        (
            "image",
            "frame.bmp",
            bmp_bottom_up.as_slice(),
            bmp_changed.as_slice(),
        ),
        (
            "records",
            "settings.reg",
            REG_LEFT.as_bytes(),
            REG_CHANGED.as_bytes(),
        ),
    ] {
        let response = compare(&sdk_request_bytes(
            &format!("caps-{format}-exact"),
            Some(format),
            CompareMode::Exact,
            scope,
            left,
            right,
        ));
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some(format));
        let result = pair_result(&response);
        assert_eq!(result.validate(), Ok(()));
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.bytes.verdict, BytesVerdict::Different);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(result.semantic.basis, Basis::None);
        assert!(!result.semantic_adapter_invoked);
    }

    // Unknown explicit format is refused before execution.
    let unknown = compare(&sdk_request_bytes(
        "caps-unknown-webp",
        Some("webp"),
        CompareMode::Semantic,
        "photo.webp",
        b"RIFF",
        b"RIFF",
    ));
    assert_eq!(unknown.status, ResponseStatus::Failed);
    match &unknown.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
            assert_eq!(error.format.as_deref(), Some("webp"));
        }
        other => panic!("unexpected outcome {other:?}"),
    }
}

#[test]
fn image_records_failure_rejects_corrupt_bytes_never_equal() {
    let valid_bmp = build_bmp24(1, 2, false, &[[0, 100, 200], [200, 0, 28]]);
    let truncated_bmp = &valid_bmp[..valid_bmp.len() - 3];
    let unsupported_bmp = compressed_bmp_bytes();
    let garbage_img = b"not-an-image-header";

    let invalid_utf8_reg = b"[HKEY_LOCAL_MACHINE\\Software\\Test]\n\"K\"=\"\xff\xfe\"\n";
    let unparseable_reg = b"not a registry export or structured record";
    let empty_reg = b"";

    for allow_byte_fallback in [true, false] {
        let tag = if allow_byte_fallback {
            "fallback-on"
        } else {
            "fallback-off"
        };

        for (case, left, right) in [
            (
                "img-truncated-vs-valid",
                truncated_bmp,
                valid_bmp.as_slice(),
            ),
            ("img-identical-truncated", truncated_bmp, truncated_bmp),
            (
                "img-identical-compressed-bmp",
                unsupported_bmp.as_slice(),
                unsupported_bmp.as_slice(),
            ),
            (
                "img-identical-garbage",
                garbage_img.as_slice(),
                garbage_img.as_slice(),
            ),
        ] {
            let mut req = sdk_request_bytes(
                &format!("{case}-{tag}"),
                Some("image"),
                CompareMode::Semantic,
                "bad.bmp",
                left,
                right,
            );
            req.request.fallbacks = Fallbacks {
                allow_byte_fallback_on_decode_error: allow_byte_fallback,
            };
            let resp = compare(&req);
            assert_eq!(resp.format.as_deref(), Some("image"));
            assert_decode_failure_never_equal(
                &resp,
                left.len(),
                right.len(),
                &format!("{case}-{tag}"),
            );
        }

        for (case, left, right) in [
            (
                "rec-invalid-utf8-vs-valid",
                invalid_utf8_reg.as_slice(),
                REG_LEFT.as_bytes(),
            ),
            (
                "rec-identical-invalid-utf8",
                invalid_utf8_reg.as_slice(),
                invalid_utf8_reg.as_slice(),
            ),
            (
                "rec-identical-unparseable",
                unparseable_reg.as_slice(),
                unparseable_reg.as_slice(),
            ),
            (
                "rec-identical-empty",
                empty_reg.as_slice(),
                empty_reg.as_slice(),
            ),
        ] {
            let mut req = sdk_request_bytes(
                &format!("{case}-{tag}"),
                Some("records"),
                CompareMode::Semantic,
                "bad.reg",
                left,
                right,
            );
            req.request.fallbacks = Fallbacks {
                allow_byte_fallback_on_decode_error: allow_byte_fallback,
            };
            let resp = compare(&req);
            assert_eq!(resp.format.as_deref(), Some("records"));
            assert_decode_failure_never_equal(
                &resp,
                left.len(),
                right.len(),
                &format!("{case}-{tag}"),
            );
        }
    }

    // Valid wire JSON envelope carrying corrupt image bytes must fail cleanly.
    let envelope = serde_json::to_string(&sdk_request_bytes(
        "corrupt-img-wire",
        Some("image"),
        CompareMode::Semantic,
        "bad.bmp",
        truncated_bmp,
        &valid_bmp,
    ))
    .expect("serialize corrupt image request");
    let decoded = diff_sdk::wire::compare_json(&envelope);
    assert!(decoded.framing_ok);
    assert_eq!(
        decoded.value.request_id.as_deref(),
        Some("corrupt-img-wire")
    );
    assert_decode_failure_never_equal(
        &decoded.value,
        truncated_bmp.len(),
        valid_bmp.len(),
        "wire-image-corrupt",
    );
}

#[test]
fn image_records_sdk_preserves_raw_byte_verdict_and_positions() {
    // 1) Byte-different yet semantically equivalent pairs preserve BytesVerdict::Different.
    let bmp_bottom_up = build_bmp24(1, 2, false, &[[0, 100, 200], [200, 0, 28]]);
    let bmp_top_down = build_bmp24(1, 2, true, &[[0, 100, 200], [200, 0, 28]]);
    assert_ne!(bmp_bottom_up, bmp_top_down);

    let img_equiv = compare(&sdk_request_bytes(
        "img-orient-equiv",
        Some("image"),
        CompareMode::Semantic,
        "orient.bmp",
        &bmp_bottom_up,
        &bmp_top_down,
    ));
    assert_eq!(img_equiv.status, ResponseStatus::Completed);
    let img_equiv_res = pair_result(&img_equiv);
    assert_eq!(img_equiv_res.validate(), Ok(()));
    assert_eq!(
        img_equiv_res.adapter_version.as_deref(),
        Some("image-raster/1")
    );
    assert_eq!(img_equiv_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(img_equiv_res.bytes.basis, Basis::Bytewise);
    assert_eq!(img_equiv_res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(img_equiv_res.semantic.basis, Basis::Structured);
    assert_eq!(img_equiv_res.coverage.state, CoverageState::Complete);
    assert!(img_equiv_res.changes.is_empty());

    assert_ne!(REG_LEFT.as_bytes(), REG_REORDERED.as_bytes());
    let rec_equiv = compare(&sdk_request_bytes(
        "reg-reordered-equiv",
        Some("records"),
        CompareMode::Semantic,
        "reordered.reg",
        REG_LEFT.as_bytes(),
        REG_REORDERED.as_bytes(),
    ));
    assert_eq!(rec_equiv.status, ResponseStatus::Completed);
    let rec_equiv_res = pair_result(&rec_equiv);
    assert_eq!(rec_equiv_res.validate(), Ok(()));
    assert_eq!(
        rec_equiv_res.adapter_version.as_deref(),
        Some("structured-records/1")
    );
    assert_eq!(rec_equiv_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(rec_equiv_res.bytes.basis, Basis::Bytewise);
    assert_eq!(rec_equiv_res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(rec_equiv_res.semantic.basis, Basis::Structured);
    assert_eq!(rec_equiv_res.coverage.state, CoverageState::Complete);
    assert!(rec_equiv_res.changes.is_empty());

    // 2) Real pixel change locates the pixel coordinate and before/after values.
    let bmp_grid_left = build_bmp24(
        2,
        2,
        false,
        &[[10, 20, 30], [40, 50, 60], [70, 80, 90], [10, 20, 30]],
    );
    let bmp_grid_right = build_bmp24(
        2,
        2,
        false,
        &[[10, 20, 30], [40, 50, 60], [70, 80, 90], [250, 20, 30]],
    );
    let img_diff = compare(&sdk_request_bytes(
        "img-pixel-diff",
        Some("image"),
        CompareMode::Semantic,
        "pixels.bmp",
        &bmp_grid_left,
        &bmp_grid_right,
    ));
    assert_eq!(img_diff.status, ResponseStatus::Completed);
    let img_diff_res = pair_result(&img_diff);
    assert_eq!(img_diff_res.validate(), Ok(()));
    assert_eq!(img_diff_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(img_diff_res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(img_diff_res.semantic.basis, Basis::Structured);
    assert_eq!(img_diff_res.total_changes, Some(1));
    assert_eq!(img_diff_res.changes.len(), 1);
    let px_change = &img_diff_res.changes[0];
    assert_eq!(px_change.kind, ChangeKind::Changed);
    assert_eq!(px_change.importance, Importance::Major);
    assert_eq!(px_change.pointer.as_deref(), Some("pixel(1,1)"));
    assert_eq!(px_change.left_value.as_deref(), Some("[10, 20, 30, 255]"));
    assert_eq!(px_change.right_value.as_deref(), Some("[250, 20, 30, 255]"));

    // Size mismatch leaves uncovered pixels -> partial coverage, never Equivalent.
    let img_mismatch = compare(&sdk_request_bytes(
        "img-size-mismatch",
        Some("image"),
        CompareMode::Semantic,
        "mismatch.bmp",
        &bmp_bottom_up,
        &bmp_grid_left,
    ));
    let img_mismatch_res = pair_result(&img_mismatch);
    assert_eq!(img_mismatch_res.validate(), Ok(()));
    assert_ne!(
        img_mismatch_res.semantic.verdict,
        SemanticVerdict::Equivalent
    );
    assert_eq!(img_mismatch_res.coverage.state, CoverageState::Partial);

    // 3) Real registry record change locates the key/name and before/after values.
    let rec_diff = compare(&sdk_request_bytes(
        "reg-value-diff",
        Some("records"),
        CompareMode::Semantic,
        "settings.reg",
        REG_LEFT.as_bytes(),
        REG_CHANGED.as_bytes(),
    ));
    assert_eq!(rec_diff.status, ResponseStatus::Completed);
    let rec_diff_res = pair_result(&rec_diff);
    assert_eq!(rec_diff_res.validate(), Ok(()));
    assert_eq!(rec_diff_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(rec_diff_res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(rec_diff_res.semantic.basis, Basis::Structured);
    assert_eq!(rec_diff_res.total_changes, Some(1));
    assert_eq!(rec_diff_res.changes.len(), 1);
    let rec_change = &rec_diff_res.changes[0];
    assert_eq!(rec_change.kind, ChangeKind::Changed);
    assert_eq!(rec_change.importance, Importance::Major);
    assert_eq!(
        rec_change.pointer.as_deref(),
        Some("HKEY_LOCAL_MACHINE\\Software\\Example\\Version")
    );
    assert_eq!(
        rec_change.row_key.as_deref(),
        Some("HKEY_LOCAL_MACHINE\\Software\\Example\\Version")
    );
    assert_eq!(rec_change.left_type.as_deref(), Some("dword"));
    assert_eq!(rec_change.right_type.as_deref(), Some("dword"));
    assert_eq!(rec_change.left_value.as_deref(), Some("dword:00000001"));
    assert_eq!(rec_change.right_value.as_deref(), Some("dword:00000002"));
    if let Some(loc) = &rec_change.left {
        assert_span_bounds(REG_LEFT.len(), &loc.span, "records left span");
    }
    if let Some(loc) = &rec_change.right {
        assert_span_bounds(REG_CHANGED.len(), &loc.span, "records right span");
    }

    // 4) Preserved through JSON serde and JSONL event lifecycle.
    let serialized = serde_json::to_string(&img_equiv).expect("serialize image response");
    let round_tripped: CompareResponse =
        serde_json::from_str(&serialized).expect("deserialize image response");
    assert_eq!(round_tripped, img_equiv);
    let events = diff_sdk::wire::events_for_response(&rec_diff);
    assert_eq!(events.len(), 3);
    let lines: Vec<String> = events
        .iter()
        .map(|ev| serde_json::to_string(ev).expect("serialize event"))
        .collect();
    let rebuilt = diff_sdk::wire::reassemble_jsonl(&lines.join("\n")).expect("reassemble JSONL");
    assert_eq!(rebuilt, vec![rec_diff.clone()]);
    if let WireEvent::Item { response, .. } = &events[1] {
        let value = serde_json::to_value(response).expect("value");
        assert_eq!(value["read_only"], json!(true));
        assert_eq!(value["applicable"], json!(false));
        assert_eq!(
            value["outcome"]["result"]["adapter_version"],
            json!("structured-records/1")
        );
    } else {
        panic!("expected WireEvent::Item");
    }
}

#[cfg(feature = "directory")]
#[test]
fn image_records_directory_agrees_with_single_file_results() {
    use diff_sdk::scan::{DirectoryState, PairOutcome};
    use dir_support::*;

    let dir = TempDir::new("image-records");
    let left_root = dir.path().join("left");
    let right_root = dir.path().join("right");

    let bmp_bottom_up = build_bmp24(1, 2, false, &[[0, 100, 200], [200, 0, 28]]);
    let bmp_top_down = build_bmp24(1, 2, true, &[[0, 100, 200], [200, 0, 28]]);
    let bmp_grid_left = build_bmp24(
        2,
        2,
        false,
        &[[10, 20, 30], [40, 50, 60], [70, 80, 90], [10, 20, 30]],
    );
    let bmp_grid_right = build_bmp24(
        2,
        2,
        false,
        &[[10, 20, 30], [40, 50, 60], [70, 80, 90], [250, 20, 30]],
    );

    write_file(&left_root.join("diff.bmp"), &bmp_grid_left);
    write_file(&right_root.join("diff.bmp"), &bmp_grid_right);
    write_file(&left_root.join("same_orient.bmp"), &bmp_bottom_up);
    write_file(&right_root.join("same_orient.bmp"), &bmp_top_down);
    write_file(&left_root.join("config.reg"), REG_LEFT.as_bytes());
    write_file(&right_root.join("config.reg"), REG_CHANGED.as_bytes());
    write_file(&left_root.join("reordered.reg"), REG_LEFT.as_bytes());
    write_file(&right_root.join("reordered.reg"), REG_REORDERED.as_bytes());
    write_file(&left_root.join("left-only.reg"), REG_LEFT.as_bytes());
    stabilize_directory_mtimes(&left_root);
    stabilize_directory_mtimes(&right_root);

    let dir_resp = compare(&directory_request(
        "ir-dir-agree",
        &left_root,
        &right_root,
        Limits::default(),
    ));
    assert_eq!(dir_resp.schema_version, SCHEMA_VERSION);
    assert_eq!(dir_resp.format.as_deref(), Some("local_directory"));
    assert_eq!(dir_resp.status, ResponseStatus::Completed);
    assert!(dir_resp.read_only && !dir_resp.applicable);

    let report = report_of(&dir_resp);
    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.results_valid);
    assert!(report.drift.is_none());
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
    assert_eq!(report.entries.len(), 5);

    for (rel, format, adapter, left_bytes, right_bytes) in [
        (
            "diff.bmp",
            "image",
            "image-raster/1",
            bmp_grid_left.as_slice(),
            bmp_grid_right.as_slice(),
        ),
        (
            "same_orient.bmp",
            "image",
            "image-raster/1",
            bmp_bottom_up.as_slice(),
            bmp_top_down.as_slice(),
        ),
        (
            "config.reg",
            "records",
            "structured-records/1",
            REG_LEFT.as_bytes(),
            REG_CHANGED.as_bytes(),
        ),
        (
            "reordered.reg",
            "records",
            "structured-records/1",
            REG_LEFT.as_bytes(),
            REG_REORDERED.as_bytes(),
        ),
    ] {
        let single_resp = compare(&sdk_request_bytes(
            &format!("single-{rel}"),
            Some(format),
            CompareMode::Semantic,
            rel,
            left_bytes,
            right_bytes,
        ));
        assert_eq!(single_resp.status, ResponseStatus::Completed, "{rel}");
        assert_dir_matches_single(
            compared(report, rel),
            pair_result(&single_resp),
            rel,
            adapter,
        );
    }

    match &entry(report, "left-only.reg").outcome {
        PairOutcome::LeftOnly { is_dir } => assert!(!is_dir),
        other => panic!("expected LeftOnly for left-only.reg, got {other:?}"),
    }

    let tight = Limits {
        read_bytes: 1,
        ..Limits::default()
    };
    let budgeted = compare(&directory_request(
        "ir-dir-budget",
        &left_root,
        &right_root,
        tight,
    ));
    assert_budget_partial(
        &budgeted,
        &["diff.bmp", "same_orient.bmp", "config.reg", "reordered.reg"],
        "left-only.reg",
    );
}

#[cfg(not(feature = "directory"))]
#[test]
fn image_records_directory_agrees_with_single_file_results() {
    let caps = capabilities();
    assert!(!caps.features.directory_inputs);
    let dir_req = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "ir-dir-disabled",
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        ),
        input: CompareInput::LocalDirectory {
            left_root: "C:/diff-sdk-ir-left-absent".to_string(),
            right_root: "C:/diff-sdk-ir-right-absent".to_string(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    };
    let resp = compare(&dir_req);
    assert_eq!(resp.status, ResponseStatus::Failed);
    match &resp.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
            assert_eq!(error.format.as_deref(), Some("local_directory"));
        }
        other => panic!("expected Error outcome, got {other:?}"),
    }

    let bmp_left = build_bmp24(1, 2, false, &[[0, 100, 200], [200, 0, 28]]);
    let bmp_right = build_bmp24(1, 2, false, &[[0, 100, 200], [250, 0, 28]]);
    let single_img = compare(&sdk_request_bytes(
        "ir-disabled-img",
        Some("image"),
        CompareMode::Semantic,
        "diff.bmp",
        &bmp_left,
        &bmp_right,
    ));
    assert_eq!(single_img.status, ResponseStatus::Completed);
    assert_eq!(
        pair_result(&single_img).adapter_version.as_deref(),
        Some("image-raster/1")
    );

    let single_rec = compare(&sdk_request_bytes(
        "ir-disabled-rec",
        Some("records"),
        CompareMode::Semantic,
        "config.reg",
        REG_LEFT.as_bytes(),
        REG_CHANGED.as_bytes(),
    ));
    assert_eq!(single_rec.status, ResponseStatus::Completed);
    assert_eq!(
        pair_result(&single_rec).adapter_version.as_deref(),
        Some("structured-records/1")
    );
}
