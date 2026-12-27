//! Consumer integration tests for structured, tabular, and binary data
//! formats (`json`, `jsonl`, `xlsx`, `csv`, `parquet`, `sqlite`) through the
//! public `diff_sdk` surface.
//!
//! Covers capability advertisement parity, real semantic dispatch, shared
//! workbook/CSV numeric tolerance projection, raw byte-verdict preservation,
//! fail-closed decode/corruption handling, and single-file vs local-directory
//! agreement. All fixtures are deterministic in-memory payloads or temporary
//! test directories cleaned up on drop.

#![forbid(unsafe_code)]

use diff_formats::parquet_scan::{
    encode_parquet_bytes, CellDatum, ColKind, ColumnDef, CompressionKind, RowGroupInput,
};
use diff_formats::sqlite_snapshot::build_sqlite_snapshot_bytes;
use diff_sdk::{
    capabilities, compare, AdapterCapability, Basis, ByteInput, ByteSpan, BytesVerdict,
    CompareInput, CompareMode, CompareOutcome, CompareRequest, CompareResponse, CompareResult,
    CoverageState, CsvRules, ErrorCode, Fallbacks, FormatCapability, Importance, ResponseStatus,
    RunState, SdkErrorCode, SdkRequest, SemanticVerdict, SourceInput,
};

#[cfg(feature = "directory")]
use diff_sdk::scan::{DirectoryReport, DirectoryState, PairOutcome, PairReport};
#[cfg(feature = "directory")]
use diff_sdk::{GapReason, LimitKind, Limits, SCHEMA_VERSION};
#[cfg(feature = "directory")]
use std::path::{Path, PathBuf};
#[cfg(feature = "directory")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "directory")]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Common SDK request & assertion helpers
// ---------------------------------------------------------------------------

fn inline_utf8_request(
    id: &str,
    format: Option<&str>,
    mode: CompareMode,
    scope: &str,
    left: &str,
    right: &str,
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
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    }
}

fn inline_bytes_request(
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
        other => panic!("expected Pair outcome, got {other:?}"),
    }
}

fn format_capability<'a>(caps: &'a diff_sdk::Capabilities, id: &str) -> &'a FormatCapability {
    caps.formats
        .iter()
        .find(|entry| entry.id == id)
        .unwrap_or_else(|| panic!("capabilities must advertise format `{id}`"))
}

fn adapter_capability<'a>(caps: &'a diff_sdk::Capabilities, id: &str) -> &'a AdapterCapability {
    caps.adapters
        .iter()
        .find(|entry| entry.id == id)
        .unwrap_or_else(|| panic!("capabilities must advertise adapter `{id}`"))
}

fn assert_format_advertised(
    caps: &diff_sdk::Capabilities,
    format_id: &str,
    adapter_id: &str,
    expected_rules: &[&str],
) {
    let format = format_capability(caps, format_id);
    assert!(format.available, "format `{format_id}` must be available");
    assert_eq!(format.unavailable_reason, None);
    assert!(
        format.adapters.iter().any(|entry| entry == adapter_id),
        "format `{format_id}` must advertise `{adapter_id}`, got {:?}",
        format.adapters
    );
    for kind in ["inline", "files"] {
        assert!(
            format.input_kinds.iter().any(|entry| entry == kind),
            "format `{format_id}` must accept `{kind}`"
        );
    }
    for mode in ["quick", "exact", "semantic"] {
        assert!(
            format.modes.iter().any(|entry| entry == mode),
            "format `{format_id}` must support `{mode}`"
        );
    }
    for rule in expected_rules {
        assert!(
            format.rules.iter().any(|entry| entry == rule),
            "format `{format_id}` must advertise rule `{rule}`, got {:?}",
            format.rules
        );
    }
    assert!(
        adapter_capability(caps, adapter_id).available,
        "adapter `{adapter_id}` must be available"
    );
}

fn assert_span_slice(input: &str, span: &ByteSpan, expected: &str) {
    let start = span.start as usize;
    let end = span.end as usize;
    assert!(
        start <= end && end <= input.len(),
        "span [{start}, {end}) must fit inside {} bytes",
        input.len()
    );
    assert_eq!(
        &input.as_bytes()[start..end],
        expected.as_bytes(),
        "span [{start}, {end}) must slice back to {expected:?}"
    );
}

fn assert_fail_closed(response: &CompareResponse, expected_code: ErrorCode, context: &str) {
    assert_eq!(
        response.status,
        ResponseStatus::Failed,
        "{context}: failed comparison must report ResponseStatus::Failed, got {:?}",
        response.status
    );
    let result = pair_result(response);
    assert_eq!(result.validate(), Ok(()), "{context}: {result:?}");
    assert_eq!(result.state, RunState::Failed, "{context}: {result:?}");
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Unknown,
        "{context}: failed decode must never conclude"
    );
    assert_ne!(
        result.semantic.verdict,
        SemanticVerdict::Equivalent,
        "{context}: failure must never become equivalent"
    );
    assert_eq!(
        result.semantic.coverage,
        CoverageState::None,
        "{context}: {result:?}"
    );
    assert_eq!(
        result.coverage.state,
        CoverageState::Partial,
        "{context}: {result:?}"
    );
    assert!(result.changes.is_empty(), "{context}: {result:?}");
    assert!(
        result.errors.iter().any(|err| err.code == expected_code),
        "{context}: expected error {expected_code:?}, got {:?}",
        result.errors
    );
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust stored-ZIP (.xlsx) fixture builder
// ---------------------------------------------------------------------------

const ZIP_LOCAL_SIG: u32 = 0x0403_4b50;
const ZIP_CENTRAL_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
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

fn build_stored_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    struct EntryMeta {
        name: String,
        size: u32,
        crc: u32,
        offset: u32,
    }
    let mut out = Vec::new();
    let mut metas = Vec::with_capacity(members.len());
    for (name, content) in members {
        let offset = out.len() as u32;
        let crc = crc32_ieee(content);
        let size = content.len() as u32;
        let name_bytes = name.as_bytes();
        out.extend_from_slice(&ZIP_LOCAL_SIG.to_le_bytes());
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
        metas.push(EntryMeta {
            name: (*name).to_string(),
            size,
            crc,
            offset,
        });
    }
    let cd_start = out.len() as u32;
    for meta in &metas {
        out.extend_from_slice(&ZIP_CENTRAL_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&meta.crc.to_le_bytes());
        out.extend_from_slice(&meta.size.to_le_bytes());
        out.extend_from_slice(&meta.size.to_le_bytes());
        out.extend_from_slice(&(meta.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&meta.offset.to_le_bytes());
        out.extend_from_slice(meta.name.as_bytes());
    }
    let cd_size = (out.len() as u32) - cd_start;
    out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(metas.len() as u16).to_le_bytes());
    out.extend_from_slice(&(metas.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

const WB_NS: &str = r#"xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;
const WORKBOOK_TWO_SHEETS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="Sheet2" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
const WORKBOOK_TWO_SHEETS_SWAPPED: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet2" sheetId="2" r:id="rId2"/><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
const WORKBOOK_ONE_SHEET: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
const RELS_TWO_SHEETS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/></Relationships>"#;
const RELS_ONE_SHEET: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;

fn build_two_sheet_xlsx(sheet1_xml: &str, sheet2_xml: &str, swapped: bool) -> Vec<u8> {
    let wb = if swapped {
        WORKBOOK_TWO_SHEETS_SWAPPED
    } else {
        WORKBOOK_TWO_SHEETS
    };
    build_stored_zip(&[
        ("xl/workbook.xml", wb.as_bytes()),
        ("xl/_rels/workbook.xml.rels", RELS_TWO_SHEETS.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1_xml.as_bytes()),
        ("xl/worksheets/sheet2.xml", sheet2_xml.as_bytes()),
    ])
}

fn build_score_table_xlsx(id: &str, score: &str) -> Vec<u8> {
    let sheet1 = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c><c r="B1" t="inlineStr"><is><t>score</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>{id}</t></is></c><c r="B2"><v>{score}</v></c></row></sheetData></worksheet>"#
    );
    build_stored_zip(&[
        ("xl/workbook.xml", WORKBOOK_ONE_SHEET.as_bytes()),
        ("xl/_rels/workbook.xml.rels", RELS_ONE_SHEET.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
    ])
}

fn build_formula_xlsx(formula: &str, cached: Option<&str>) -> Vec<u8> {
    let cached_xml = match cached {
        Some(v) => format!(r#"<v>{v}</v>"#),
        None => String::new(),
    };
    let sheet1 = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><f>{formula}</f>{cached_xml}</c></row></sheetData></worksheet>"#
    );
    build_stored_zip(&[
        ("xl/workbook.xml", WORKBOOK_ONE_SHEET.as_bytes()),
        ("xl/_rels/workbook.xml.rels", RELS_ONE_SHEET.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
    ])
}

// ---------------------------------------------------------------------------
// Directory helpers (feature-gated cleanly so --no-default-features builds)
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
mod dir_support {
    use super::*;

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
                "diff-sdk-tabular-{label}-{}-{nonce}-{seq}",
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

    pub fn dir_request(
        id: &str,
        left: &Path,
        right: &Path,
        limits: Limits,
        csv_rules: Option<CsvRules>,
    ) -> SdkRequest {
        let mut req = CompareRequest::new(
            id,
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        )
        .with_limits(limits);
        if let Some(rules) = csv_rules {
            req = req.with_csv_rules(rules);
        }
        SdkRequest {
            format: None,
            request: req,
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
            .unwrap_or_else(|| panic!("missing directory entry `{rel}`"))
    }

    pub fn compared<'a>(report: &'a DirectoryReport, rel: &str) -> &'a CompareResult {
        match &entry(report, rel).outcome {
            PairOutcome::Compared { result, .. } => result,
            other => panic!("expected Compared for `{rel}`, got {other:?}"),
        }
    }

    pub fn assert_dir_matches_single(
        dir_result: &CompareResult,
        single: &CompareResult,
        rel: &str,
    ) {
        assert_eq!(dir_result.validate(), Ok(()), "{rel}");
        assert_eq!(dir_result.state, single.state, "{rel} state");
        assert_eq!(dir_result.bytes, single.bytes, "{rel} bytes");
        assert_eq!(dir_result.semantic, single.semantic, "{rel} semantic");
        assert_eq!(
            dir_result.adapter_version, single.adapter_version,
            "{rel} adapter_version"
        );
        assert_eq!(dir_result.coverage, single.coverage, "{rel} coverage");
        assert_eq!(dir_result.changes, single.changes, "{rel} changes");
        assert_eq!(dir_result.errors, single.errors, "{rel} errors");
    }

    pub fn assert_budget_stops_equivalence(
        left: &Path,
        right: &Path,
        rels: &[&str],
        csv_rules: Option<CsvRules>,
    ) {
        let tight = Limits {
            read_bytes: 1,
            ..Limits::default()
        };
        let budgeted = compare(&dir_request(
            "dir-budget-cap",
            left,
            right,
            tight,
            csv_rules,
        ));
        assert_eq!(budgeted.status, ResponseStatus::Partial);
        let report = report_of(&budgeted);
        assert_eq!(report.state, DirectoryState::Partial);
        assert_eq!(report.adapter_calls.total, 0);
        for rel in rels {
            let result = compared(report, rel);
            assert_eq!(result.state, RunState::Failed, "{rel}");
            assert_eq!(result.bytes.verdict, BytesVerdict::Unknown, "{rel}");
            assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown, "{rel}");
            assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
            assert_eq!(result.coverage.reason, Some(GapReason::LimitExceeded));
            assert!(result.errors.iter().any(|e| {
                e.code == ErrorCode::LimitExceeded && e.limit == Some(LimitKind::ReadBytes)
            }));
        }
    }
}

#[cfg(not(feature = "directory"))]
fn assert_directory_disabled_returns_unsupported(single_req: &SdkRequest) {
    let caps = capabilities();
    assert!(!caps.features.directory_inputs);
    let dir_fmt = format_capability(&caps, "local_directory");
    assert!(!dir_fmt.available);
    assert!(dir_fmt.unavailable_reason.is_some());

    let dir_req = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "dir-disabled",
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        ),
        input: CompareInput::LocalDirectory {
            left_root: "missing-left-dir".to_string(),
            right_root: "missing-right-dir".to_string(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    };
    let response = compare(&dir_req);
    assert_eq!(response.status, ResponseStatus::Failed);
    match &response.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
            assert_eq!(error.format.as_deref(), Some("local_directory"));
        }
        other => panic!("expected UnsupportedFormat error, got {other:?}"),
    }

    let single = compare(single_req);
    assert_eq!(single.status, ResponseStatus::Completed);
}

// ===========================================================================
// Group 1: JSON + JSONL
// ===========================================================================

#[test]
fn json_jsonl_consumer_matches_capabilities_and_dispatches() {
    let caps = capabilities();
    assert_format_advertised(&caps, "json", "json-tree/1", &[]);
    assert_format_advertised(&caps, "jsonl", "jsonl-records/1", &[]);

    let json_resp = compare(&inline_utf8_request(
        "json-dispatch",
        Some("json"),
        CompareMode::Semantic,
        "doc.json",
        r#"{"a":1,"b":"ok"}"#,
        r#"{"b":"ok","a":1}"#,
    ));
    assert_eq!(json_resp.status, ResponseStatus::Completed);
    assert_eq!(json_resp.format.as_deref(), Some("json"));
    let json_res = pair_result(&json_resp);
    assert_eq!(json_res.validate(), Ok(()));
    assert_eq!(json_res.adapter_version.as_deref(), Some("json-tree/1"));
    assert!(json_res.semantic_adapter_invoked);
    assert_eq!(json_res.semantic.basis, Basis::Structured);
    assert_eq!(json_res.semantic.verdict, SemanticVerdict::Equivalent);

    let jsonl_resp = compare(&inline_utf8_request(
        "jsonl-dispatch",
        Some("jsonl"),
        CompareMode::Semantic,
        "stream.jsonl",
        "{\"id\":\"1\",\"a\":1,\"b\":2}\n",
        "{\"id\":\"1\",\"b\":2,\"a\":1}",
    ));
    assert_eq!(jsonl_resp.status, ResponseStatus::Completed);
    assert_eq!(jsonl_resp.format.as_deref(), Some("jsonl"));
    let jsonl_res = pair_result(&jsonl_resp);
    assert_eq!(jsonl_res.validate(), Ok(()));
    assert_eq!(
        jsonl_res.adapter_version.as_deref(),
        Some("jsonl-records/1")
    );
    assert!(jsonl_res.semantic_adapter_invoked);
    assert_eq!(jsonl_res.semantic.basis, Basis::Structured);
    assert_eq!(jsonl_res.semantic.verdict, SemanticVerdict::Equivalent);

    let exact_jsonl = compare(&inline_utf8_request(
        "jsonl-exact",
        Some("jsonl"),
        CompareMode::Exact,
        "stream.jsonl",
        "{\"id\":\"1\"}\n",
        "{\"id\":\"2\"}\n",
    ));
    assert_eq!(exact_jsonl.status, ResponseStatus::Completed);
    let exact_res = pair_result(&exact_jsonl);
    assert_eq!(exact_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(exact_res.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(exact_res.semantic.basis, Basis::None);

    let bad_fmt = compare(&inline_utf8_request(
        "unknown-fmt",
        Some("yaml"),
        CompareMode::Semantic,
        "bad.yaml",
        "a: 1\n",
        "a: 1\n",
    ));
    assert_eq!(bad_fmt.status, ResponseStatus::Failed);
    match &bad_fmt.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
        }
        other => panic!("expected UnsupportedFormat, got {other:?}"),
    }
}

#[test]
fn json_jsonl_failure_isolates_corrupt_inputs_never_equal() {
    for allow_fallback in [true, false] {
        let mut req = inline_utf8_request(
            "bad-json",
            Some("json"),
            CompareMode::Semantic,
            "bad.json",
            r#"{"a":"#,
            r#"{"a":1}"#,
        );
        req.request.fallbacks = Fallbacks {
            allow_byte_fallback_on_decode_error: allow_fallback,
        };
        let resp = compare(&req);
        assert_fail_closed(&resp, ErrorCode::DecodeError, "malformed json");
    }

    let broken_jsonl = "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",broken\n{\"id\":\"3\",\"v\":3}\n";
    let valid_jsonl = "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":2}\n{\"id\":\"3\",\"v\":3}\n";
    let resp = compare(&inline_utf8_request(
        "bad-jsonl-line",
        Some("jsonl"),
        CompareMode::Semantic,
        "bad.jsonl",
        broken_jsonl,
        valid_jsonl,
    ));
    assert_fail_closed(&resp, ErrorCode::DecodeError, "corrupt jsonl line");

    let mut invalid_utf8 = b"{\"id\":\"1\",\"v\":1}\n".to_vec();
    invalid_utf8.extend_from_slice(b"\xff\xfe\xfa\n");
    let utf8_resp = compare(&inline_bytes_request(
        "bad-jsonl-utf8",
        Some("jsonl"),
        CompareMode::Semantic,
        "utf8.jsonl",
        &invalid_utf8,
        b"{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":2}\n",
    ));
    assert_fail_closed(&utf8_resp, ErrorCode::DecodeError, "invalid utf8 jsonl");
}

#[test]
fn json_jsonl_sdk_preserves_byte_verdict_and_spans() {
    // Reordered JSON: semantic equivalent, byte layer different.
    let reordered_json = compare(&inline_utf8_request(
        "json-reordered",
        Some("json"),
        CompareMode::Semantic,
        "order.json",
        r#"{"a/b": 1, "k": "v"}"#,
        r#"{"k":"v","a/b":1}"#,
    ));
    let json_res = pair_result(&reordered_json);
    assert_eq!(json_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(json_res.bytes.basis, Basis::Bytewise);
    assert_eq!(json_res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(json_res.semantic.basis, Basis::Structured);

    // Escaped pointer & typed spans for JSON.
    let left_json = r#"{"obj":{"a/b~c":1},"keep":"x"}"#;
    let right_json = r#"{"keep":"x","obj":{"a/b~c":"1"}}"#;
    let diff_json = compare(&inline_utf8_request(
        "json-escaped-pointer",
        Some("json"),
        CompareMode::Semantic,
        "escaped.json",
        left_json,
        right_json,
    ));
    let diff_res = pair_result(&diff_json);
    assert_eq!(diff_res.validate(), Ok(()));
    assert_eq!(diff_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(diff_res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(diff_res.changes.len(), 1);
    let ch = &diff_res.changes[0];
    assert_eq!(ch.pointer.as_deref(), Some("/obj/a~1b~0c"));
    assert_eq!(ch.left_type.as_deref(), Some("number"));
    assert_eq!(ch.right_type.as_deref(), Some("string"));
    assert_span_slice(left_json, &ch.left.as_ref().expect("left").span, "1");
    assert_span_slice(right_json, &ch.right.as_ref().expect("right").span, "\"1\"");

    // Reordered JSONL line: semantic equivalent, byte layer different.
    let reordered_jsonl = compare(&inline_utf8_request(
        "jsonl-reordered",
        Some("jsonl"),
        CompareMode::Semantic,
        "order.jsonl",
        "{\"id\":\"1\",\"x\":1,\"y\":2}\n",
        "{\"y\":2,\"x\":1,\"id\":\"1\"}",
    ));
    let jr_res = pair_result(&reordered_jsonl);
    assert_eq!(jr_res.validate(), Ok(()));
    assert_eq!(jr_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(jr_res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(jr_res.semantic.basis, Basis::Structured);
    assert_eq!(jr_res.adapter_version.as_deref(), Some("jsonl-records/1"));

    // Modified JSONL record on line 2 carries record pointer, row_key, and spans.
    let left_jsonl = "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":10}\n";
    let right_jsonl = "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":99}\n";
    let diff_jsonl = compare(&inline_utf8_request(
        "jsonl-diff",
        Some("jsonl"),
        CompareMode::Semantic,
        "diff.jsonl",
        left_jsonl,
        right_jsonl,
    ));
    let dj_res = pair_result(&diff_jsonl);
    assert_eq!(dj_res.validate(), Ok(()));
    assert_eq!(dj_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(dj_res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(dj_res.semantic.basis, Basis::Structured);
    assert_eq!(dj_res.changes.len(), 1);
    let jch = &dj_res.changes[0];
    assert_eq!(jch.pointer.as_deref(), Some("record/2"));
    assert_eq!(jch.row_key.as_deref(), Some("2"));
    let left_loc = jch.left.as_ref().expect("left location");
    let right_loc = jch.right.as_ref().expect("right location");
    assert_eq!(left_loc.line, Some(2));
    assert_eq!(right_loc.line, Some(2));
    assert_span_slice(left_jsonl, &left_loc.span, "{\"id\":\"2\",\"v\":10}");
    assert_span_slice(right_jsonl, &right_loc.span, "{\"id\":\"2\",\"v\":99}");

    // Wire JSONL lifecycle round-trip preserves JSONL data response verbatim.
    let events = diff_sdk::wire::events_for_response(&diff_jsonl);
    let lines: Vec<String> = events
        .iter()
        .map(|ev| serde_json::to_string(ev).expect("serialize event"))
        .collect();
    let rebuilt = diff_sdk::wire::reassemble_jsonl(&lines.join("\n")).expect("reassemble");
    assert_eq!(rebuilt, vec![diff_jsonl]);
}

#[test]
fn json_jsonl_directory_agrees_with_single_file_results() {
    #[cfg(feature = "directory")]
    {
        use dir_support::*;
        let temp = TempDir::new("json-jsonl");
        let left = temp.path().join("left");
        let right = temp.path().join("right");

        let json_l = r#"{"id":"a","a/b":1}"#;
        let json_r = r#"{"a/b":"1","id":"a"}"#;
        let jsonl_l = "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":10}\n";
        let jsonl_r = "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":99}\n";
        let ndjson_l = "{\"id\":\"1\",\"k\":\"a\"}\n";
        let ndjson_r = "{\"k\":\"a\",\"id\":\"1\"}";

        write_file(&left.join("doc.json"), json_l.as_bytes());
        write_file(&right.join("doc.json"), json_r.as_bytes());
        write_file(&left.join("stream.jsonl"), jsonl_l.as_bytes());
        write_file(&right.join("stream.jsonl"), jsonl_r.as_bytes());
        write_file(&left.join("events.ndjson"), ndjson_l.as_bytes());
        write_file(&right.join("events.ndjson"), ndjson_r.as_bytes());
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);

        let dir_resp = compare(&dir_request(
            "dir-json-jsonl",
            &left,
            &right,
            Limits::default(),
            None,
        ));
        assert_eq!(dir_resp.schema_version, SCHEMA_VERSION);
        assert_eq!(dir_resp.status, ResponseStatus::Completed);
        let report = report_of(&dir_resp);
        assert_eq!(report.state, DirectoryState::Complete);
        assert!(report.results_valid);

        let single_json = compare(&inline_utf8_request(
            "single-doc-json",
            Some("json"),
            CompareMode::Semantic,
            "doc.json",
            json_l,
            json_r,
        ));
        let single_jsonl = compare(&inline_utf8_request(
            "single-stream-jsonl",
            Some("jsonl"),
            CompareMode::Semantic,
            "stream.jsonl",
            jsonl_l,
            jsonl_r,
        ));
        let single_ndjson = compare(&inline_utf8_request(
            "single-events-ndjson",
            Some("jsonl"),
            CompareMode::Semantic,
            "events.ndjson",
            ndjson_l,
            ndjson_r,
        ));

        assert_dir_matches_single(
            compared(report, "doc.json"),
            pair_result(&single_json),
            "doc.json",
        );
        assert_dir_matches_single(
            compared(report, "stream.jsonl"),
            pair_result(&single_jsonl),
            "stream.jsonl",
        );
        assert_dir_matches_single(
            compared(report, "events.ndjson"),
            pair_result(&single_ndjson),
            "events.ndjson",
        );

        assert_budget_stops_equivalence(
            &left,
            &right,
            &["doc.json", "stream.jsonl", "events.ndjson"],
            None,
        );
    }
    #[cfg(not(feature = "directory"))]
    {
        let single = inline_utf8_request(
            "single-jsonl-nodir",
            Some("jsonl"),
            CompareMode::Semantic,
            "stream.jsonl",
            "{\"id\":\"1\"}\n",
            "{\"id\":\"1\"}\n",
        );
        assert_directory_disabled_returns_unsupported(&single);
    }
}

// ===========================================================================
// Group 2: XLSX + CSV with shared numeric tolerance / column rules
// ===========================================================================

#[test]
fn xlsx_csv_consumer_matches_capabilities_and_shared_rules() {
    let caps = capabilities();
    assert_format_advertised(&caps, "xlsx", "xlsx-workbook/1", &["csv", "compound_csv"]);
    assert_format_advertised(&caps, "csv", "csv-table/1", &["csv"]);

    // Standalone XLSX with swapped sheet tabs -> Equivalent, Basis::Structured.
    let s1 = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>"#
    );
    let s2 = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><v>2</v></c></row></sheetData></worksheet>"#
    );
    let wb_left = build_two_sheet_xlsx(&s1, &s2, false);
    let wb_right = build_two_sheet_xlsx(&s1, &s2, true);
    let standalone_resp = compare(&inline_bytes_request(
        "xlsx-standalone",
        Some("xlsx"),
        CompareMode::Semantic,
        "book.xlsx",
        &wb_left,
        &wb_right,
    ));
    assert_eq!(standalone_resp.status, ResponseStatus::Completed);
    let standalone_res = pair_result(&standalone_resp);
    assert_eq!(standalone_res.validate(), Ok(()));
    assert_eq!(
        standalone_res.adapter_version.as_deref(),
        Some("xlsx-workbook/1")
    );
    assert_eq!(standalone_res.semantic.basis, Basis::Structured);
    assert_eq!(standalone_res.semantic.verdict, SemanticVerdict::Equivalent);

    // XLSX + rules.csv tolerance -> Equivalent, Basis::CsvCells.
    let shared_rules = CsvRules::decimal_score("id", "score", "0.05");
    let wb_tol_l = build_score_table_xlsx("1", "10.00");
    let wb_tol_r = build_score_table_xlsx("1", "10.04");
    let mut xlsx_rules_req = inline_bytes_request(
        "xlsx-with-csv-rules",
        Some("xlsx"),
        CompareMode::Semantic,
        "scores.xlsx",
        &wb_tol_l,
        &wb_tol_r,
    );
    xlsx_rules_req.request = xlsx_rules_req.request.with_csv_rules(shared_rules.clone());
    let xlsx_rules_resp = compare(&xlsx_rules_req);
    assert_eq!(xlsx_rules_resp.status, ResponseStatus::Completed);
    assert_eq!(xlsx_rules_resp.format.as_deref(), Some("xlsx"));
    let xlsx_rules_res = pair_result(&xlsx_rules_resp);
    assert_eq!(xlsx_rules_res.validate(), Ok(()));
    assert_eq!(
        xlsx_rules_res.adapter_version.as_deref(),
        Some("xlsx-workbook/1")
    );
    assert_eq!(xlsx_rules_res.semantic.basis, Basis::CsvCells);
    assert_eq!(xlsx_rules_res.semantic.verdict, SemanticVerdict::Equivalent);

    // Cross-format XLSX vs CSV under the same rules.csv tolerance.
    let csv_right = b"id,score\n1,10.04\n";
    let mut cross_req = inline_bytes_request(
        "xlsx-vs-csv-rules",
        Some("xlsx"),
        CompareMode::Semantic,
        "cross.xlsx",
        &wb_tol_l,
        csv_right,
    );
    cross_req.request = cross_req.request.with_csv_rules(shared_rules.clone());
    let cross_resp = compare(&cross_req);
    assert_eq!(cross_resp.status, ResponseStatus::Completed);
    let cross_res = pair_result(&cross_resp);
    assert_eq!(cross_res.validate(), Ok(()));
    assert_eq!(cross_res.semantic.basis, Basis::CsvCells);
    assert_eq!(cross_res.semantic.verdict, SemanticVerdict::Equivalent);

    // Legacy CSV under the identical rules.csv tolerance.
    let mut csv_req = inline_utf8_request(
        "csv-with-rules",
        Some("csv"),
        CompareMode::Semantic,
        "scores.csv",
        "id,score\n1,10.00\n",
        "id,score\n1,10.04\n",
    );
    csv_req.request = csv_req.request.with_csv_rules(shared_rules);
    let csv_resp = compare(&csv_req);
    assert_eq!(csv_resp.status, ResponseStatus::Completed);
    let csv_res = pair_result(&csv_resp);
    assert_eq!(csv_res.validate(), Ok(()));
    assert_eq!(csv_res.adapter_version.as_deref(), Some("csv-table/1"));
    assert_eq!(csv_res.semantic.basis, Basis::CsvCells);
    assert_eq!(csv_res.semantic.verdict, SemanticVerdict::Equivalent);
}

#[test]
fn xlsx_csv_failure_rejects_corrupt_archives_and_uncovered_formulas() {
    let valid_wb = build_score_table_xlsx("1", "10.00");

    // Corrupt non-ZIP bytes fail closed.
    let corrupt_resp = compare(&inline_bytes_request(
        "xlsx-corrupt",
        Some("xlsx"),
        CompareMode::Semantic,
        "bad.xlsx",
        b"not a zip archive",
        &valid_wb,
    ));
    assert_fail_closed(&corrupt_resp, ErrorCode::DecodeError, "corrupt xlsx");

    // Empty ZIP missing required xl/workbook.xml fails closed.
    let empty_zip = build_stored_zip(&[]);
    let missing_part_resp = compare(&inline_bytes_request(
        "xlsx-empty-zip",
        Some("xlsx"),
        CompareMode::Semantic,
        "empty.xlsx",
        &empty_zip,
        &valid_wb,
    ));
    assert_fail_closed(
        &missing_part_resp,
        ErrorCode::DecodeError,
        "missing workbook part",
    );

    // Uncovered formulas without cached values must NEVER be claimed equivalent.
    let formula_l = build_formula_xlsx("SUM(B1:B2)", None);
    let formula_r = build_formula_xlsx("A1+1", None);
    let formula_resp = compare(&inline_bytes_request(
        "xlsx-uncovered-formula",
        Some("xlsx"),
        CompareMode::Semantic,
        "formula.xlsx",
        &formula_l,
        &formula_r,
    ));
    let formula_res = pair_result(&formula_resp);
    assert_eq!(formula_res.validate(), Ok(()));
    assert_eq!(
        formula_res.semantic.verdict,
        SemanticVerdict::Unknown,
        "uncovered formulas must leave semantic verdict unknown"
    );
    assert_ne!(
        formula_res.semantic.verdict,
        SemanticVerdict::Equivalent,
        "uncovered formulas must never claim equivalence"
    );
    assert_eq!(formula_res.semantic.coverage, CoverageState::Partial);
    assert_eq!(formula_res.coverage.state, CoverageState::Partial);

    // Duplicate CSV key under rules.csv fails closed with AmbiguousKey.
    let mut dup_csv_req = inline_utf8_request(
        "csv-dup-key",
        Some("csv"),
        CompareMode::Semantic,
        "dup.csv",
        "id,score\n1,10.00\n1,10.02\n",
        "id,score\n1,10.00\n",
    );
    dup_csv_req.request = dup_csv_req
        .request
        .with_csv_rules(CsvRules::decimal_score("id", "score", "0.05"));
    let dup_resp = compare(&dup_csv_req);
    assert_eq!(dup_resp.status, ResponseStatus::Failed);
    let dup_res = pair_result(&dup_resp);
    assert_eq!(dup_res.state, RunState::Failed);
    assert_eq!(dup_res.semantic.verdict, SemanticVerdict::Unknown);
    assert!(dup_res
        .errors
        .iter()
        .any(|err| err.code == ErrorCode::AmbiguousKey));
}

#[test]
fn xlsx_csv_sdk_preserves_byte_verdict_and_tolerance_verdict() {
    let rules = CsvRules::decimal_score("id", "score", "0.05");

    // 1. Standalone XLSX cell change locates Sheet1!B3 while preserving byte verdict.
    let s1_l = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><v>1</v></c></row><row r="3"><c r="B3"><v>42</v></c></row></sheetData></worksheet>"#
    );
    let s1_r = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><v>1</v></c></row><row r="3"><c r="B3"><v>43</v></c></row></sheetData></worksheet>"#
    );
    let s2 = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><v>9</v></c></row></sheetData></worksheet>"#
    );
    let cell_diff_resp = compare(&inline_bytes_request(
        "xlsx-b3-diff",
        Some("xlsx"),
        CompareMode::Semantic,
        "cell.xlsx",
        &build_two_sheet_xlsx(&s1_l, &s2, false),
        &build_two_sheet_xlsx(&s1_r, &s2, false),
    ));
    let cell_res = pair_result(&cell_diff_resp);
    assert_eq!(cell_res.validate(), Ok(()));
    assert_eq!(cell_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(cell_res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(cell_res.semantic.basis, Basis::Structured);
    assert_eq!(cell_res.changes.len(), 1);
    let cell_ch = &cell_res.changes[0];
    assert_eq!(cell_ch.importance, Importance::Major);
    assert_eq!(cell_ch.pointer.as_deref(), Some("Sheet1!B3"));
    assert_eq!(cell_ch.column.as_deref(), Some("B3"));
    assert_eq!(cell_ch.left_value.as_deref(), Some("42"));
    assert_eq!(cell_ch.right_value.as_deref(), Some("43"));

    // 2. XLSX + rules.csv within tolerance -> Equivalent (Different bytes, 0 Major).
    let mut xlsx_within = inline_bytes_request(
        "xlsx-tol-within",
        Some("xlsx"),
        CompareMode::Semantic,
        "tol.xlsx",
        &build_score_table_xlsx("1", "10.00"),
        &build_score_table_xlsx("1", "10.05"),
    );
    xlsx_within.request = xlsx_within.request.with_csv_rules(rules.clone());
    let xw_resp = compare(&xlsx_within);
    let xw_res = pair_result(&xw_resp);
    assert_eq!(xw_res.validate(), Ok(()));
    assert_eq!(xw_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(xw_res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(xw_res.semantic.basis, Basis::CsvCells);
    assert!(xw_res
        .changes
        .iter()
        .all(|c| c.importance == Importance::Minor));

    // 3. XLSX + rules.csv exceeding tolerance -> Different with Major change.
    let mut xlsx_over = inline_bytes_request(
        "xlsx-tol-over",
        Some("xlsx"),
        CompareMode::Semantic,
        "tol.xlsx",
        &build_score_table_xlsx("1", "10.00"),
        &build_score_table_xlsx("1", "10.06"),
    );
    xlsx_over.request = xlsx_over.request.with_csv_rules(rules.clone());
    let xo_resp = compare(&xlsx_over);
    let xo_res = pair_result(&xo_resp);
    assert_eq!(xo_res.validate(), Ok(()));
    assert_eq!(xo_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(xo_res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(xo_res.semantic.basis, Basis::CsvCells);
    assert_eq!(xo_res.changes.len(), 1);
    let xo_ch = &xo_res.changes[0];
    assert_eq!(xo_ch.importance, Importance::Major);
    assert_eq!(xo_ch.row_key.as_deref(), Some("1"));
    assert_eq!(xo_ch.column.as_deref(), Some("score"));
    assert_eq!(xo_ch.pointer.as_deref(), Some("score[1]"));
    assert_eq!(xo_ch.left_value.as_deref(), Some("10.00"));
    assert_eq!(xo_ch.right_value.as_deref(), Some("10.06"));

    // 4. CSV + identical rules.csv agrees on both tolerance outcomes.
    let mut csv_within = inline_utf8_request(
        "csv-tol-within",
        Some("csv"),
        CompareMode::Semantic,
        "tol.csv",
        "id,score\n1,10.00\n",
        "id,score\n1,10.05\n",
    );
    csv_within.request = csv_within.request.with_csv_rules(rules.clone());
    let cw_resp = compare(&csv_within);
    let cw_res = pair_result(&cw_resp);
    assert_eq!(cw_res.validate(), Ok(()));
    assert_eq!(cw_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(cw_res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(cw_res.semantic.basis, Basis::CsvCells);
    assert_eq!(cw_res.changes.len(), 1);
    assert_eq!(cw_res.changes[0].importance, Importance::Minor);

    let mut csv_over = inline_utf8_request(
        "csv-tol-over",
        Some("csv"),
        CompareMode::Semantic,
        "tol.csv",
        "id,score\n1,10.00\n",
        "id,score\n1,10.06\n",
    );
    csv_over.request = csv_over.request.with_csv_rules(rules);
    let co_resp = compare(&csv_over);
    let co_res = pair_result(&co_resp);
    assert_eq!(co_res.validate(), Ok(()));
    assert_eq!(co_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(co_res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(co_res.semantic.basis, Basis::CsvCells);
    assert_eq!(co_res.changes.len(), 1);
    assert_eq!(co_res.changes[0].importance, Importance::Major);
    assert_eq!(co_res.changes[0].row_key.as_deref(), Some("1"));
    assert_eq!(co_res.changes[0].column.as_deref(), Some("score"));
}

#[test]
fn xlsx_csv_directory_agrees_with_single_file_results() {
    #[cfg(feature = "directory")]
    {
        use dir_support::*;
        let temp = TempDir::new("xlsx-csv");
        let left = temp.path().join("left");
        let right = temp.path().join("right");

        let rules = CsvRules::decimal_score("id", "score", "0.05");
        let wb_l = build_score_table_xlsx("1", "10.00");
        let wb_r = build_score_table_xlsx("1", "10.06");
        let csv_l = "id,score\n1,10.00\n";
        let csv_r = "id,score\n1,10.06\n";

        write_file(&left.join("sheet.xlsx"), &wb_l);
        write_file(&right.join("sheet.xlsx"), &wb_r);
        write_file(&left.join("scores.csv"), csv_l.as_bytes());
        write_file(&right.join("scores.csv"), csv_r.as_bytes());
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);

        let dir_resp = compare(&dir_request(
            "dir-xlsx-csv",
            &left,
            &right,
            Limits::default(),
            Some(rules.clone()),
        ));
        assert_eq!(dir_resp.schema_version, SCHEMA_VERSION);
        assert_eq!(dir_resp.status, ResponseStatus::Completed);
        let report = report_of(&dir_resp);
        assert_eq!(report.state, DirectoryState::Complete);
        assert!(report.results_valid);

        let mut single_xlsx_req = inline_bytes_request(
            "single-xlsx",
            Some("xlsx"),
            CompareMode::Semantic,
            "sheet.xlsx",
            &wb_l,
            &wb_r,
        );
        single_xlsx_req.request = single_xlsx_req.request.with_csv_rules(rules.clone());
        let single_xlsx = compare(&single_xlsx_req);

        let mut single_csv_req = inline_utf8_request(
            "single-csv",
            Some("csv"),
            CompareMode::Semantic,
            "scores.csv",
            csv_l,
            csv_r,
        );
        single_csv_req.request = single_csv_req.request.with_csv_rules(rules.clone());
        let single_csv = compare(&single_csv_req);

        assert_dir_matches_single(
            compared(report, "sheet.xlsx"),
            pair_result(&single_xlsx),
            "sheet.xlsx",
        );
        assert_dir_matches_single(
            compared(report, "scores.csv"),
            pair_result(&single_csv),
            "scores.csv",
        );

        assert_budget_stops_equivalence(&left, &right, &["sheet.xlsx", "scores.csv"], Some(rules));
    }
    #[cfg(not(feature = "directory"))]
    {
        let single = inline_bytes_request(
            "single-xlsx-nodir",
            Some("xlsx"),
            CompareMode::Semantic,
            "book.xlsx",
            &build_score_table_xlsx("1", "10.00"),
            &build_score_table_xlsx("1", "10.00"),
        );
        assert_directory_disabled_returns_unsupported(&single);
    }
}

// ===========================================================================
// Group 3: Parquet + SQLite
// ===========================================================================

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
    ]
}

fn parquet_row(id: &str, val: i64) -> Vec<CellDatum> {
    vec![CellDatum::Text(id.to_string()), CellDatum::Int64(val)]
}

fn encode_sample_parquet(groups: &[RowGroupInput]) -> Vec<u8> {
    encode_parquet_bytes(&parquet_schema(), groups).expect("valid parquet fixture")
}

#[test]
fn parquet_sqlite_consumer_matches_capabilities_and_dispatches() {
    let caps = capabilities();
    assert_format_advertised(&caps, "parquet", "parquet-scan/1", &["csv", "compound_csv"]);
    assert_format_advertised(
        &caps,
        "sqlite",
        "sqlite-snapshot/1",
        &["csv", "compound_csv"],
    );

    // Parquet: reordered row groups & gzip vs uncompressed -> Equivalent.
    let g1_raw = RowGroupInput {
        partition_path: Some("p1".to_string()),
        codec: CompressionKind::Uncompressed,
        rows: vec![parquet_row("a", 1), parquet_row("b", 2)],
    };
    let g2_gz = RowGroupInput {
        partition_path: Some("p2".to_string()),
        codec: CompressionKind::Gzip,
        rows: vec![parquet_row("c", 3)],
    };
    let g1_gz = RowGroupInput {
        partition_path: Some("p1".to_string()),
        codec: CompressionKind::Gzip,
        rows: g1_raw.rows.clone(),
    };
    let g2_raw = RowGroupInput {
        partition_path: Some("p2".to_string()),
        codec: CompressionKind::Uncompressed,
        rows: g2_gz.rows.clone(),
    };
    let pq_left = encode_sample_parquet(&[g1_raw, g2_gz]);
    let pq_right = encode_sample_parquet(&[g2_raw, g1_gz]);

    let pq_resp = compare(&inline_bytes_request(
        "parquet-dispatch",
        Some("parquet"),
        CompareMode::Semantic,
        "data.parquet",
        &pq_left,
        &pq_right,
    ));
    assert_eq!(pq_resp.status, ResponseStatus::Completed);
    assert_eq!(pq_resp.format.as_deref(), Some("parquet"));
    let pq_res = pair_result(&pq_resp);
    assert_eq!(pq_res.validate(), Ok(()));
    assert_eq!(pq_res.adapter_version.as_deref(), Some("parquet-scan/1"));
    assert!(pq_res.semantic_adapter_invoked);
    assert_eq!(pq_res.semantic.basis, Basis::Structured);
    assert_eq!(pq_res.semantic.verdict, SemanticVerdict::Equivalent);

    // SQLite: reordered rows in B-tree leaf page -> Equivalent.
    let db_left = build_sqlite_snapshot_bytes(
        4096,
        "users",
        &["id", "name", "score"],
        &["id"],
        &[
            vec![Some("1"), Some("alice"), Some("10")],
            vec![Some("2"), Some("bob"), Some("7")],
        ],
    );
    let db_right = build_sqlite_snapshot_bytes(
        4096,
        "users",
        &["id", "name", "score"],
        &["id"],
        &[
            vec![Some("2"), Some("bob"), Some("7")],
            vec![Some("1"), Some("alice"), Some("10")],
        ],
    );
    let db_resp = compare(&inline_bytes_request(
        "sqlite-dispatch",
        Some("sqlite"),
        CompareMode::Semantic,
        "users.sqlite",
        &db_left,
        &db_right,
    ));
    assert_eq!(db_resp.status, ResponseStatus::Completed);
    assert_eq!(db_resp.format.as_deref(), Some("sqlite"));
    let db_res = pair_result(&db_resp);
    assert_eq!(db_res.validate(), Ok(()));
    assert_eq!(db_res.adapter_version.as_deref(), Some("sqlite-snapshot/1"));
    assert!(db_res.semantic_adapter_invoked);
    assert_eq!(db_res.semantic.basis, Basis::Structured);
    assert_eq!(db_res.semantic.verdict, SemanticVerdict::Equivalent);

    // Exact mode stays byte-only for both.
    let pq_exact_resp = compare(&inline_bytes_request(
        "parquet-exact",
        Some("parquet"),
        CompareMode::Exact,
        "data.parquet",
        &pq_left,
        &pq_right,
    ));
    let pq_exact = pair_result(&pq_exact_resp);
    assert_eq!(pq_exact.bytes.verdict, BytesVerdict::Different);
    assert_eq!(pq_exact.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(pq_exact.semantic.basis, Basis::None);

    let db_exact_resp = compare(&inline_bytes_request(
        "sqlite-exact",
        Some("sqlite"),
        CompareMode::Exact,
        "users.sqlite",
        &db_left,
        &db_right,
    ));
    let db_exact = pair_result(&db_exact_resp);
    assert_eq!(db_exact.bytes.verdict, BytesVerdict::Different);
    assert_eq!(db_exact.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(db_exact.semantic.basis, Basis::None);
}

#[test]
fn parquet_sqlite_failure_rejects_corrupt_or_unkeyed_snapshots() {
    let valid_pq = encode_sample_parquet(&[RowGroupInput {
        partition_path: Some("p1".to_string()),
        codec: CompressionKind::Uncompressed,
        rows: vec![parquet_row("a", 1), parquet_row("b", 2)],
    }]);

    // 1. Invalid Parquet magic fails closed.
    let bad_magic = compare(&inline_bytes_request(
        "pq-bad-magic",
        Some("parquet"),
        CompareMode::Semantic,
        "bad.parquet",
        b"NOPE12345678",
        &valid_pq,
    ));
    assert_fail_closed(&bad_magic, ErrorCode::DecodeError, "invalid parquet magic");

    // 2. Corrupt Parquet chunk payload (checksum mismatch) fails closed.
    let mut corrupt_pq = valid_pq.clone();
    corrupt_pq[25] ^= 0xFF;
    let corrupt_pq_resp = compare(&inline_bytes_request(
        "pq-corrupt-page",
        Some("parquet"),
        CompareMode::Semantic,
        "corrupt.parquet",
        &corrupt_pq,
        &valid_pq,
    ));
    assert_fail_closed(
        &corrupt_pq_resp,
        ErrorCode::DecodeError,
        "corrupt parquet page",
    );

    // 3. Duplicate Parquet key across row groups fails closed with AmbiguousKey.
    let dup_pq = encode_sample_parquet(&[
        RowGroupInput {
            partition_path: Some("p1".to_string()),
            codec: CompressionKind::Uncompressed,
            rows: vec![parquet_row("dup", 1)],
        },
        RowGroupInput {
            partition_path: Some("p1".to_string()),
            codec: CompressionKind::Gzip,
            rows: vec![parquet_row("dup", 2)],
        },
    ]);
    let dup_pq_resp = compare(&inline_bytes_request(
        "pq-dup-key",
        Some("parquet"),
        CompareMode::Semantic,
        "dup.parquet",
        &dup_pq,
        &valid_pq,
    ));
    assert_fail_closed(
        &dup_pq_resp,
        ErrorCode::AmbiguousKey,
        "duplicate parquet key",
    );

    // 4. Invalid SQLite header, truncated snapshot, and missing primary key fail closed.
    let valid_db = build_sqlite_snapshot_bytes(
        4096,
        "users",
        &["id", "score"],
        &["id"],
        &[vec![Some("1"), Some("10")]],
    );
    let bad_hdr = compare(&inline_bytes_request(
        "db-bad-hdr",
        Some("sqlite"),
        CompareMode::Semantic,
        "bad.sqlite",
        b"not a sqlite3 header",
        &valid_db,
    ));
    assert_fail_closed(&bad_hdr, ErrorCode::DecodeError, "invalid sqlite header");

    let trunc_db = &valid_db[..valid_db.len() / 2];
    let trunc_resp = compare(&inline_bytes_request(
        "db-truncated",
        Some("sqlite"),
        CompareMode::Semantic,
        "trunc.sqlite",
        trunc_db,
        &valid_db,
    ));
    assert_fail_closed(&trunc_resp, ErrorCode::DecodeError, "truncated sqlite");

    let no_pk_db = build_sqlite_snapshot_bytes(
        4096,
        "loose",
        &["id", "score"],
        &[],
        &[vec![Some("1"), Some("10")]],
    );
    let no_pk_resp = compare(&inline_bytes_request(
        "db-no-pk",
        Some("sqlite"),
        CompareMode::Semantic,
        "nopk.sqlite",
        &no_pk_db,
        &valid_db,
    ));
    assert_fail_closed(&no_pk_resp, ErrorCode::DecodeError, "sqlite missing PK");
}

#[test]
fn parquet_sqlite_sdk_preserves_byte_verdict_and_key_diffs() {
    // Parquet: compression/group reorder keeps BytesVerdict::Different + Equivalent.
    let g_raw = RowGroupInput {
        partition_path: Some("p1".to_string()),
        codec: CompressionKind::Uncompressed,
        rows: vec![parquet_row("a", 10)],
    };
    let g_gz = RowGroupInput {
        partition_path: Some("p1".to_string()),
        codec: CompressionKind::Gzip,
        rows: vec![parquet_row("a", 10)],
    };
    let pq_eq_resp = compare(&inline_bytes_request(
        "pq-eq-bytes",
        Some("parquet"),
        CompareMode::Semantic,
        "eq.parquet",
        &encode_sample_parquet(std::slice::from_ref(&g_raw)),
        &encode_sample_parquet(&[g_gz]),
    ));
    let pq_eq = pair_result(&pq_eq_resp);
    assert_eq!(pq_eq.validate(), Ok(()));
    assert_eq!(pq_eq.bytes.verdict, BytesVerdict::Different);
    assert_eq!(pq_eq.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(pq_eq.semantic.basis, Basis::Structured);

    // Parquet: row diff carries key pointer, row_key, and cell reprs.
    let g_changed = RowGroupInput {
        partition_path: Some("p1".to_string()),
        codec: CompressionKind::Uncompressed,
        rows: vec![parquet_row("a", 99)],
    };
    let pq_diff_resp = compare(&inline_bytes_request(
        "pq-row-diff",
        Some("parquet"),
        CompareMode::Semantic,
        "diff.parquet",
        &encode_sample_parquet(&[g_raw]),
        &encode_sample_parquet(&[g_changed]),
    ));
    let pq_diff = pair_result(&pq_diff_resp);
    assert_eq!(pq_diff.validate(), Ok(()));
    assert_eq!(pq_diff.bytes.verdict, BytesVerdict::Different);
    assert_eq!(pq_diff.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(pq_diff.semantic.basis, Basis::Structured);
    assert!(!pq_diff.changes.is_empty());
    assert!(pq_diff
        .changes
        .iter()
        .all(|c| c.pointer.is_some() && c.row_key.is_some()));

    // SQLite: different page size -> BytesVerdict::Different + Equivalent.
    let db_4k = build_sqlite_snapshot_bytes(
        4096,
        "users",
        &["id", "name", "score"],
        &["id"],
        &[vec![Some("1"), Some("alice"), Some("10")]],
    );
    let db_8k = build_sqlite_snapshot_bytes(
        8192,
        "users",
        &["id", "name", "score"],
        &["id"],
        &[vec![Some("1"), Some("alice"), Some("10")]],
    );
    let db_eq_resp = compare(&inline_bytes_request(
        "db-eq-pagesize",
        Some("sqlite"),
        CompareMode::Semantic,
        "eq.sqlite",
        &db_4k,
        &db_8k,
    ));
    let db_eq = pair_result(&db_eq_resp);
    assert_eq!(db_eq.validate(), Ok(()));
    assert_eq!(db_eq.bytes.verdict, BytesVerdict::Different);
    assert_eq!(db_eq.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(db_eq.semantic.basis, Basis::Structured);

    // SQLite: row value change -> Different with row/0 pointer & diff line.
    let db_changed = build_sqlite_snapshot_bytes(
        4096,
        "users",
        &["id", "name", "score"],
        &["id"],
        &[vec![Some("1"), Some("alice"), Some("99")]],
    );
    let db_diff_resp = compare(&inline_bytes_request(
        "db-row-diff",
        Some("sqlite"),
        CompareMode::Semantic,
        "diff.sqlite",
        &db_4k,
        &db_changed,
    ));
    let db_diff = pair_result(&db_diff_resp);
    assert_eq!(db_diff.validate(), Ok(()));
    assert_eq!(db_diff.bytes.verdict, BytesVerdict::Different);
    assert_eq!(db_diff.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(db_diff.semantic.basis, Basis::Structured);
    assert!(!db_diff.changes.is_empty());
    let dch = &db_diff.changes[0];
    assert_eq!(dch.pointer.as_deref(), Some("row/0"));
    assert!(dch
        .left_value
        .as_deref()
        .is_some_and(|line| line.contains("score")));

    // SQLite vs CSV cross-format reconciliation through SDK.
    let db_vs_csv_resp = compare(&inline_bytes_request(
        "db-vs-csv",
        Some("sqlite"),
        CompareMode::Semantic,
        "users.sqlite",
        &db_4k,
        b"id,name,score\n1,alice,10\n",
    ));
    let db_vs_csv = pair_result(&db_vs_csv_resp);
    assert_eq!(db_vs_csv.validate(), Ok(()));
    assert_eq!(db_vs_csv.bytes.verdict, BytesVerdict::Different);
    assert_eq!(db_vs_csv.semantic.verdict, SemanticVerdict::Equivalent);
}

#[test]
fn parquet_sqlite_directory_agrees_with_single_file_results() {
    #[cfg(feature = "directory")]
    {
        use dir_support::*;
        let temp = TempDir::new("parquet-sqlite");
        let left = temp.path().join("left");
        let right = temp.path().join("right");

        let pq_l = encode_sample_parquet(&[RowGroupInput {
            partition_path: Some("p1".to_string()),
            codec: CompressionKind::Uncompressed,
            rows: vec![parquet_row("a", 1), parquet_row("b", 2)],
        }]);
        let pq_r = encode_sample_parquet(&[RowGroupInput {
            partition_path: Some("p1".to_string()),
            codec: CompressionKind::Gzip,
            rows: vec![parquet_row("a", 1), parquet_row("b", 9)],
        }]);

        let db_l = build_sqlite_snapshot_bytes(
            4096,
            "users",
            &["id", "score"],
            &["id"],
            &[vec![Some("1"), Some("10")]],
        );
        let db_r = build_sqlite_snapshot_bytes(
            4096,
            "users",
            &["id", "score"],
            &["id"],
            &[vec![Some("1"), Some("20")]],
        );

        let db3_l = build_sqlite_snapshot_bytes(
            4096,
            "items",
            &["id", "qty"],
            &["id"],
            &[vec![Some("k1"), Some("5")]],
        );
        let db3_r = build_sqlite_snapshot_bytes(
            8192,
            "items",
            &["id", "qty"],
            &["id"],
            &[vec![Some("k1"), Some("5")]],
        );

        write_file(&left.join("records.parquet"), &pq_l);
        write_file(&right.join("records.parquet"), &pq_r);
        write_file(&left.join("snap.sqlite"), &db_l);
        write_file(&right.join("snap.sqlite"), &db_r);
        write_file(&left.join("extra.sqlite3"), &db3_l);
        write_file(&right.join("extra.sqlite3"), &db3_r);
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);

        let dir_resp = compare(&dir_request(
            "dir-pq-sqlite",
            &left,
            &right,
            Limits::default(),
            None,
        ));
        assert_eq!(dir_resp.schema_version, SCHEMA_VERSION);
        assert_eq!(dir_resp.status, ResponseStatus::Completed);
        let report = report_of(&dir_resp);
        assert_eq!(report.state, DirectoryState::Complete);
        assert!(report.results_valid);

        let single_pq = compare(&inline_bytes_request(
            "single-pq",
            Some("parquet"),
            CompareMode::Semantic,
            "records.parquet",
            &pq_l,
            &pq_r,
        ));
        let single_db = compare(&inline_bytes_request(
            "single-db",
            Some("sqlite"),
            CompareMode::Semantic,
            "snap.sqlite",
            &db_l,
            &db_r,
        ));
        let single_db3 = compare(&inline_bytes_request(
            "single-db3",
            Some("sqlite"),
            CompareMode::Semantic,
            "extra.sqlite3",
            &db3_l,
            &db3_r,
        ));

        assert_dir_matches_single(
            compared(report, "records.parquet"),
            pair_result(&single_pq),
            "records.parquet",
        );
        assert_dir_matches_single(
            compared(report, "snap.sqlite"),
            pair_result(&single_db),
            "snap.sqlite",
        );
        assert_dir_matches_single(
            compared(report, "extra.sqlite3"),
            pair_result(&single_db3),
            "extra.sqlite3",
        );

        assert_budget_stops_equivalence(
            &left,
            &right,
            &["records.parquet", "snap.sqlite", "extra.sqlite3"],
            None,
        );
    }
    #[cfg(not(feature = "directory"))]
    {
        let single = inline_bytes_request(
            "single-pq-nodir",
            Some("parquet"),
            CompareMode::Semantic,
            "records.parquet",
            &encode_sample_parquet(&[RowGroupInput {
                partition_path: Some("p1".to_string()),
                codec: CompressionKind::Uncompressed,
                rows: vec![parquet_row("a", 1)],
            }]),
            &encode_sample_parquet(&[RowGroupInput {
                partition_path: Some("p1".to_string()),
                codec: CompressionKind::Gzip,
                rows: vec![parquet_row("a", 1)],
            }]),
        );
        assert_directory_disabled_returns_unsupported(&single);
    }
}
