//! Adversarial regression test for `compound_csv` directory routing.
#![cfg(feature = "directory")]

//! Detailed trace for `runner::directory_pair_fn`.
//! `runner::directory_pair_fn`.
//!
//! Trace under test:
//!
//! ```text
//! SdkRequest{input: LocalDirectory, rules.compound_csv = Some(..)}
//!   -> runner::compare_internal                    (crates/diff-sdk/src/runner.rs)
//!     -> diff_local::scan::compare_directories_*  (per-file request clones template rules)
//!       -> runner::directory_pair_fn_with_csv
//!         -> runner::directory_pair_fn
//!           -> metrics.csv  : EffectiveFormat::CompoundCsv  (compound-csv/1)
//!           -> config.json  : EffectiveFormat::Json         (json-tree/1)
//!           -> layout.xml   : EffectiveFormat::Xml          (xml-tree/1)
//!           -> lib.rs       : compare_pair -> text adapter  (text-rules/1)
//! ```
//!
//! Before the fix, every file that was not `.xlsx`/`.parquet`/`.sqlite` was
//! forced through `EffectiveFormat::CompoundCsv` whenever a directory request
//! supplied `rules.compound_csv`. JSON/XML sources were then misparsed as CSV
//! and plain text/source files failed or produced CSV diagnostics. This test
//! fixes a mixed directory in place: only `.csv`/`.tsv` files may use the
//! compound CSV adapter; structured formats keep their own adapters and plain
//! text stays text.

#![cfg(feature = "directory")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use diff_core::{
    compound_csv::{
        CollectionSemantics, ColumnPolicy, ColumnType, ToleranceMode, COMPOUND_CSV_ADAPTER_VERSION,
    },
    text::TEXT_ADAPTER_VERSION,
    CompoundCsvRules,
};
use diff_sdk::scan::{DirectoryReport, DirectoryState, PairOutcome};
use diff_sdk::{
    compare, Basis, CompareInput, CompareMode, CompareOutcome, CompareRequest, CompareResponse,
    CompareResult, ResponseStatus, RunState, SdkRequest, SemanticVerdict, SourceInput,
};

// ---------------------------------------------------------------------------
// Temp-directory and fixture helpers
// ---------------------------------------------------------------------------

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-sdk-s2-compound-csv-{label}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(path, bytes).expect("write file");
}

/// Fixed directory mtimes keep NTFS lazy timestamp updates from making the
/// before/after directory snapshots drift for fixture-creation reasons.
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

fn stabilize_directory_mtimes(root: &Path) {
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

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// CSV: tolerance makes 10.00 and 10.04 equivalent under `compound_csv`.
const METRICS_CSV_LEFT: &str = "id,score\n1,10.00\n";
const METRICS_CSV_RIGHT: &str = "id,score\n1,10.04\n";

/// JSON: identical object modulo whitespace and key order.
const CONFIG_JSON_LEFT: &str = "{\"a\":1,\"b\":2}\n";
const CONFIG_JSON_RIGHT: &str = "{\n  \"b\": 2,\n  \"a\": 1\n}\n";

/// XML: identical element modulo attribute order.
const LAYOUT_XML_LEFT: &str = "<root a=\"1\" b=\"2\"/>";
const LAYOUT_XML_RIGHT: &str = "<root b=\"2\" a=\"1\"/>";

/// Plain source text: must compare as text (Different), never as CSV.
const LIB_RS_LEFT: &str = "alpha\n";
const LIB_RS_RIGHT: &str = "beta\n";

fn compound_csv_rules() -> CompoundCsvRules {
    CompoundCsvRules {
        key_columns: vec!["id".to_string()],
        policies: vec![
            ColumnPolicy {
                name: "id".to_string(),
                col_type: ColumnType::Text,
                is_key: true,
                tolerance: None,
                unit: None,
            },
            ColumnPolicy {
                name: "score".to_string(),
                col_type: ColumnType::Decimal,
                is_key: false,
                tolerance: Some(ToleranceMode::Absolute("0.05".to_string())),
                unit: None,
            },
        ],
        semantics: CollectionSemantics::Set,
    }
}

fn build_fixtures(label: &str) -> (TempDir, PathBuf, PathBuf) {
    let dir = TempDir::new(label);
    let left = dir.path().join("left");
    let right = dir.path().join("right");
    write_file(&left.join("metrics.csv"), METRICS_CSV_LEFT.as_bytes());
    write_file(&right.join("metrics.csv"), METRICS_CSV_RIGHT.as_bytes());
    write_file(&left.join("config.json"), CONFIG_JSON_LEFT.as_bytes());
    write_file(&right.join("config.json"), CONFIG_JSON_RIGHT.as_bytes());
    write_file(&left.join("layout.xml"), LAYOUT_XML_LEFT.as_bytes());
    write_file(&right.join("layout.xml"), LAYOUT_XML_RIGHT.as_bytes());
    write_file(&left.join("lib.rs"), LIB_RS_LEFT.as_bytes());
    write_file(&right.join("lib.rs"), LIB_RS_RIGHT.as_bytes());
    stabilize_directory_mtimes(&left);
    stabilize_directory_mtimes(&right);
    (dir, left, right)
}

fn directory_request(id: &str, left: &Path, right: &Path) -> SdkRequest {
    let request = CompareRequest::new(
        id,
        "dir",
        CompareMode::Semantic,
        SourceInput::new("left/dir"),
        SourceInput::new("right/dir"),
    )
    .with_compound_csv_rules(compound_csv_rules());
    SdkRequest {
        format: None,
        request,
        input: CompareInput::LocalDirectory {
            left_root: left.to_string_lossy().into_owned(),
            right_root: right.to_string_lossy().into_owned(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    }
}

fn report_of(response: &CompareResponse) -> &DirectoryReport {
    match &response.outcome {
        CompareOutcome::Directory { report } => report,
        other => panic!("expected Directory outcome, got {other:?}"),
    }
}

fn compared<'a>(report: &'a DirectoryReport, rel: &str) -> &'a CompareResult {
    let entry = report
        .entries
        .iter()
        .find(|pair| pair.rel == rel)
        .unwrap_or_else(|| panic!("missing directory entry `{rel}`: {:?}", report.entries));
    match &entry.outcome {
        PairOutcome::Compared { result, .. } => result,
        other => panic!("expected Compared for `{rel}`, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Regression test
// ---------------------------------------------------------------------------

/// With `rules.compound_csv` set on a directory template, only `.csv`/`.tsv`
/// files may route through the compound CSV adapter. JSON/XML sources must
/// keep their structured adapters (and report equivalence), and plain source
/// files must stay on the text adapter with a clean `Different` verdict and
/// zero CSV/decode errors.
#[test]
fn directory_compound_csv_rules_route_only_csv_and_keep_other_adapters() {
    let (_dir, left, right) = build_fixtures("routing");
    let response = compare(&directory_request("s2-compound-csv-dir", &left, &right));

    assert_eq!(
        response.format.as_deref(),
        Some("local_directory"),
        "directory input must report local_directory: {response:?}"
    );
    assert_eq!(
        response.status,
        ResponseStatus::Completed,
        "mixed directory comparison must complete: {response:?}"
    );
    let report = report_of(&response);
    assert_eq!(report.state, DirectoryState::Complete, "report: {report:?}");
    assert!(report.results_valid, "clean run must stay valid");
    assert_eq!(
        report.entries.len(),
        4,
        "all four paired files must be present: {:?}",
        report.entries
    );

    // metrics.csv: only CSV/TSV may use the compound_csv adapter.
    let csv = compared(report, "metrics.csv");
    assert_eq!(csv.validate(), Ok(()));
    assert_eq!(csv.state, RunState::Completed, "metrics.csv: {csv:?}");
    assert_eq!(
        csv.semantic.verdict,
        SemanticVerdict::Equivalent,
        "10.00 vs 10.04 is within tolerance 0.05: {csv:?}"
    );
    assert_eq!(csv.semantic.basis, Basis::CsvCells, "metrics.csv: {csv:?}");
    assert_eq!(
        csv.adapter_version.as_deref(),
        Some(COMPOUND_CSV_ADAPTER_VERSION),
        "metrics.csv must use compound-csv/1: {csv:?}"
    );
    assert!(
        csv.errors.is_empty(),
        "metrics.csv errors: {:?}",
        csv.errors
    );
    assert_eq!(csv.fallback_reason, None, "metrics.csv: {csv:?}");

    // config.json: must route to the JSON adapter, not compound CSV.
    let json = compared(report, "config.json");
    assert_eq!(json.validate(), Ok(()));
    assert_eq!(json.state, RunState::Completed, "config.json: {json:?}");
    assert_eq!(
        json.semantic.verdict,
        SemanticVerdict::Equivalent,
        "key order and whitespace are insignificant in JSON: {json:?}"
    );
    assert_eq!(
        json.semantic.basis,
        Basis::Structured,
        "config.json must use the structured JSON adapter: {json:?}"
    );
    assert_eq!(
        json.adapter_version.as_deref(),
        Some("json-tree/1"),
        "config.json must not be routed to compound CSV: {json:?}"
    );
    assert!(
        json.errors.is_empty(),
        "config.json must have zero decode errors: {:?}",
        json.errors
    );
    assert_eq!(json.fallback_reason, None, "config.json: {json:?}");

    // layout.xml: must route to the XML adapter, not compound CSV.
    let xml = compared(report, "layout.xml");
    assert_eq!(xml.validate(), Ok(()));
    assert_eq!(xml.state, RunState::Completed, "layout.xml: {xml:?}");
    assert_eq!(
        xml.semantic.verdict,
        SemanticVerdict::Equivalent,
        "attribute order is insignificant in XML: {xml:?}"
    );
    assert_eq!(
        xml.semantic.basis,
        Basis::Structured,
        "layout.xml must use the structured XML adapter: {xml:?}"
    );
    assert_eq!(
        xml.adapter_version.as_deref(),
        Some("xml-tree/1"),
        "layout.xml must not be routed to compound CSV: {xml:?}"
    );
    assert!(
        xml.errors.is_empty(),
        "layout.xml must have zero decode errors: {:?}",
        xml.errors
    );
    assert_eq!(xml.fallback_reason, None, "layout.xml: {xml:?}");

    // lib.rs: plain text keeps the text adapter and reports a clean Different.
    let rust = compared(report, "lib.rs");
    assert_eq!(rust.validate(), Ok(()));
    assert_eq!(rust.state, RunState::Completed, "lib.rs: {rust:?}");
    assert_eq!(
        rust.semantic.verdict,
        SemanticVerdict::Different,
        "alpha vs beta differs as plain text: {rust:?}"
    );
    assert_eq!(
        rust.semantic.basis,
        Basis::TextRules,
        "lib.rs must compare as text, not CSV: {rust:?}"
    );
    assert_eq!(
        rust.adapter_version.as_deref(),
        Some(TEXT_ADAPTER_VERSION),
        "lib.rs must use text-rules/1: {rust:?}"
    );
    assert!(
        rust.errors.is_empty(),
        "lib.rs must have zero decode/CSV parse errors: {:?}",
        rust.errors
    );
    assert_eq!(rust.fallback_reason, None, "lib.rs: {rust:?}");
}
