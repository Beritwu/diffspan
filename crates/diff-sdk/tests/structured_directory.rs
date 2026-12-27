#![forbid(unsafe_code)]

//! Directory consumer integration tests: single-file and directory results
//! must agree for structured (JSON/XML) fixtures, and a read budget must
//! degrade the directory run to an honest `Partial` gap instead of claiming
//! equivalence.

#[cfg(feature = "directory")]
use std::path::{Path, PathBuf};
#[cfg(feature = "directory")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "directory")]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use diff_sdk::{
    compare, Basis, ByteInput, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    CompareResponse, ResponseStatus, SdkRequest, SemanticVerdict, SourceInput, TextRules,
};
#[cfg(feature = "directory")]
use diff_sdk::{
    BytesVerdict, CompareResult, ErrorCode, GapReason, Importance, LimitKind, Limits, RunState,
    SCHEMA_VERSION,
};

#[cfg(feature = "directory")]
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "directory")]
struct TempDir {
    path: PathBuf,
}

#[cfg(feature = "directory")]
impl TempDir {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-sdk-sdir-{label}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(feature = "directory")]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(feature = "directory")]
fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(path, bytes).expect("write file");
}

/// Fixed directory mtimes keep NTFS lazy timestamp updates from making the
/// before/after directory snapshots drift for fixture-creation reasons.
#[cfg(all(feature = "directory", windows))]
fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(all(feature = "directory", not(windows)))]
fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
    std::fs::File::open(path)?.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(feature = "directory")]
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
// Fixtures: JSON key-reorder + RFC 6901 escaped pointer, XML namespace prefix
// change plus attribute value change, and plain text.
// ---------------------------------------------------------------------------

const JSON_LEFT: &str = r#"{"id":"a1","a/b":"one","n":null}
"#;
const JSON_RIGHT: &str = r#"{"n":null,"id":"a1","a/b":2}
"#;
const XML_LEFT: &str = "<r xmlns:p=\"urn:one\"><p:item p:lang=\"en\">alpha</p:item></r>\n";
const XML_RIGHT: &str = "<r xmlns:q=\"urn:one\"><q:item q:lang=\"fr\">beta</q:item></r>\n";
#[cfg(feature = "directory")]
const TXT_LEFT: &str = "alpha\n";
#[cfg(feature = "directory")]
const TXT_RIGHT: &str = "gamma\n";

fn text_rules_request(id: &str, scope: &str, mode: CompareMode) -> CompareRequest {
    CompareRequest::new(
        id,
        scope,
        mode,
        SourceInput::new("left/x"),
        SourceInput::new("right/x"),
    )
    .with_text_rules(TextRules::default())
}

fn inline_json_request(id: &str) -> SdkRequest {
    SdkRequest {
        format: Some("json".to_string()),
        request: text_rules_request(id, "doc.json", CompareMode::Semantic),
        input: CompareInput::Inline {
            left: ByteInput::utf8(JSON_LEFT),
            right: ByteInput::utf8(JSON_RIGHT),
        },
    }
}

fn inline_xml_request(id: &str) -> SdkRequest {
    SdkRequest {
        format: Some("xml".to_string()),
        request: text_rules_request(id, "doc.xml", CompareMode::Semantic),
        input: CompareInput::Inline {
            left: ByteInput::utf8(XML_LEFT),
            right: ByteInput::utf8(XML_RIGHT),
        },
    }
}

// ---------------------------------------------------------------------------
// Directory feature enabled
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
mod enabled {
    use super::*;
    use diff_sdk::scan::{DirectoryReport, DirectoryState, PairOutcome, PairReport};

    fn directory_request(id: &str, left: &Path, right: &Path, limits: Limits) -> SdkRequest {
        SdkRequest {
            format: None,
            request: text_rules_request(id, "dir", CompareMode::Semantic).with_limits(limits),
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

    fn entry<'a>(report: &'a DirectoryReport, rel: &str) -> &'a PairReport {
        report
            .entries
            .iter()
            .find(|pair| pair.rel == rel)
            .unwrap_or_else(|| panic!("missing entry {rel}: {:?}", report.entries))
    }

    fn compared<'a>(report: &'a DirectoryReport, rel: &str) -> &'a CompareResult {
        match &entry(report, rel).outcome {
            PairOutcome::Compared { result, .. } => result,
            other => panic!("expected Compared for {rel}, got {other:?}"),
        }
    }

    fn pair_result(resp: &CompareResponse) -> &CompareResult {
        match &resp.outcome {
            CompareOutcome::Pair { result } => result,
            other => panic!("expected Pair outcome, got {other:?}"),
        }
    }

    /// Assert one structured entry result: byte verdict, semantic verdict,
    /// structured basis and adapter version.
    fn assert_structured_agrees(dir_result: &CompareResult, single: &CompareResult, rel: &str) {
        assert_eq!(dir_result.validate(), Ok(()), "{rel}");
        assert_eq!(dir_result.state, RunState::Completed, "{rel}");
        assert_eq!(
            dir_result.left.size_bytes, single.left.size_bytes,
            "{rel} left size"
        );
        assert_eq!(
            dir_result.right.size_bytes, single.right.size_bytes,
            "{rel} right size"
        );
        assert_eq!(dir_result.bytes, single.bytes, "{rel} bytes layer");
        assert_eq!(dir_result.bytes.verdict, BytesVerdict::Different, "{rel}");
        assert_eq!(dir_result.semantic, single.semantic, "{rel} semantic layer");
        assert_eq!(
            dir_result.semantic.verdict,
            SemanticVerdict::Different,
            "{rel}"
        );
        assert_eq!(dir_result.semantic.basis, Basis::Structured, "{rel}");
        assert_eq!(
            dir_result.adapter_version, single.adapter_version,
            "{rel} adapter version"
        );
        assert_eq!(dir_result.coverage, single.coverage, "{rel} coverage");
        assert_eq!(dir_result.fallback_reason, None, "{rel} fallback");
        assert_eq!(dir_result.errors, single.errors, "{rel} errors");
        assert_eq!(
            dir_result.type_fallbacks, single.type_fallbacks,
            "{rel} type fallbacks"
        );
    }

    /// Assert the located typed changes of one structured pair agree field
    /// for field, with pointer/type/span evidence in the same order.
    fn assert_changes_agree(dir: &CompareResult, single: &CompareResult, rel: &str) {
        assert_eq!(
            dir.changes.len(),
            single.changes.len(),
            "{rel} change count"
        );
        assert!(!dir.changes.is_empty(), "{rel} must carry evidence");
        assert_eq!(dir.total_changes, single.total_changes, "{rel} total");
        for (d, s) in dir.changes.iter().zip(&single.changes) {
            assert_eq!(d.kind, s.kind, "{rel} kind");
            assert_eq!(d.importance, s.importance, "{rel} importance");
            assert_eq!(d.pointer, s.pointer, "{rel} pointer");
            assert_eq!(d.left_type, s.left_type, "{rel} left_type");
            assert_eq!(d.right_type, s.right_type, "{rel} right_type");
            assert_eq!(d.namespace_uri, s.namespace_uri, "{rel} namespace_uri");
            assert_eq!(d.left_value, s.left_value, "{rel} left_value");
            assert_eq!(d.right_value, s.right_value, "{rel} right_value");
            assert_eq!(
                d.left.as_ref().map(|loc| loc.span),
                s.left.as_ref().map(|loc| loc.span),
                "{rel} left span"
            );
            assert_eq!(
                d.right.as_ref().map(|loc| loc.span),
                s.right.as_ref().map(|loc| loc.span),
                "{rel} right span"
            );
        }
    }

    fn build_fixtures(label: &str) -> (TempDir, PathBuf, PathBuf) {
        let dir = TempDir::new(label);
        let left = dir.path().join("left");
        let right = dir.path().join("right");
        write_file(&left.join("doc.json"), JSON_LEFT.as_bytes());
        write_file(&right.join("doc.json"), JSON_RIGHT.as_bytes());
        write_file(&left.join("doc.xml"), XML_LEFT.as_bytes());
        write_file(&right.join("doc.xml"), XML_RIGHT.as_bytes());
        write_file(&left.join("note.txt"), TXT_LEFT.as_bytes());
        write_file(&right.join("note.txt"), TXT_RIGHT.as_bytes());
        write_file(&left.join("left-only.txt"), b"only on the left\n");
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);
        (dir, left, right)
    }

    pub(super) fn single_file_and_directory_results_agree() {
        let (_dir, left, right) = build_fixtures("agree");

        // Directory run over the mixed fixture tree.
        let response = compare(&directory_request(
            "sdir-agree",
            &left,
            &right,
            Limits::default(),
        ));
        assert_eq!(response.schema_version, SCHEMA_VERSION);
        assert_eq!(response.request_id.as_deref(), Some("sdir-agree"));
        assert_eq!(response.format.as_deref(), Some("local_directory"));
        assert_eq!(response.status, ResponseStatus::Completed);
        assert!(response.read_only);
        assert!(!response.applicable);
        let report = report_of(&response);
        assert_eq!(report.state, DirectoryState::Complete);
        assert!(report.results_valid, "clean run must stay valid");
        assert!(report.drift.is_none());
        assert_eq!(report.left_before, report.left_after);
        assert_eq!(report.right_before, report.right_after);

        // JSON: key reorder plus escaped-key change (`a/b` -> `a~1b`).
        let json_single = compare(&inline_json_request("sdir-agree-json"));
        assert_eq!(json_single.status, ResponseStatus::Completed);
        assert_eq!(json_single.format.as_deref(), Some("json"));
        let json_pair = pair_result(&json_single);
        assert_eq!(json_pair.adapter_version.as_deref(), Some("json-tree/1"));
        let json_dir = compared(report, "doc.json");
        assert_eq!(json_dir.scope, "doc.json");
        assert_eq!(json_dir.mode, CompareMode::Semantic);
        assert_structured_agrees(json_dir, json_pair, "doc.json");
        assert_changes_agree(json_dir, json_pair, "doc.json");
        let change = &json_dir.changes[0];
        assert_eq!(change.pointer.as_deref(), Some("/a~1b"));
        assert_eq!(change.left_type.as_deref(), Some("string"));
        assert_eq!(change.right_type.as_deref(), Some("number"));
        assert_eq!(change.left_value.as_deref(), Some("\"one\""));
        assert_eq!(change.right_value.as_deref(), Some("2"));
        assert_eq!(change.namespace_uri, None);
        // Spans must localize real tokens, including string quotes.
        let left_loc = change.left.as_ref().expect("left location");
        let right_loc = change.right.as_ref().expect("right location");
        let left_len = json_dir.left.size_bytes.expect("left size");
        let right_len = json_dir.right.size_bytes.expect("right size");
        assert!(left_loc.span.end <= left_len);
        assert!(right_loc.span.end <= right_len);
        let left_source = &JSON_LEFT[left_loc.span.start as usize..left_loc.span.end as usize];
        let right_source = &JSON_RIGHT[right_loc.span.start as usize..right_loc.span.end as usize];
        assert_eq!(left_source, "\"one\"");
        assert_eq!(right_source, "2");

        // XML: namespace prefix change plus attribute value change.
        let xml_single = compare(&inline_xml_request("sdir-agree-xml"));
        assert_eq!(xml_single.status, ResponseStatus::Completed);
        assert_eq!(xml_single.format.as_deref(), Some("xml"));
        let xml_pair = pair_result(&xml_single);
        assert_eq!(xml_pair.adapter_version.as_deref(), Some("xml-tree/1"));
        let xml_dir = compared(report, "doc.xml");
        assert_eq!(xml_dir.scope, "doc.xml");
        assert_eq!(xml_dir.mode, CompareMode::Semantic);
        assert_structured_agrees(xml_dir, xml_pair, "doc.xml");
        assert_changes_agree(xml_dir, xml_pair, "doc.xml");
        let attr = xml_dir
            .changes
            .iter()
            .find(|change| change.pointer.as_deref() == Some("/r/item[0]/@lang"))
            .expect("attribute change under the namespace URI");
        assert_eq!(attr.left_value.as_deref(), Some("en"));
        assert_eq!(attr.right_value.as_deref(), Some("fr"));
        assert_eq!(attr.namespace_uri.as_deref(), Some("urn:one"));
        // The attribute span must localize the quoted value tokens.
        let attr_loc = attr.left.as_ref().expect("attribute left location");
        assert_eq!(
            &XML_LEFT[attr_loc.span.start as usize..attr_loc.span.end as usize],
            "en"
        );
        let attr_right = attr.right.as_ref().expect("attribute right location");
        assert_eq!(
            &XML_RIGHT[attr_right.span.start as usize..attr_right.span.end as usize],
            "fr"
        );
        assert!(xml_dir
            .changes
            .iter()
            .all(|change| change.importance == Importance::Major));

        // Text keeps the rule-driven text basis, not the structured one.
        let text_dir = compared(report, "note.txt");
        assert_eq!(text_dir.state, RunState::Completed);
        assert_eq!(text_dir.bytes.verdict, BytesVerdict::Different);
        assert_eq!(text_dir.semantic.verdict, SemanticVerdict::Different);
        assert_eq!(text_dir.semantic.basis, Basis::TextRules);
        assert_ne!(text_dir.semantic.basis, Basis::Structured);
        assert_eq!(text_dir.adapter_version.as_deref(), Some("text-rules/1"));
        assert!(text_dir
            .changes
            .iter()
            .all(|change| change.pointer.is_none()));

        // One-sided file stays a presence-only LeftOnly claim, never a delete.
        match &entry(report, "left-only.txt").outcome {
            PairOutcome::LeftOnly { is_dir } => assert!(!is_dir),
            other => panic!("expected LeftOnly for left-only.txt, got {other:?}"),
        }
        assert!(report
            .entries
            .iter()
            .all(|pair| !matches!(pair.outcome, PairOutcome::RightOnly { .. })));
        assert_eq!(report.entries.len(), 4);

        // No silent byte/text fallback for the structured entries.
        for rel in ["doc.json", "doc.xml"] {
            let result = compared(report, rel);
            assert_eq!(result.fallback_reason, None, "{rel}");
            assert_ne!(result.semantic.basis, Basis::TextRules, "{rel}");
            assert_ne!(result.bytes.basis, Basis::Metadata, "{rel}");
        }

        // Budget degradation: a tiny read budget must produce an honest
        // Partial gap, never an equivalence claim.
        let tight = Limits {
            read_bytes: 1,
            ..Limits::default()
        };
        let budgeted = compare(&directory_request("sdir-budget", &left, &right, tight));
        assert_eq!(budgeted.status, ResponseStatus::Partial);
        assert!(budgeted.read_only);
        assert!(!budgeted.applicable);
        let budget_report = report_of(&budgeted);
        assert_eq!(budget_report.state, DirectoryState::Partial);
        assert!(budget_report.results_valid);
        assert_eq!(budget_report.adapter_calls.total, 0, "no adapter may run");
        for rel in ["doc.json", "doc.xml", "note.txt"] {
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
        // One-sided presence claims survive the budget: they need no reads.
        match &entry(budget_report, "left-only.txt").outcome {
            PairOutcome::LeftOnly { is_dir } => assert!(!is_dir),
            other => panic!("expected LeftOnly under budget, got {other:?}"),
        }
        // No entry may carry an equivalence claim once the budget stopped it.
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

// ---------------------------------------------------------------------------
// Directory feature disabled
// ---------------------------------------------------------------------------

#[cfg(not(feature = "directory"))]
mod disabled {
    use super::*;
    use diff_sdk::{capabilities, SdkError, SdkErrorCode};

    fn expect_error(response: &CompareResponse) -> &SdkError {
        match &response.outcome {
            CompareOutcome::Error { error } => error,
            other => panic!("expected Error outcome, got {other:?}"),
        }
    }

    pub(super) fn single_file_and_directory_results_agree() {
        // Capabilities mark local_directory unavailable with a reason.
        let caps = capabilities();
        assert!(!caps.features.directory_inputs);
        let dir_format = caps
            .formats
            .iter()
            .find(|format| format.id == "local_directory")
            .expect("local_directory format advertised");
        assert!(!dir_format.available);
        assert!(dir_format.unavailable_reason.is_some());
        assert!(caps.unavailable_reasons.contains_key("local_directory"));

        // Directory requests are rejected with a structured error.
        let request = SdkRequest {
            format: None,
            request: text_rules_request("sdir-disabled", "dir", CompareMode::Semantic),
            input: CompareInput::LocalDirectory {
                left_root: "C:/diff-sdk-sdir-left-does-not-exist".to_string(),
                right_root: "C:/diff-sdk-sdir-right-does-not-exist".to_string(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        };
        let response = compare(&request);
        assert_eq!(response.status, ResponseStatus::Failed);
        let error = expect_error(&response);
        assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
        assert_eq!(error.format.as_deref(), Some("local_directory"));

        // Single-file JSON comparison still completes cleanly.
        let json = compare(&inline_json_request("sdir-disabled-json"));
        assert_eq!(json.status, ResponseStatus::Completed);
        assert_eq!(json.format.as_deref(), Some("json"));
        match &json.outcome {
            CompareOutcome::Pair { result } => {
                assert_eq!(result.validate(), Ok(()));
                assert_eq!(result.adapter_version.as_deref(), Some("json-tree/1"));
                assert_eq!(result.semantic.basis, Basis::Structured);
                assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
            }
            other => panic!("expected Pair outcome, got {other:?}"),
        }
        // The XML fixture behaves the same without the directory feature.
        let xml = compare(&inline_xml_request("sdir-disabled-xml"));
        assert_eq!(xml.status, ResponseStatus::Completed);
        match &xml.outcome {
            CompareOutcome::Pair { result } => {
                assert_eq!(result.adapter_version.as_deref(), Some("xml-tree/1"));
                assert_eq!(result.semantic.basis, Basis::Structured);
            }
            other => panic!("expected Pair outcome, got {other:?}"),
        }
    }
}

#[cfg(feature = "directory")]
#[test]
fn single_file_and_directory_results_agree() {
    enabled::single_file_and_directory_results_agree();
}

#[cfg(not(feature = "directory"))]
#[test]
fn single_file_and_directory_results_agree() {
    disabled::single_file_and_directory_results_agree();
}
