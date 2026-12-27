//! V08 evidence generator for G1.3 T08: read-only local directory scheduling.
//!
//! Prints one JSON document to stdout containing real observed results from
//! `diff_local::scan`, `diff_core::compare_pair` and the local std::fs scanner.
//! All assertions are evaluated from those real calls; diagnostics go to stderr only.
//! Exits with status 1 after printing the document if any assertion failed.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use diff_core::{
    compare_pair, Basis, ByteSpan, BytesVerdict, Change, CompareInputs, CompareMode,
    CompareOptions, CompareRequest, CompareResult, CoverageState, CsvColumnType, CsvKeyType,
    CsvRowOrder, CsvRules, DuplicateKeyPolicy, ErrorCode, Fallbacks, GapReason, Importance, Limits,
    ProfileRef, QuickVerdict, RuleSpec, RunState, SemanticVerdict, SourceInput, TextRules,
    SCHEMA_VERSION,
};
use diff_local::scan::{
    compare_directories, compare_directories_observed, file_request, slash_rel, AdapterCalls,
    AdapterKind, DirectoryEvent, DirectoryOptions, DirectoryReport, DirectoryState, FileFacts,
    PairOutcome, PairReport, SemanticSkip,
};
use serde::Serialize;
use serde_json::{json, Value};

const MTIME_SECONDS: u64 = 1_700_000_000;
const WITHIN_LHS: &str = "id,score\n1,10.00\n2,20.00\n";
const WITHIN_RHS: &str = "id,score\n2,20.00\n1,10.04\n";
const BOUNDARY_RHS: &str = "id,score\n2,20.00\n1,10.05\n";
const OUTSIDE_RHS: &str = "id,score\n2,20.00\n1,10.06\n";
const FIXED_LEN: usize = 25;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct Checks {
    items: Vec<Value>,
    failures: Vec<String>,
}

impl Checks {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            failures: Vec::new(),
        }
    }

    fn record(&mut self, name: &str, ok: bool, detail: String) {
        if !ok {
            self.failures.push(if detail.is_empty() {
                name.to_owned()
            } else {
                format!("{name}: {detail}")
            });
        }
        self.items.push(json!({
            "name": name,
            "passed": ok,
            "detail": detail,
        }));
    }

    fn check(&mut self, name: &str, ok: bool) {
        self.record(name, ok, String::new());
    }

    fn check_eq<T: PartialEq + std::fmt::Debug>(&mut self, name: &str, actual: &T, expected: &T) {
        let ok = actual == expected;
        let detail = if ok {
            String::new()
        } else {
            format!("expected {expected:?}, got {actual:?}")
        };
        self.record(name, ok, detail);
    }

    fn take(&mut self) -> (Vec<Value>, Vec<String>) {
        (
            std::mem::take(&mut self.items),
            std::mem::take(&mut self.failures),
        )
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|delta| delta.as_secs())
        .unwrap_or(0)
}

fn utc_iso8601(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let (hour, minute, second) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year_base = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year_base + 1 } else { year_base };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn command_version(program: &str) -> String {
    std::process::Command::new(program)
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let id = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-engine-v08-evidence-{label}-{}-{nonce}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp root");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct NoopControl;
impl diff_local::scan::DirectoryControl for NoopControl {
    fn is_cancelled(&self) -> bool {
        false
    }
}

fn tv<T: Serialize>(value: &T) -> Value {
    serde_json::to_value(value).expect("value serializes")
}

fn enum_str<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn quick_unknown_shape(
    result: &CompareResult,
    expected: QuickVerdict,
    expected_mtime_equal: Option<bool>,
) -> bool {
    result.mode == CompareMode::Quick
        && result.metadata.as_ref().is_some_and(|meta| {
            meta.verdict == expected && meta.size_equal && meta.mtime_equal == expected_mtime_equal
        })
        && result.bytes.verdict == BytesVerdict::Unknown
        && result.bytes.basis == Basis::Metadata
        && result.bytes.coverage == CoverageState::None
        && result.semantic.verdict == SemanticVerdict::Unknown
        && result.semantic.basis == Basis::Metadata
        && result.semantic.coverage == CoverageState::None
        && result.coverage.state == CoverageState::None
        && result.coverage.reason == Some(GapReason::QuickMetadataOnly)
}

fn unchecked_span_matches(result: &CompareResult, len: u64) -> bool {
    result.coverage.unchecked_left == vec![ByteSpan::new(0, len)]
        && result.coverage.unchecked_right == vec![ByteSpan::new(0, len)]
}

fn no_content_verdict_emitted(entries: &[PairReport]) -> bool {
    entries.iter().all(|entry| match &entry.outcome {
        PairOutcome::Compared { result, .. } => {
            result.state == RunState::Cancelled
                && result.bytes.verdict == BytesVerdict::Unknown
                && result.semantic.verdict == SemanticVerdict::Unknown
        }
        PairOutcome::Unknown { .. } => true,
        PairOutcome::LeftOnly { .. }
        | PairOutcome::RightOnly { .. }
        | PairOutcome::TypeConflict { .. }
        | PairOutcome::Unreadable { .. }
        | PairOutcome::Stale { .. } => false,
    })
}

fn junction_simulation_description() -> String {
    #[cfg(windows)]
    {
        "Windows directory junction created with `cmd /C mklink /J <left>/link <target>`; the local std::fs scanner reports listing_incomplete and does not descend".to_owned()
    }
    #[cfg(not(windows))]
    {
        "Unix directory symlink created with std::os::unix::fs::symlink(<target>, <left>/link); the local std::fs scanner reports listing_incomplete and does not descend".to_owned()
    }
}

fn outcome_kind(outcome: &PairOutcome) -> &'static str {
    match outcome {
        PairOutcome::Compared { .. } => "compared",
        PairOutcome::TypeConflict { .. } => "type_conflict",
        PairOutcome::LeftOnly { .. } => "left_only",
        PairOutcome::RightOnly { .. } => "right_only",
        PairOutcome::Unreadable { .. } => "unreadable",
        PairOutcome::Unknown { .. } => "unknown",
        PairOutcome::Stale { .. } => "stale",
    }
}

fn change_to_json(change: &Change) -> Value {
    json!({
        "kind": enum_str(&change.kind),
        "importance": enum_str(&change.importance),
        "row_key": change.row_key,
        "column": change.column,
        "left_value": change.left_value,
        "right_value": change.right_value,
        "left_record": change.left_record,
        "right_record": change.right_record,
        "left_span": change.left.as_ref().map(|loc| json!([loc.span.start, loc.span.end])),
        "right_span": change.right.as_ref().map(|loc| json!([loc.span.start, loc.span.end])),
    })
}

fn result_summary(result: &CompareResult) -> Value {
    json!({
        "state": enum_str(&result.state),
        "mode": enum_str(&result.mode),
        "bytes_verdict": enum_str(&result.bytes.verdict),
        "bytes_basis": enum_str(&result.bytes.basis),
        "bytes_coverage": enum_str(&result.bytes.coverage),
        "semantic_verdict": enum_str(&result.semantic.verdict),
        "semantic_basis": enum_str(&result.semantic.basis),
        "semantic_coverage": enum_str(&result.semantic.coverage),
        "coverage_state": enum_str(&result.coverage.state),
        "coverage_reason": result.coverage.reason.map(|reason| enum_str(&reason)),
        "adapter_version": result.adapter_version,
        "errors": tv(&result.errors),
        "fallback_reason": result.fallback_reason.map(|reason| enum_str(&reason)),
        "changes_len": result.changes.len(),
        "total_changes": result.total_changes,
        "changes_truncated": result.changes_truncated,
        "has_more": result.has_more,
        "applicable": result.applicable,
        "change_importances": result.changes.iter().map(|c| enum_str(&c.importance)).collect::<Vec<_>>(),
        "changes": result.changes.iter().map(change_to_json).collect::<Vec<_>>(),
        "validate_ok": result.validate().is_ok(),
        "validate_error": result.validate().err(),
    })
}

fn validate_result(
    checks: &mut Checks,
    validations: &mut Vec<Value>,
    section: &str,
    label: &str,
    result: &CompareResult,
) -> bool {
    let validation = result.validate();
    let ok = validation.is_ok();
    let name = format!("{section}.{label}.validate");
    checks.record(&name, ok, format!("{validation:?}"));
    validations.push(json!({
        "name": name,
        "ok": ok,
        "error": validation.err(),
    }));
    ok
}

fn json_mismatches(prefix: &str, left: &Value, right: &Value, out: &mut Vec<String>) {
    if left == right {
        return;
    }
    match (left, right) {
        (Value::Object(left_map), Value::Object(right_map)) => {
            let keys: BTreeSet<&String> = left_map.keys().chain(right_map.keys()).collect();
            for key in keys {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                match (left_map.get(key), right_map.get(key)) {
                    (Some(left_value), Some(right_value)) => {
                        json_mismatches(&path, left_value, right_value, out);
                    }
                    (left_value, right_value) => {
                        out.push(format!(
                            "{path}: standalone={left_value:?} directory={right_value:?}"
                        ));
                    }
                }
            }
        }
        (Value::Array(left_items), Value::Array(right_items)) => {
            if left_items.len() != right_items.len() {
                out.push(format!(
                    "{prefix}.len: standalone={} directory={}",
                    left_items.len(),
                    right_items.len()
                ));
            }
            for (index, (left_item, right_item)) in
                left_items.iter().zip(right_items.iter()).enumerate()
            {
                json_mismatches(&format!("{prefix}[{index}]"), left_item, right_item, out);
            }
        }
        _ => out.push(format!("{prefix}: standalone={left} directory={right}")),
    }
}

fn review_json_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/review.json")
}

fn load_and_assert_review_strings(checks: &mut Checks) {
    let text = std::fs::read_to_string(review_json_path()).expect("review.json readable");
    let value: Value = serde_json::from_str(&text).expect("review.json parses");
    checks.check_eq(
        "parity.review.mtime_seconds",
        &value["mtime_seconds"].as_u64(),
        &Some(MTIME_SECONDS),
    );
    let profile = &value["profile"];
    checks.check_eq(
        "parity.review.profile.id",
        &profile["id"].as_str(),
        &Some("csv-score"),
    );
    checks.check_eq(
        "parity.review.profile.revision",
        &profile["revision"].as_str(),
        &Some("1"),
    );
    checks.check_eq(
        "parity.review.profile.key",
        &profile["key"].as_str(),
        &Some("id"),
    );
    checks.check_eq(
        "parity.review.profile.column",
        &profile["column"].as_str(),
        &Some("score"),
    );
    checks.check_eq(
        "parity.review.profile.absolute_tolerance",
        &profile["absolute_tolerance"].as_str(),
        &Some("0.05"),
    );
    let cases = value["cases"].as_array().expect("cases array");
    checks.check_eq("parity.review.cases_count", &cases.len(), &3);
    for (id, lhs, rhs) in [
        ("within", WITHIN_LHS, WITHIN_RHS),
        ("boundary", WITHIN_LHS, BOUNDARY_RHS),
        ("outside", WITHIN_LHS, OUTSIDE_RHS),
    ] {
        let case = cases
            .iter()
            .find(|case| case["request_id"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("review case {id} present"));
        let scope = format!("{id}.csv");
        checks.check_eq(
            &format!("parity.review.{id}.scope"),
            &case["scope"].as_str(),
            &Some(scope.as_str()),
        );
        checks.check_eq(
            &format!("parity.review.{id}.lhs"),
            &case["lhs"].as_str(),
            &Some(lhs),
        );
        checks.check_eq(
            &format!("parity.review.{id}.rhs"),
            &case["rhs"].as_str(),
            &Some(rhs),
        );
        checks.check_eq(
            &format!("parity.review.{id}.lhs_len"),
            &lhs.len(),
            &FIXED_LEN,
        );
        checks.check_eq(
            &format!("parity.review.{id}.rhs_len"),
            &rhs.len(),
            &FIXED_LEN,
        );
    }
}

fn csv_template(mode: CompareMode) -> CompareRequest {
    let rules = CsvRules {
        key: "id".to_owned(),
        key_type: CsvKeyType::Text,
        order: CsvRowOrder::Unordered,
        column: "score".to_owned(),
        value_type: CsvColumnType::Decimal,
        absolute_tolerance: Some("0.05".to_owned()),
        duplicate_keys: DuplicateKeyPolicy::Ambiguous,
        delimiter: None,
    };
    let mut request = CompareRequest::new(
        "dir",
        "dir",
        mode,
        SourceInput::new("left/dir"),
        SourceInput::new("right/dir"),
    );
    request.profile = ProfileRef::new("csv-score", "1");
    request.rules = RuleSpec {
        text: TextRules::default(),
        csv: Some(rules),
        ..RuleSpec::default()
    };
    request.options = CompareOptions {
        include_changes: true,
    };
    request.limits = Limits::default();
    request.fallbacks = Fallbacks::default();
    request
}

fn write_file_with_mtime(path: &Path, bytes: &[u8], seconds: u64) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create fixture parent");
    }
    std::fs::write(path, bytes).expect("write fixture file");
    let file = std::fs::File::options()
        .write(true)
        .open(path)
        .expect("open fixture file");
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
        .expect("set fixture mtime");
    drop(file);
    let meta = std::fs::metadata(path).expect("fixture metadata");
    assert_eq!(meta.len(), bytes.len() as u64);
    let secs = meta
        .modified()
        .expect("fixture mtime")
        .duration_since(UNIX_EPOCH)
        .expect("mtime after epoch")
        .as_secs();
    assert_eq!(secs, seconds);
}

fn write_file_with_system_time(path: &Path, bytes: &[u8], time: SystemTime) -> SystemTime {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create fixture parent");
    }
    std::fs::write(path, bytes).expect("write fixture file");
    let file = std::fs::File::options()
        .write(true)
        .open(path)
        .expect("open fixture file");
    file.set_modified(time).expect("set fixture mtime");
    drop(file);
    let meta = std::fs::metadata(path).expect("fixture metadata");
    assert_eq!(meta.len(), bytes.len() as u64);
    meta.modified().expect("fixture mtime readback")
}

fn system_time_floor_parts(instant: SystemTime) -> (i64, u32) {
    match instant.duration_since(UNIX_EPOCH) {
        Ok(delta) => (
            i64::try_from(delta.as_secs()).unwrap_or(i64::MAX),
            delta.subsec_nanos(),
        ),
        Err(error) => {
            let duration = error.duration();
            let seconds = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
            let nanos = duration.subsec_nanos();
            if nanos == 0 {
                (seconds.saturating_neg(), 0)
            } else {
                (
                    seconds.saturating_neg().saturating_sub(1),
                    1_000_000_000 - nanos,
                )
            }
        }
    }
}

/// Hold an "unavailable file" guard so the directory layer must report
/// `Unreadable` for the path.
///
/// On Windows an exclusive `share_mode(0)` handle makes every other open fail.
/// On Unix the simulation chmods the file to `0o000` (non-root opens then
/// fail with `EACCES`); `restore()` puts `0o644` back. On other platforms the
/// simulation is unsupported and returns `None`.
enum UnreadableGuard {
    #[cfg(windows)]
    WindowsExclusive(std::fs::File),
    #[cfg(unix)]
    UnixChmod(PathBuf),
}

impl UnreadableGuard {
    /// Restore the fixture file after the guard is no longer needed.
    fn restore(&self) {
        match self {
            #[cfg(windows)]
            Self::WindowsExclusive(_file) => {}
            #[cfg(unix)]
            Self::UnixChmod(path) => {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
            }
        }
    }
}

fn open_unreadable_guard(path: &Path) -> Option<UnreadableGuard> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        Some(UnreadableGuard::WindowsExclusive(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(path)
                .expect("open exclusive lock handle"),
        ))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // AUD-018: chmod 0o000 simulates an unreadable file on Unix; the
        // caller restores 0o644 through `UnreadableGuard::restore`.
        if std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).is_err() {
            return None;
        }
        Some(UnreadableGuard::UnixChmod(path.to_path_buf()))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = path;
        None
    }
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
    let file = std::fs::File::open(path)?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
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
                    let _ = set_directory_mtime(&child, MTIME_SECONDS);
                }
            }
        }
    }
    walk(root);
    let _ = set_directory_mtime(root, MTIME_SECONDS);
}

fn write_fixed_sample_dirs(root: &Path) -> (PathBuf, PathBuf) {
    let left = root.join("left");
    let right = root.join("right");
    std::fs::create_dir_all(&left).expect("create left");
    std::fs::create_dir_all(&right).expect("create right");
    for (name, lhs, rhs) in [
        ("within.csv", WITHIN_LHS, WITHIN_RHS),
        ("boundary.csv", WITHIN_LHS, BOUNDARY_RHS),
        ("outside.csv", WITHIN_LHS, OUTSIDE_RHS),
    ] {
        write_file_with_mtime(&left.join(name), lhs.as_bytes(), MTIME_SECONDS);
        write_file_with_mtime(&right.join(name), rhs.as_bytes(), MTIME_SECONDS);
    }
    stabilize_directory_mtimes(root);
    (left, right)
}

fn single_sample_dirs(root: &Path) -> (PathBuf, PathBuf) {
    let left = root.join("left");
    let right = root.join("right");
    write_file_with_mtime(
        &left.join("sample.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right.join("sample.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root);
    (left, right)
}

fn standalone_result(
    template: &CompareRequest,
    rel: &str,
    left_bytes: &[u8],
    right_bytes: &[u8],
    size: u64,
    mtime: Option<i64>,
) -> CompareResult {
    let left_facts = FileFacts::from_bytes(size, mtime, left_bytes);
    let right_facts = FileFacts::from_bytes(size, mtime, right_bytes);
    let request = file_request(template, rel, &left_facts, &right_facts);
    let never = AtomicBool::new(false);
    compare_pair(
        &request,
        CompareInputs {
            left: left_bytes,
            right: right_bytes,
        },
        &never,
    )
}

fn report_entry<'a>(report: &'a DirectoryReport, rel: &str) -> &'a PairReport {
    report
        .entries
        .iter()
        .find(|entry| entry.rel == rel)
        .unwrap_or_else(|| panic!("entry `{rel}` present"))
}

fn compared(
    entry: &PairReport,
) -> (
    &CompareResult,
    AdapterKind,
    Option<&CompareResult>,
    Option<SemanticSkip>,
) {
    match &entry.outcome {
        PairOutcome::Compared {
            result,
            adapter,
            quick,
            semantic_skip,
        } => (result, *adapter, quick.as_ref(), *semantic_skip),
        other => panic!("expected Compared for {}, got {other:?}", entry.rel),
    }
}

fn replace_file_with_same_metadata(path: &Path, bytes: &[u8], seconds: u64) {
    let file_name = path.file_name().unwrap().to_string_lossy().into_owned();
    let tmp = path.with_file_name(format!("{file_name}.tmp-replace"));
    std::fs::write(&tmp, bytes).expect("write replacement temp");
    let file = std::fs::File::options()
        .write(true)
        .open(&tmp)
        .expect("open replacement temp");
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
        .expect("set replacement mtime");
    drop(file);
    std::fs::rename(&tmp, path).expect("rename replacement");
    let meta = std::fs::metadata(path).expect("replacement metadata");
    assert_eq!(meta.len(), bytes.len() as u64);
    let secs = meta
        .modified()
        .expect("replacement mtime")
        .duration_since(UNIX_EPOCH)
        .expect("mtime after epoch")
        .as_secs();
    assert_eq!(secs, seconds);
}

fn create_junction(link: &Path, target: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map_err(|error| format!("failed to spawn cmd /C mklink /J: {error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "mklink /J failed with {:?}: stdout=`{}` stderr=`{}`",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ))
        }
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target, link).map_err(|error| format!("symlink failed: {error}"))
    }
}

fn write_padded_csv_pair(root: &Path, target_size: usize) -> (PathBuf, PathBuf) {
    let prefix_left = "id,score,pad\n1,10.00,\"";
    let prefix_right = "id,score,pad\n1,10.04,\"";
    let suffix = "\"\n";
    let pad_len = target_size
        .checked_sub(prefix_left.len() + suffix.len())
        .expect("target size large enough");
    let pad = " ".repeat(pad_len);
    let left_content = format!("{prefix_left}{pad}{suffix}");
    let right_content = format!("{prefix_right}{pad}{suffix}");
    assert_eq!(left_content.len(), target_size);
    assert_eq!(right_content.len(), target_size);
    let left_root = root.join("left");
    let right_root = root.join("right");
    write_file_with_mtime(
        &left_root.join("sample.csv"),
        left_content.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right_root.join("sample.csv"),
        right_content.as_bytes(),
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root);
    (left_root, right_root)
}

fn no_compared_outcomes(entries: &[PairReport]) -> bool {
    entries
        .iter()
        .all(|entry| !matches!(entry.outcome, PairOutcome::Compared { .. }))
}

fn drift_case(
    checks: &mut Checks,
    name: &str,
    report: &DirectoryReport,
    fired: bool,
    expect_left_changed: bool,
    expect_right_changed: bool,
    expected_csv_calls: u64,
) -> Value {
    let allowed_state = report.state == DirectoryState::Stale;
    checks.check(&format!("drift.{name}.fired"), fired);
    checks.check(&format!("drift.{name}.state_stale"), allowed_state);
    checks.check(
        &format!("drift.{name}.results_invalid"),
        !report.results_valid,
    );
    checks.check(&format!("drift.{name}.read_only_false"), !report.read_only);
    let drift = report.drift.as_ref();
    checks.check(&format!("drift.{name}.drift_some"), drift.is_some());
    if let Some(drift) = drift {
        checks.check_eq(
            &format!("drift.{name}.left_changed_nonempty"),
            &(!drift.left_changed.is_empty()),
            &expect_left_changed,
        );
        checks.check_eq(
            &format!("drift.{name}.right_changed_nonempty"),
            &(!drift.right_changed.is_empty()),
            &expect_right_changed,
        );
        checks.check(
            &format!("drift.{name}.detail_nonempty"),
            !drift.detail.is_empty(),
        );
    }
    let left_snapshots_equal = report.left_before == report.left_after;
    let right_snapshots_equal = report.right_before == report.right_after;
    checks.check_eq(
        &format!("drift.{name}.left_snapshots_equal"),
        &left_snapshots_equal,
        &(!expect_left_changed),
    );
    checks.check_eq(
        &format!("drift.{name}.right_snapshots_equal"),
        &right_snapshots_equal,
        &(!expect_right_changed),
    );
    checks.check(
        &format!("drift.{name}.no_compared_verdicts"),
        no_compared_outcomes(&report.entries),
    );
    checks.check_eq(
        &format!("drift.{name}.entries_count"),
        &report.entries.len(),
        &1,
    );
    checks.check_eq(
        &format!("drift.{name}.entry_rel"),
        &report.entries.first().map(|entry| entry.rel.as_str()),
        &Some("sample.csv"),
    );
    let stale_reason = match report.entries.first().map(|entry| &entry.outcome) {
        Some(PairOutcome::Stale { reason }) => Some(reason.clone()),
        _ => None,
    };
    checks.check(
        &format!("drift.{name}.outcome_is_stale"),
        stale_reason.is_some(),
    );
    checks.check(
        &format!("drift.{name}.stale_reason_nonempty"),
        stale_reason
            .as_ref()
            .is_some_and(|reason| !reason.is_empty()),
    );
    checks.check_eq(
        &format!("drift.{name}.adapter_calls_csv"),
        &report.adapter_calls.csv,
        &expected_csv_calls,
    );
    let entries: Vec<Value> = report
        .entries
        .iter()
        .map(|entry| {
            json!({
                "rel": entry.rel,
                "outcome_kind": outcome_kind(&entry.outcome),
                "outcome": tv(&entry.outcome),
            })
        })
        .collect();
    let file_before_after =
        |snapshot_before: &diff_local::scan::DirectorySnapshot,
         snapshot_after: &diff_local::scan::DirectorySnapshot| {
            let before = snapshot_before
                .entries
                .iter()
                .find(|entry| entry.rel == "sample.csv");
            let after = snapshot_after
                .entries
                .iter()
                .find(|entry| entry.rel == "sample.csv");
            let before_revision = before.and_then(|e| e.content_revision.clone());
            let after_revision = after.and_then(|e| e.content_revision.clone());
            let before_mtime = before.map(|e| (e.mtime_unix_seconds, e.mtime_nanos));
            let after_mtime = after.map(|e| (e.mtime_unix_seconds, e.mtime_nanos));
            json!({
                "before_mtime_seconds": before.and_then(|e| e.mtime_unix_seconds),
                "after_mtime_seconds": after.and_then(|e| e.mtime_unix_seconds),
                "before_revision": before_revision,
                "after_revision": after_revision,
                "digest_changed": before_revision != after_revision,
                "mtime_unchanged": before_mtime == after_mtime,
            })
        };
    json!({
        "hook_fired": fired,
        "state": enum_str(&report.state),
        "results_valid": report.results_valid,
        "read_only": report.read_only,
        "adapter_calls": tv(&report.adapter_calls),
        "drift": tv(&report.drift),
        "entries": entries,
        "entries_count": report.entries.len(),
        "outcome_is_stale": stale_reason.is_some(),
        "stale_reason": stale_reason,
        "no_compared_outcomes": no_compared_outcomes(&report.entries),
        "left_snapshots_equal": left_snapshots_equal,
        "right_snapshots_equal": right_snapshots_equal,
        "left_sample_snapshot": file_before_after(&report.left_before, &report.left_after),
        "right_sample_snapshot": file_before_after(&report.right_before, &report.right_after),
    })
}

fn main() {
    let run_id = std::env::var("DIFF_ENGINE_RUN_ID").unwrap_or_else(|_| "r2-01".to_owned());
    let mut checks = Checks::new();
    let mut validations: Vec<Value> = Vec::new();

    // ------------------------------------------------------------------
    // parity
    // ------------------------------------------------------------------
    let fixed_read_only_proof;
    let parity_entries_count;
    let parity_section = {
        load_and_assert_review_strings(&mut checks);
        let root = TempRoot::new("parity");
        let (left, right) = write_fixed_sample_dirs(root.path());
        let template = csv_template(CompareMode::Semantic);
        let options = DirectoryOptions::new(template.clone());
        checks.check_eq(
            "parity.default_threshold",
            &options.semantic_threshold_bytes,
            &4_194_304,
        );
        checks.check(
            "parity.quick_skip_default_false",
            !options.quick_skip_on_metadata_match,
        );
        let cancel = diff_local::scan::DirectoryCancel::new();
        let report = compare_directories(&left, &right, &options, &cancel);

        checks.check_eq(
            "parity.adapter_version",
            &report.adapter_version.as_str(),
            &"dir-local/1",
        );
        checks.check(
            "parity.state_complete",
            report.state == DirectoryState::Complete,
        );
        checks.check("parity.results_valid", report.results_valid);
        checks.check("parity.read_only", report.read_only);
        checks.check_eq(
            "parity.adapter_calls",
            &report.adapter_calls,
            &AdapterCalls {
                csv: 3,
                text: 0,
                total: 3,
            },
        );
        checks.check("parity.scan_issues_empty", report.scan_issues.is_empty());
        checks.check("parity.drift_none", report.drift.is_none());
        checks.check(
            "parity.snapshots_before_after_equal",
            report.left_before == report.left_after && report.right_before == report.right_after,
        );
        checks.check_eq("parity.entries_count", &report.entries.len(), &3);
        parity_entries_count = report.entries.len();
        checks.check_eq(
            "parity.entries_order",
            &report
                .entries
                .iter()
                .map(|entry| entry.rel.as_str())
                .collect::<Vec<_>>(),
            &vec!["boundary.csv", "outside.csv", "within.csv"],
        );

        let mut files_values = Vec::new();
        let mut quick_proof_entries = Vec::new();
        let mut all_equal = true;
        let mut all_quick_match = true;
        let mut all_validate_ok = true;
        for (rel, rhs, expected_semantic, expected_importance) in [
            (
                "within.csv",
                WITHIN_RHS,
                SemanticVerdict::Equivalent,
                Importance::Minor,
            ),
            (
                "boundary.csv",
                BOUNDARY_RHS,
                SemanticVerdict::Equivalent,
                Importance::Minor,
            ),
            (
                "outside.csv",
                OUTSIDE_RHS,
                SemanticVerdict::Different,
                Importance::Major,
            ),
        ] {
            let entry = report_entry(&report, rel);
            let (result, adapter, quick, semantic_skip) = compared(entry);
            checks.check_eq(
                &format!("parity.{rel}.adapter_csv"),
                &adapter,
                &AdapterKind::Csv,
            );
            checks.check(
                &format!("parity.{rel}.semantic_skip_none"),
                semantic_skip.is_none(),
            );
            let directory_ok = validate_result(
                &mut checks,
                &mut validations,
                "parity",
                &format!("{rel}_directory"),
                result,
            );
            let standalone = standalone_result(
                &template,
                rel,
                WITHIN_LHS.as_bytes(),
                rhs.as_bytes(),
                FIXED_LEN as u64,
                Some(MTIME_SECONDS as i64),
            );
            let standalone_ok = validate_result(
                &mut checks,
                &mut validations,
                "parity",
                &format!("{rel}_standalone"),
                &standalone,
            );
            let standalone_raw = tv(&standalone);
            let directory_raw = tv(result);
            let mut mismatches = Vec::new();
            if standalone_raw != directory_raw {
                json_mismatches("", &standalone_raw, &directory_raw, &mut mismatches);
            }
            let equal = standalone_raw == directory_raw && standalone == *result;
            checks.check(&format!("parity.{rel}.full_result_equal"), equal);
            checks.check(
                &format!("parity.{rel}.serialized_equal"),
                standalone_raw == directory_raw,
            );
            checks.check_eq(
                &format!("parity.{rel}.semantic_verdict"),
                &result.semantic.verdict,
                &expected_semantic,
            );
            checks.check_eq(
                &format!("parity.{rel}.bytes_verdict"),
                &result.bytes.verdict,
                &BytesVerdict::Different,
            );
            checks.check_eq(
                &format!("parity.{rel}.semantic_basis"),
                &result.semantic.basis,
                &Basis::CsvCells,
            );
            checks.check_eq(
                &format!("parity.{rel}.coverage_state"),
                &result.coverage.state,
                &CoverageState::Complete,
            );
            checks.check_eq(
                &format!("parity.{rel}.changes_len"),
                &result.changes.len(),
                &1,
            );
            let change = &result.changes[0];
            checks.check_eq(
                &format!("parity.{rel}.importance"),
                &change.importance,
                &expected_importance,
            );
            checks.check_eq(
                &format!("parity.{rel}.left_span"),
                &change
                    .left
                    .as_ref()
                    .map(|loc| (loc.span.start, loc.span.end)),
                &Some((11, 16)),
            );
            checks.check_eq(
                &format!("parity.{rel}.right_span"),
                &change
                    .right
                    .as_ref()
                    .map(|loc| (loc.span.start, loc.span.end)),
                &Some((19, 24)),
            );
            let quick = quick.expect("quick proof present");
            let quick_ok = validate_result(
                &mut checks,
                &mut validations,
                "parity",
                &format!("{rel}_quick"),
                quick,
            );
            let quick_meta = quick.metadata.as_ref();
            let quick_match =
                quick_meta.is_some_and(|meta| meta.verdict == QuickVerdict::MetadataMatch);
            checks.check(&format!("parity.{rel}.quick_metadata_match"), quick_match);
            checks.check_eq(
                &format!("parity.{rel}.quick_bytes_unknown"),
                &quick.bytes.verdict,
                &BytesVerdict::Unknown,
            );
            checks.check_eq(
                &format!("parity.{rel}.quick_semantic_unknown"),
                &quick.semantic.verdict,
                &SemanticVerdict::Unknown,
            );
            checks.check_eq(
                &format!("parity.{rel}.quick_coverage_reason"),
                &quick.coverage.reason,
                &Some(GapReason::QuickMetadataOnly),
            );
            let quick_shape_ok =
                quick_unknown_shape(quick, QuickVerdict::MetadataMatch, Some(true));
            let quick_spans_ok = unchecked_span_matches(quick, FIXED_LEN as u64);
            checks.check(&format!("parity.{rel}.quick_unknown_shape"), quick_shape_ok);
            checks.check(
                &format!("parity.{rel}.quick_unchecked_spans_25"),
                quick_spans_ok,
            );
            let quick_verdict = quick_meta
                .map(|meta| enum_str(&meta.verdict))
                .unwrap_or_default();
            all_equal &= equal;
            all_quick_match &= quick_match && quick_shape_ok && quick_spans_ok;
            all_validate_ok &= directory_ok && standalone_ok && quick_ok;
            quick_proof_entries.push(json!({
                "rel": rel,
                "quick_metadata_verdict": quick_verdict,
                "quick_bytes_verdict": enum_str(&quick.bytes.verdict),
                "quick_semantic_verdict": enum_str(&quick.semantic.verdict),
                "quick_coverage_reason": quick.coverage.reason.map(|reason| enum_str(&reason)),
                "quick_unchecked_spans_25": quick_spans_ok,
                "full_semantic_verdict": enum_str(&result.semantic.verdict),
                "full_change_importance": enum_str(&change.importance),
                "full_changes_len": result.changes.len(),
            }));
            files_values.push(json!({
                "rel": rel,
                "full_result_equal": equal,
                "serialized_equal": standalone_raw == directory_raw,
                "field_by_field_mismatches": mismatches,
                "standalone_raw": standalone_raw,
                "directory_raw": directory_raw,
                "validate": {
                    "standalone_ok": standalone_ok,
                    "directory_ok": directory_ok,
                    "quick_ok": quick_ok,
                },
                "adapter": enum_str(&adapter),
                "semantic_skip": tv(&semantic_skip),
                "expected_semantic_verdict": enum_str(&expected_semantic),
                "semantic_verdict": enum_str(&result.semantic.verdict),
                "semantic_basis": enum_str(&result.semantic.basis),
                "bytes_verdict": enum_str(&result.bytes.verdict),
                "coverage_state": enum_str(&result.coverage.state),
                "important_change": change_to_json(change),
                "quick_metadata_match": quick_match,
                "quick_unknown_shape": quick_shape_ok,
                "quick_unchecked_spans_25": quick_spans_ok,
                "quick_coverage": tv(&quick.coverage),
                "quick_raw": tv(quick),
                "quick_summary": result_summary(quick),
            }));
        }
        checks.check("parity.all_results_equal", all_equal);
        checks.check("parity.all_quick_metadata_match", all_quick_match);
        checks.check("parity.all_validate_ok", all_validate_ok);

        fixed_read_only_proof = json!({
            "case": "fixed_three_csv_sample",
            "read_only": report.read_only,
            "drift": tv(&report.drift),
            "left_before_equals_after": report.left_before == report.left_after,
            "right_before_equals_after": report.right_before == report.right_after,
            "left_snapshot_entries": report.left_before.entries.len(),
            "right_snapshot_entries": report.right_before.entries.len(),
            "left_snapshot_entries_detail": tv(&report.left_before.entries),
            "left_snapshot_after_detail": tv(&report.left_after.entries),
            "scan_issues_left_before": tv(&report.left_before.scan_issues),
            "scan_issues_left_after": tv(&report.left_after.scan_issues),
        });

        json!({
            "template": {
                "request_id": template.request_id,
                "mode": enum_str(&template.mode),
                "profile_id": template.profile.id,
                "rule_revision": template.profile.rule_revision,
                "csv_rules": tv(&template.rules.csv),
                "limits": tv(&template.limits),
                "include_changes": template.options.include_changes,
                "threshold_bytes": options.semantic_threshold_bytes,
                "quick_skip_on_metadata_match": options.quick_skip_on_metadata_match,
            },
            "files": files_values,
            "all_results_equal": all_equal,
            "all_quick_metadata_match": all_quick_match,
            "quick_metadata_match_proof": quick_proof_entries,
            "adapter_calls": tv(&report.adapter_calls),
            "state": enum_str(&report.state),
            "results_valid": report.results_valid,
            "read_only": report.read_only,
            "scan_issues": tv(&report.scan_issues),
            "drift": tv(&report.drift),
            "entries": report.entries.iter().map(|entry| json!({
                "rel": entry.rel,
                "outcome_kind": outcome_kind(&entry.outcome),
                "adapter": match &entry.outcome { PairOutcome::Compared { adapter, .. } => enum_str(adapter), _ => String::new() },
            })).collect::<Vec<_>>(),
            "validate_ok": all_validate_ok,
        })
    };

    // ------------------------------------------------------------------
    // quick_skip
    // ------------------------------------------------------------------
    let quick_skip_section = {
        let root = TempRoot::new("quick");
        let (left, right) = write_fixed_sample_dirs(root.path());
        let template = csv_template(CompareMode::Semantic);
        let cancel = diff_local::scan::DirectoryCancel::new();
        let default_options = DirectoryOptions::new(template.clone());
        let default_report = compare_directories(&left, &right, &default_options, &cancel);
        checks.check_eq(
            "quick_skip.default.adapter_calls",
            &default_report.adapter_calls,
            &AdapterCalls {
                csv: 3,
                text: 0,
                total: 3,
            },
        );
        checks.check_eq(
            "quick_skip.default.state",
            &default_report.state,
            &DirectoryState::Complete,
        );
        checks.check_eq(
            "quick_skip.default.entries_count",
            &default_report.entries.len(),
            &3,
        );
        checks.check_eq(
            "quick_skip.default.entries_order",
            &default_report
                .entries
                .iter()
                .map(|entry| entry.rel.as_str())
                .collect::<Vec<_>>(),
            &vec!["boundary.csv", "outside.csv", "within.csv"],
        );
        let mut default_all_quick_match = default_report.entries.len() == 3;
        let mut default_semantic: Vec<String> = Vec::new();
        for entry in &default_report.entries {
            let (result, _, quick, skip) = compared(entry);
            checks.check(
                &format!("quick_skip.default.{}.skip_none", entry.rel),
                skip.is_none(),
            );
            let quick_result = quick.expect("default policy quick proof present");
            let quick_match = quick_result
                .metadata
                .as_ref()
                .is_some_and(|m| m.verdict == QuickVerdict::MetadataMatch);
            let shape_ok =
                quick_unknown_shape(quick_result, QuickVerdict::MetadataMatch, Some(true));
            let spans_ok = unchecked_span_matches(quick_result, FIXED_LEN as u64);
            let reason_ok = quick_result.coverage.reason == Some(GapReason::QuickMetadataOnly);
            checks.check(
                &format!("quick_skip.default.{}.quick_match", entry.rel),
                quick_match,
            );
            checks.check(
                &format!("quick_skip.default.{}.quick_unknown_shape", entry.rel),
                shape_ok,
            );
            checks.check(
                &format!("quick_skip.default.{}.quick_unchecked_spans_25", entry.rel),
                spans_ok,
            );
            checks.check(
                &format!("quick_skip.default.{}.quick_coverage_reason", entry.rel),
                reason_ok,
            );
            default_all_quick_match &= quick_match && shape_ok && spans_ok && reason_ok;
            default_semantic.push(enum_str(&result.semantic.verdict));
        }
        let default_dispatch_forced = default_report.entries.len() == 3
            && default_semantic.iter().all(|verdict| verdict != "unknown");
        checks.check("quick_skip.default.full_dispatch", default_dispatch_forced);
        checks.check(
            "quick_skip.default.all_quick_metadata_match",
            default_all_quick_match,
        );

        let mut options_on = DirectoryOptions::new(template.clone());
        options_on.quick_skip_on_metadata_match = true;
        let report_on = compare_directories(&left, &right, &options_on, &cancel);
        checks.check_eq(
            "quick_skip.policy_on.state",
            &report_on.state,
            &DirectoryState::Partial,
        );
        checks.check_eq(
            "quick_skip.policy_on.adapter_calls",
            &report_on.adapter_calls,
            &AdapterCalls::default(),
        );
        checks.check_eq(
            "quick_skip.policy_on.entries_count",
            &report_on.entries.len(),
            &3,
        );
        checks.check_eq(
            "quick_skip.policy_on.entries_order",
            &report_on
                .entries
                .iter()
                .map(|entry| entry.rel.as_str())
                .collect::<Vec<_>>(),
            &vec!["boundary.csv", "outside.csv", "within.csv"],
        );
        let policy_entries_nonempty = report_on.entries.len() == 3;
        let mut policy_entries = Vec::new();
        let mut never_equivalent = policy_entries_nonempty;
        let mut all_unknown = policy_entries_nonempty;
        let mut all_valid = policy_entries_nonempty;
        for entry in &report_on.entries {
            let (result, adapter, quick, semantic_skip) = compared(entry);
            let ok = validate_result(
                &mut checks,
                &mut validations,
                "quick_skip",
                &format!("policy_on_{}", entry.rel),
                result,
            );
            all_valid &= ok;
            let skip_is_quick = semantic_skip == Some(SemanticSkip::QuickMetadataMatch);
            checks.check(
                &format!("quick_skip.policy_on.{}.skip", entry.rel),
                skip_is_quick,
            );
            checks.check_eq(
                &format!("quick_skip.policy_on.{}.adapter", entry.rel),
                &adapter,
                &AdapterKind::None,
            );
            checks.check(
                &format!("quick_skip.policy_on.{}.quick_some", entry.rel),
                quick.is_some(),
            );
            let semantic_unknown = result.semantic.verdict == SemanticVerdict::Unknown;
            let bytes_unknown = result.bytes.verdict == BytesVerdict::Unknown;
            let meta_basis = result.bytes.basis == Basis::Metadata
                && result.semantic.basis == Basis::Metadata
                && result.coverage.state == CoverageState::None
                && result.coverage.reason == Some(GapReason::QuickMetadataOnly);
            let metadata_match = result.metadata.as_ref().is_some_and(|meta| {
                meta.verdict == QuickVerdict::MetadataMatch
                    && meta.size_equal
                    && meta.mtime_equal == Some(true)
            });
            let shape_ok = quick_unknown_shape(result, QuickVerdict::MetadataMatch, Some(true));
            let spans_ok = unchecked_span_matches(result, FIXED_LEN as u64);
            checks.check(
                &format!("quick_skip.policy_on.{}.unknown", entry.rel),
                semantic_unknown && bytes_unknown,
            );
            checks.check(
                &format!("quick_skip.policy_on.{}.metadata_shape", entry.rel),
                meta_basis,
            );
            checks.check(
                &format!("quick_skip.policy_on.{}.metadata_match", entry.rel),
                metadata_match,
            );
            checks.check(
                &format!("quick_skip.policy_on.{}.quick_unknown_shape", entry.rel),
                shape_ok,
            );
            checks.check(
                &format!(
                    "quick_skip.policy_on.{}.quick_unchecked_spans_25",
                    entry.rel
                ),
                spans_ok,
            );
            checks.check(
                &format!("quick_skip.policy_on.{}.mode_quick", entry.rel),
                result.mode == CompareMode::Quick,
            );
            never_equivalent &= result.semantic.verdict != SemanticVerdict::Equivalent
                && result.semantic.verdict != SemanticVerdict::Different
                && result.bytes.verdict != BytesVerdict::Same
                && result.bytes.verdict != BytesVerdict::Different;
            all_unknown &= semantic_unknown && bytes_unknown && shape_ok && spans_ok;
            all_valid &= ok;
            policy_entries.push(json!({
                "rel": entry.rel,
                "result_mode": enum_str(&result.mode),
                "bytes_verdict": enum_str(&result.bytes.verdict),
                "bytes_basis": enum_str(&result.bytes.basis),
                "bytes_coverage": enum_str(&result.bytes.coverage),
                "semantic_verdict": enum_str(&result.semantic.verdict),
                "semantic_basis": enum_str(&result.semantic.basis),
                "semantic_coverage": enum_str(&result.semantic.coverage),
                "coverage_state": enum_str(&result.coverage.state),
                "coverage_reason": result.coverage.reason.map(|reason| enum_str(&reason)),
                "unchecked_left": tv(&result.coverage.unchecked_left),
                "unchecked_right": tv(&result.coverage.unchecked_right),
                "semantic_skip": tv(&semantic_skip),
                "adapter": enum_str(&adapter),
                "metadata_verdict": result.metadata.as_ref().map(|m| enum_str(&m.verdict)),
                "metadata_match": metadata_match,
                "quick_unknown_shape": shape_ok,
                "quick_unchecked_spans_25": spans_ok,
                "validate_ok": ok,
                "never_equivalent": result.semantic.verdict != SemanticVerdict::Equivalent,
                "raw": tv(result),
            }));
        }
        checks.check(
            "quick_skip.policy_on.entries_nonempty",
            policy_entries_nonempty,
        );
        checks.check(
            "quick_skip.policy_on.never_equivalent",
            policy_entries_nonempty && never_equivalent,
        );
        checks.check(
            "quick_skip.policy_on.all_unknown",
            policy_entries_nonempty && all_unknown,
        );
        checks.check(
            "quick_skip.policy_on.all_validate_ok",
            policy_entries_nonempty && all_valid,
        );

        let mode_quick_template = csv_template(CompareMode::Quick);
        let mode_quick_options = DirectoryOptions::new(mode_quick_template);
        let mode_quick_report = compare_directories(&left, &right, &mode_quick_options, &cancel);
        checks.check_eq(
            "quick_skip.mode_quick.adapter_calls",
            &mode_quick_report.adapter_calls,
            &AdapterCalls::default(),
        );
        checks.check_eq(
            "quick_skip.mode_quick.state",
            &mode_quick_report.state,
            &DirectoryState::Complete,
        );
        checks.check_eq(
            "quick_skip.mode_quick.entries_count",
            &mode_quick_report.entries.len(),
            &3,
        );
        checks.check_eq(
            "quick_skip.mode_quick.entries_order",
            &mode_quick_report
                .entries
                .iter()
                .map(|entry| entry.rel.as_str())
                .collect::<Vec<_>>(),
            &vec!["boundary.csv", "outside.csv", "within.csv"],
        );
        let mode_quick_entries_nonempty = mode_quick_report.entries.len() == 3;
        let mut mode_quick_entries = Vec::new();
        let mut mode_quick_all_unknown = mode_quick_entries_nonempty;
        for entry in &mode_quick_report.entries {
            let (result, adapter, quick, semantic_skip) = compared(entry);
            let ok = validate_result(
                &mut checks,
                &mut validations,
                "quick_skip",
                &format!("mode_quick_{}", entry.rel),
                result,
            );
            let metadata_match = result.metadata.as_ref().is_some_and(|meta| {
                meta.verdict == QuickVerdict::MetadataMatch
                    && meta.size_equal
                    && meta.mtime_equal == Some(true)
            });
            let shape_ok = quick_unknown_shape(result, QuickVerdict::MetadataMatch, Some(true));
            let spans_ok = unchecked_span_matches(result, FIXED_LEN as u64);
            let reason_ok = result.coverage.reason == Some(GapReason::QuickMetadataOnly);
            let unknown = result.bytes.verdict == BytesVerdict::Unknown
                && result.semantic.verdict == SemanticVerdict::Unknown
                && shape_ok
                && spans_ok;
            checks.check(
                &format!("quick_skip.mode_quick.{}.unknown", entry.rel),
                unknown,
            );
            checks.check(
                &format!("quick_skip.mode_quick.{}.metadata_match", entry.rel),
                metadata_match,
            );
            checks.check(
                &format!("quick_skip.mode_quick.{}.quick_unknown_shape", entry.rel),
                shape_ok,
            );
            checks.check(
                &format!(
                    "quick_skip.mode_quick.{}.quick_unchecked_spans_25",
                    entry.rel
                ),
                spans_ok,
            );
            checks.check(
                &format!("quick_skip.mode_quick.{}.quick_coverage_reason", entry.rel),
                reason_ok,
            );
            checks.check(
                &format!("quick_skip.mode_quick.{}.adapter_none", entry.rel),
                adapter == AdapterKind::None && quick.is_none() && semantic_skip.is_none(),
            );
            mode_quick_all_unknown &= unknown && metadata_match && reason_ok && ok;
            mode_quick_entries.push(json!({
                "rel": entry.rel,
                "result_mode": enum_str(&result.mode),
                "bytes_verdict": enum_str(&result.bytes.verdict),
                "bytes_basis": enum_str(&result.bytes.basis),
                "semantic_verdict": enum_str(&result.semantic.verdict),
                "coverage_reason": result.coverage.reason.map(|reason| enum_str(&reason)),
                "unchecked_left": tv(&result.coverage.unchecked_left),
                "unchecked_right": tv(&result.coverage.unchecked_right),
                "metadata_verdict": result.metadata.as_ref().map(|m| enum_str(&m.verdict)),
                "metadata_match": metadata_match,
                "quick_unknown_shape": shape_ok,
                "quick_unchecked_spans_25": spans_ok,
                "adapter": enum_str(&adapter),
                "validate_ok": ok,
                "raw": tv(result),
            }));
        }
        checks.check(
            "quick_skip.mode_quick.entries_nonempty",
            mode_quick_entries_nonempty,
        );
        checks.check(
            "quick_skip.mode_quick.all_unknown_zero_calls",
            mode_quick_entries_nonempty
                && mode_quick_all_unknown
                && mode_quick_report.adapter_calls.total == 0,
        );

        // Metadata mismatch still runs full comparison for that file.
        let root_mismatch = TempRoot::new("quick-mismatch");
        let (left2, right2) = write_fixed_sample_dirs(root_mismatch.path());
        write_file_with_mtime(
            &right2.join("within.csv"),
            WITHIN_RHS.as_bytes(),
            MTIME_SECONDS + 1,
        );
        stabilize_directory_mtimes(root_mismatch.path());
        let mismatch_report = compare_directories(&left2, &right2, &options_on, &cancel);
        let (mismatch_result, mismatch_adapter, mismatch_quick, mismatch_skip) =
            compared(report_entry(&mismatch_report, "within.csv"));
        let mismatch_ok = validate_result(
            &mut checks,
            &mut validations,
            "quick_skip",
            "metadata_mismatch_within",
            mismatch_result,
        );
        checks.check_eq(
            "quick_skip.metadata_mismatch.adapter_calls",
            &mismatch_report.adapter_calls,
            &AdapterCalls {
                csv: 1,
                text: 0,
                total: 1,
            },
        );
        checks.check_eq(
            "quick_skip.metadata_mismatch.state",
            &mismatch_report.state,
            &DirectoryState::Partial,
        );
        checks.check_eq(
            "quick_skip.metadata_mismatch.entries_count",
            &mismatch_report.entries.len(),
            &3,
        );
        checks.check_eq(
            "quick_skip.metadata_mismatch.entries_order",
            &mismatch_report
                .entries
                .iter()
                .map(|entry| entry.rel.as_str())
                .collect::<Vec<_>>(),
            &vec!["boundary.csv", "outside.csv", "within.csv"],
        );
        checks.check_eq(
            "quick_skip.metadata_mismatch.adapter",
            &mismatch_adapter,
            &AdapterKind::Csv,
        );
        checks.check(
            "quick_skip.metadata_mismatch.skip_none",
            mismatch_skip.is_none(),
        );
        checks.check_eq(
            "quick_skip.metadata_mismatch.semantic_verdict",
            &mismatch_result.semantic.verdict,
            &SemanticVerdict::Equivalent,
        );
        checks.check_eq(
            "quick_skip.metadata_mismatch.quick_verdict",
            &mismatch_quick
                .and_then(|q| q.metadata.as_ref())
                .map(|m| enum_str(&m.verdict)),
            &Some("metadata_different".to_owned()),
        );
        let within_quick_shape_ok = mismatch_quick.is_some_and(|quick_result| {
            quick_unknown_shape(quick_result, QuickVerdict::MetadataDifferent, Some(false))
        });
        let within_quick_spans_ok = mismatch_quick
            .is_some_and(|quick_result| unchecked_span_matches(quick_result, FIXED_LEN as u64));
        checks.check(
            "quick_skip.metadata_mismatch.within_quick_unknown_shape",
            within_quick_shape_ok,
        );
        checks.check(
            "quick_skip.metadata_mismatch.within_quick_unchecked_spans_25",
            within_quick_spans_ok,
        );

        let mut others_quick_skipped = mismatch_report.entries.len() == 3;
        for rel in ["boundary.csv", "outside.csv"] {
            let (other_result, other_adapter, other_quick, other_skip) =
                compared(report_entry(&mismatch_report, rel));
            let skip_ok = other_skip == Some(SemanticSkip::QuickMetadataMatch);
            let metadata_match = other_result.metadata.as_ref().is_some_and(|meta| {
                meta.verdict == QuickVerdict::MetadataMatch
                    && meta.size_equal
                    && meta.mtime_equal == Some(true)
            });
            let shape_ok =
                quick_unknown_shape(other_result, QuickVerdict::MetadataMatch, Some(true));
            let spans_ok = unchecked_span_matches(other_result, FIXED_LEN as u64);
            let quick_duplicate_ok =
                other_quick.is_some_and(|quick_result| quick_result == other_result);
            let ok = other_adapter == AdapterKind::None
                && skip_ok
                && metadata_match
                && shape_ok
                && spans_ok
                && quick_duplicate_ok;
            checks.check(
                &format!("quick_skip.metadata_mismatch.{rel}.quick_skipped"),
                ok,
            );
            others_quick_skipped &= ok;
        }
        checks.check(
            "quick_skip.metadata_mismatch.others_quick_skipped",
            others_quick_skipped,
        );

        json!({
            "default_policy": {
                "quick_skip_on_metadata_match": false,
                "state": enum_str(&default_report.state),
                "entries_count": default_report.entries.len(),
                "adapter_calls": tv(&default_report.adapter_calls),
                "dispatch_forced": default_dispatch_forced,
                "semantic_verdicts": default_semantic,
                "all_quick_metadata_match": default_all_quick_match,
            },
            "policy_on": {
                "quick_skip_on_metadata_match": true,
                "state": enum_str(&report_on.state),
                "entries_count": report_on.entries.len(),
                "results_valid": report_on.results_valid,
                "read_only": report_on.read_only,
                "adapter_calls": tv(&report_on.adapter_calls),
                "entries": policy_entries,
                "entries_nonempty": policy_entries_nonempty,
                "never_equivalent": never_equivalent,
                "all_unknown": all_unknown,
                "all_validate_ok": all_valid,
            },
            "mode_quick_template": {
                "state": enum_str(&mode_quick_report.state),
                "entries_count": mode_quick_report.entries.len(),
                "adapter_calls": tv(&mode_quick_report.adapter_calls),
                "entries": mode_quick_entries,
                "entries_nonempty": mode_quick_entries_nonempty,
            },
            "metadata_mismatch_full_dispatch": {
                "state": enum_str(&mismatch_report.state),
                "entries_count": mismatch_report.entries.len(),
                "adapter_calls": tv(&mismatch_report.adapter_calls),
                "within": {
                    "adapter": enum_str(&mismatch_adapter),
                    "semantic_skip": tv(&mismatch_skip),
                    "semantic_verdict": enum_str(&mismatch_result.semantic.verdict),
                    "quick_metadata_verdict": mismatch_quick.and_then(|q| q.metadata.as_ref()).map(|m| enum_str(&m.verdict)),
                    "quick_unknown_shape": within_quick_shape_ok,
                    "quick_unchecked_spans_25": within_quick_spans_ok,
                    "validate_ok": mismatch_ok,
                },
                "others_quick_skipped": others_quick_skipped,
            },
        })
    };

    // ------------------------------------------------------------------
    // threshold
    // ------------------------------------------------------------------
    let threshold_section = {
        let template = csv_template(CompareMode::Semantic);
        checks.check_eq(
            "threshold.default_read_bytes",
            &template.limits.read_bytes,
            &(64 * 1024 * 1024),
        );
        checks.check_eq(
            "threshold.default_decode_item_bytes",
            &template.limits.decode_item_bytes,
            &(4 * 1024 * 1024),
        );
        let cancel = diff_local::scan::DirectoryCancel::new();
        let options = DirectoryOptions::new(template.clone());
        let mut cases = Vec::new();
        let mut flag_4194303_executes = false;
        let mut flag_4194304_skips = false;
        let mut flag_4194305_skips = false;
        for target in [4_194_303_u64, 4_194_304_u64, 4_194_305_u64] {
            let root = TempRoot::new(&format!("threshold-{target}"));
            let (left, right) = write_padded_csv_pair(root.path(), target as usize);
            let left_file_len = std::fs::metadata(left.join("sample.csv"))
                .expect("left sample metadata")
                .len();
            let right_file_len = std::fs::metadata(right.join("sample.csv"))
                .expect("right sample metadata")
                .len();
            checks.check_eq(
                &format!("threshold.{target}.file_len_left"),
                &left_file_len,
                &target,
            );
            checks.check_eq(
                &format!("threshold.{target}.file_len_right"),
                &right_file_len,
                &target,
            );
            let skipped = target >= options.semantic_threshold_bytes;
            let report = compare_directories(&left, &right, &options, &cancel);
            let (result, adapter, _, semantic_skip) = compared(report_entry(&report, "sample.csv"));
            let observed_skipped = semantic_skip.is_some();
            checks.check_eq(
                &format!("threshold.{target}.observed_skip_matches_expected"),
                &observed_skipped,
                &skipped,
            );
            match target {
                4_194_303 => {
                    flag_4194303_executes = !observed_skipped
                        && report.adapter_calls.csv == 1
                        && result.semantic.verdict == SemanticVerdict::Equivalent;
                }
                4_194_304 => {
                    flag_4194304_skips = observed_skipped
                        && report.adapter_calls.total == 0
                        && result.semantic.verdict == SemanticVerdict::Unknown;
                }
                4_194_305 => {
                    flag_4194305_skips = observed_skipped
                        && report.adapter_calls.total == 0
                        && result.semantic.verdict == SemanticVerdict::Unknown;
                }
                _ => {}
            }
            let validate_ok = validate_result(
                &mut checks,
                &mut validations,
                "threshold",
                &format!("size_{target}"),
                result,
            );
            let expected_calls = if skipped {
                AdapterCalls::default()
            } else {
                AdapterCalls {
                    csv: 1,
                    text: 0,
                    total: 1,
                }
            };
            checks.check_eq(
                &format!("threshold.{target}.adapter_calls"),
                &report.adapter_calls,
                &expected_calls,
            );
            checks.check_eq(
                &format!("threshold.{target}.state"),
                &report.state,
                &if skipped {
                    DirectoryState::Partial
                } else {
                    DirectoryState::Complete
                },
            );
            checks.check_eq(
                &format!("threshold.{target}.bytes_verdict"),
                &result.bytes.verdict,
                &BytesVerdict::Different,
            );
            checks.check_eq(
                &format!("threshold.{target}.bytes_basis"),
                &result.bytes.basis,
                &Basis::Bytewise,
            );
            checks.check_eq(
                &format!("threshold.{target}.bytes_coverage"),
                &result.bytes.coverage,
                &CoverageState::Complete,
            );
            if skipped {
                checks.check_eq(
                    &format!("threshold.{target}.adapter_none"),
                    &adapter,
                    &AdapterKind::None,
                );
                checks.check_eq(
                    &format!("threshold.{target}.semantic_skip"),
                    &semantic_skip,
                    &Some(SemanticSkip::ThresholdExceeded {
                        threshold_bytes: options.semantic_threshold_bytes,
                        left_size: target,
                        right_size: target,
                    }),
                );
                checks.check_eq(
                    &format!("threshold.{target}.semantic_verdict"),
                    &result.semantic.verdict,
                    &SemanticVerdict::Unknown,
                );
                checks.check_eq(
                    &format!("threshold.{target}.semantic_basis"),
                    &result.semantic.basis,
                    &Basis::None,
                );
                checks.check_eq(
                    &format!("threshold.{target}.semantic_coverage"),
                    &result.semantic.coverage,
                    &CoverageState::None,
                );
                checks.check_eq(
                    &format!("threshold.{target}.coverage_state"),
                    &result.coverage.state,
                    &CoverageState::Partial,
                );
                checks.check_eq(
                    &format!("threshold.{target}.coverage_reason"),
                    &result.coverage.reason,
                    &Some(GapReason::SemanticThresholdExceeded),
                );
                checks.check(
                    &format!("threshold.{target}.adapter_version_none"),
                    result.adapter_version.is_none(),
                );
                checks.check(
                    &format!("threshold.{target}.limit_error"),
                    result.errors.len() == 1
                        && result.errors[0].code == ErrorCode::LimitExceeded
                        && result.errors[0].limit.is_none()
                        && result.errors[0].side == Some(diff_core::Side::Left)
                        && result.errors[0]
                            .message
                            .contains("semantic adapter skipped")
                        && result.errors[0]
                            .message
                            .contains(&format!("input size {target}"))
                        && result.errors[0].message.contains("threshold 4194304"),
                );
                checks.check(
                    &format!("threshold.{target}.not_equivalent"),
                    result.semantic.verdict != SemanticVerdict::Equivalent
                        && result.semantic.verdict != SemanticVerdict::Different,
                );
            } else {
                checks.check_eq(
                    &format!("threshold.{target}.adapter_csv"),
                    &adapter,
                    &AdapterKind::Csv,
                );
                checks.check(
                    &format!("threshold.{target}.semantic_skip_none"),
                    semantic_skip.is_none(),
                );
                checks.check_eq(
                    &format!("threshold.{target}.semantic_verdict"),
                    &result.semantic.verdict,
                    &SemanticVerdict::Equivalent,
                );
                checks.check_eq(
                    &format!("threshold.{target}.semantic_basis"),
                    &result.semantic.basis,
                    &Basis::CsvCells,
                );
                checks.check_eq(
                    &format!("threshold.{target}.coverage_state"),
                    &result.coverage.state,
                    &CoverageState::Complete,
                );
                checks.check_eq(
                    &format!("threshold.{target}.changes_len"),
                    &result.changes.len(),
                    &1,
                );
                checks.check_eq(
                    &format!("threshold.{target}.importance"),
                    &result.changes[0].importance,
                    &Importance::Minor,
                );
            }
            checks.check_eq(
                &format!("threshold.{target}.skipped_flag"),
                &observed_skipped,
                &(target >= 4_194_304),
            );
            cases.push(json!({
                "target_size": target,
                "file_bytes": {"left": left_file_len, "right": right_file_len},
                "threshold_bytes": options.semantic_threshold_bytes,
                "skipped": observed_skipped,
                "expected_skipped": skipped,
                "state": enum_str(&report.state),
                "adapter_calls": tv(&report.adapter_calls),
                "semantic_skip": tv(&semantic_skip),
                "result": tv(result),
                "result_summary": result_summary(result),
                "validate_ok": validate_ok,
            }));
        }

        // Threshold 0 on a 25-byte sample.
        let root_zero = TempRoot::new("threshold-zero");
        let (left_zero, right_zero) = single_sample_dirs(root_zero.path());
        let left_zero_len = std::fs::metadata(left_zero.join("sample.csv"))
            .expect("zero left metadata")
            .len();
        let right_zero_len = std::fs::metadata(right_zero.join("sample.csv"))
            .expect("zero right metadata")
            .len();
        let mut zero_options = DirectoryOptions::new(template.clone());
        zero_options.semantic_threshold_bytes = 0;
        let zero_report = compare_directories(&left_zero, &right_zero, &zero_options, &cancel);
        let (zero_result, zero_adapter, _, zero_skip) =
            compared(report_entry(&zero_report, "sample.csv"));
        let zero_ok = validate_result(
            &mut checks,
            &mut validations,
            "threshold",
            "threshold_zero_25",
            zero_result,
        );
        checks.check_eq(
            "threshold.zero.adapter_calls",
            &zero_report.adapter_calls,
            &AdapterCalls::default(),
        );
        checks.check_eq(
            "threshold.zero.state",
            &zero_report.state,
            &DirectoryState::Partial,
        );
        checks.check_eq("threshold.zero.adapter", &zero_adapter, &AdapterKind::None);
        checks.check_eq(
            "threshold.zero.semantic_skip",
            &zero_skip,
            &Some(SemanticSkip::ThresholdExceeded {
                threshold_bytes: 0,
                left_size: 25,
                right_size: 25,
            }),
        );
        checks.check_eq(
            "threshold.zero.bytes_verdict",
            &zero_result.bytes.verdict,
            &BytesVerdict::Different,
        );
        checks.check_eq(
            "threshold.zero.semantic_verdict",
            &zero_result.semantic.verdict,
            &SemanticVerdict::Unknown,
        );
        checks.check_eq(
            "threshold.zero.semantic_basis",
            &zero_result.semantic.basis,
            &Basis::None,
        );
        checks.check_eq(
            "threshold.zero.coverage_state",
            &zero_result.coverage.state,
            &CoverageState::Partial,
        );
        checks.check_eq(
            "threshold.zero.coverage_reason",
            &zero_result.coverage.reason,
            &Some(GapReason::SemanticThresholdExceeded),
        );
        checks.check(
            "threshold.zero.error_message",
            zero_result.errors.len() == 1
                && zero_result.errors[0].code == ErrorCode::LimitExceeded
                && zero_result.errors[0].side == Some(diff_core::Side::Left)
                && zero_result.errors[0]
                    .message
                    .contains("semantic adapter skipped: input size 25 >= threshold 0"),
        );
        let zero_skipped = zero_skip.is_some()
            && zero_adapter == AdapterKind::None
            && zero_report.adapter_calls.total == 0
            && zero_result.semantic.verdict == SemanticVerdict::Unknown
            && zero_result.coverage.reason == Some(GapReason::SemanticThresholdExceeded);
        checks.check("threshold.zero.skipped_observed", zero_skipped);
        let zero_case = json!({
            "target_size": 25,
            "file_bytes": {"left": left_zero_len, "right": right_zero_len},
            "threshold_bytes": 0,
            "skipped": zero_skipped,
            "state": enum_str(&zero_report.state),
            "adapter_calls": tv(&zero_report.adapter_calls),
            "semantic_skip": tv(&zero_skip),
            "result": tv(zero_result),
            "result_summary": result_summary(zero_result),
            "validate_ok": zero_ok,
        });
        json!({
            "default_threshold_bytes": 4_194_304,
            "limits": {
                "read_bytes": template.limits.read_bytes,
                "decode_item_bytes": template.limits.decode_item_bytes,
                "note": "default Limits used; the 4,194,303-byte case row body stays below the default 4 MiB decode_item_bytes so limits do not mask the threshold result",
            },
            "size_bytes": {
                "4_194_303_executes": flag_4194303_executes,
                "4_194_304_skips": flag_4194304_skips,
                "4_194_305_skips": flag_4194305_skips,
                "threshold_0_skips_everything": zero_skipped,
            },
            "cases": cases,
            "threshold_zero_case": zero_case,
        })
    };

    // ------------------------------------------------------------------
    // type_conflict
    // ------------------------------------------------------------------
    let type_conflict_section = {
        let cancel = diff_local::scan::DirectoryCancel::new();
        let template = csv_template(CompareMode::Semantic);
        let options = DirectoryOptions::new(template.clone());

        let root_left_file = TempRoot::new("conflict-left-file");
        let left = root_left_file.path().join("left");
        let right = root_left_file.path().join("right");
        write_file_with_mtime(&left.join("conflict"), b"x", MTIME_SECONDS);
        write_file_with_mtime(
            &right.join("conflict").join("child.csv"),
            WITHIN_RHS.as_bytes(),
            MTIME_SECONDS,
        );
        stabilize_directory_mtimes(root_left_file.path());
        let report_lf = compare_directories(&left, &right, &options, &cancel);
        checks.check_eq(
            "type_conflict.left_file.state",
            &report_lf.state,
            &DirectoryState::Partial,
        );
        checks.check_eq(
            "type_conflict.left_file.adapter_calls",
            &report_lf.adapter_calls,
            &AdapterCalls::default(),
        );
        checks.check_eq(
            "type_conflict.left_file.entries",
            &report_lf.entries.len(),
            &1,
        );
        let conflict_lf = report_lf.entries.first().map(|entry| {
            json!({
                "rel": entry.rel,
                "outcome_kind": outcome_kind(&entry.outcome),
                "outcome": tv(&entry.outcome),
            })
        });
        let ok_lf = match report_lf.entries.first().map(|entry| &entry.outcome) {
            Some(PairOutcome::TypeConflict {
                left_is_dir,
                right_is_dir,
                detail,
            }) => {
                !left_is_dir
                    && *right_is_dir
                    && detail.contains("file")
                    && detail.contains("directory")
            }
            _ => false,
        };
        checks.check("type_conflict.left_file.outcome", ok_lf);
        checks.check(
            "type_conflict.left_file.no_child_claim",
            report_lf
                .entries
                .iter()
                .all(|entry| !entry.rel.contains("child")),
        );

        let root_right_file = TempRoot::new("conflict-right-file");
        let left_r = root_right_file.path().join("left");
        let right_r = root_right_file.path().join("right");
        write_file_with_mtime(
            &left_r.join("conflict").join("child.csv"),
            WITHIN_LHS.as_bytes(),
            MTIME_SECONDS,
        );
        write_file_with_mtime(&right_r.join("conflict"), b"x", MTIME_SECONDS);
        stabilize_directory_mtimes(root_right_file.path());
        let report_rf = compare_directories(&left_r, &right_r, &options, &cancel);
        checks.check_eq(
            "type_conflict.right_file.state",
            &report_rf.state,
            &DirectoryState::Partial,
        );
        checks.check_eq(
            "type_conflict.right_file.adapter_calls",
            &report_rf.adapter_calls,
            &AdapterCalls::default(),
        );
        let ok_rf = match report_rf.entries.first().map(|entry| &entry.outcome) {
            Some(PairOutcome::TypeConflict {
                left_is_dir,
                right_is_dir,
                detail,
            }) => {
                *left_is_dir
                    && !right_is_dir
                    && detail.contains("directory")
                    && detail.contains("file")
            }
            _ => false,
        };
        checks.check("type_conflict.right_file.outcome", ok_rf);
        checks.check(
            "type_conflict.right_file.no_child_claim",
            report_rf
                .entries
                .iter()
                .all(|entry| !entry.rel.contains("child")),
        );

        let root_orphan = TempRoot::new("orphan-evidence");
        let left_o = root_orphan.path().join("left");
        let right_o = root_orphan.path().join("right");
        write_file_with_mtime(&left_o.join("only_left.csv"), b"left", MTIME_SECONDS);
        write_file_with_mtime(&right_o.join("only_right.csv"), b"right", MTIME_SECONDS);
        stabilize_directory_mtimes(root_orphan.path());
        let report_orphan = compare_directories(&left_o, &right_o, &options, &cancel);
        checks.check_eq(
            "type_conflict.orphans.state",
            &report_orphan.state,
            &DirectoryState::Complete,
        );
        checks.check(
            "type_conflict.orphans.no_scan_issues",
            report_orphan.scan_issues.is_empty(),
        );
        checks.check_eq(
            "type_conflict.orphans.left_outcome",
            &report_orphan.entries.first().map(|e| e.outcome.clone()),
            &Some(PairOutcome::LeftOnly { is_dir: false }),
        );
        checks.check_eq(
            "type_conflict.orphans.right_outcome",
            &report_orphan.entries.get(1).map(|e| e.outcome.clone()),
            &Some(PairOutcome::RightOnly { is_dir: false }),
        );

        let root_nested = TempRoot::new("nested-evidence");
        let left_n = root_nested.path().join("left");
        let right_n = root_nested.path().join("right");
        write_file_with_mtime(
            &left_n.join("sub").join("within.csv"),
            WITHIN_LHS.as_bytes(),
            MTIME_SECONDS,
        );
        write_file_with_mtime(
            &right_n.join("sub").join("within.csv"),
            WITHIN_RHS.as_bytes(),
            MTIME_SECONDS,
        );
        stabilize_directory_mtimes(root_nested.path());
        let report_nested = compare_directories(&left_n, &right_n, &options, &cancel);
        let (nested_result, nested_adapter, _, _) =
            compared(report_entry(&report_nested, "sub/within.csv"));
        let nested_ok = validate_result(
            &mut checks,
            &mut validations,
            "type_conflict",
            "nested_within",
            nested_result,
        );
        let nested_standalone = standalone_result(
            &template,
            "sub/within.csv",
            WITHIN_LHS.as_bytes(),
            WITHIN_RHS.as_bytes(),
            FIXED_LEN as u64,
            Some(MTIME_SECONDS as i64),
        );
        checks.check(
            "type_conflict.nested.parity_equal",
            nested_result == &nested_standalone && nested_ok,
        );
        checks.check_eq(
            "type_conflict.nested.adapter",
            &nested_adapter,
            &AdapterKind::Csv,
        );
        checks.check_eq(
            "type_conflict.nested.state",
            &report_nested.state,
            &DirectoryState::Complete,
        );

        json!({
            "left_file_right_dir": {
                "state": enum_str(&report_lf.state),
                "results_valid": report_lf.results_valid,
                "read_only": report_lf.read_only,
                "adapter_calls": tv(&report_lf.adapter_calls),
                "entries": tv(&report_lf.entries),
                "conflict": conflict_lf,
                "no_child_claims": report_lf.entries.iter().all(|e| !e.rel.contains("child")),
                "no_left_right_only_claims": report_lf.entries.iter().all(|e| !matches!(e.outcome, PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. })),
                "validate_ok": ok_lf,
            },
            "right_file_left_dir": {
                "state": enum_str(&report_rf.state),
                "results_valid": report_rf.results_valid,
                "read_only": report_rf.read_only,
                "adapter_calls": tv(&report_rf.adapter_calls),
                "entries": tv(&report_rf.entries),
                "no_child_claims": report_rf.entries.iter().all(|e| !e.rel.contains("child")),
                "validate_ok": ok_rf,
            },
            "orphans": {
                "state": enum_str(&report_orphan.state),
                "results_valid": report_orphan.results_valid,
                "read_only": report_orphan.read_only,
                "scan_issues": tv(&report_orphan.scan_issues),
                "adapter_calls": tv(&report_orphan.adapter_calls),
                "entries": tv(&report_orphan.entries),
                "note": "LeftOnly/RightOnly are presence differences on complete scans, not deletion claims",
            },
            "nested_parity": {
                "state": enum_str(&report_nested.state),
                "adapter_calls": tv(&report_nested.adapter_calls),
                "rel": "sub/within.csv",
                "adapter": enum_str(&nested_adapter),
                "standalone_equal": nested_result == &nested_standalone,
                "validate_ok": nested_ok,
                "left_snapshot_rels": report_nested.left_before.entries.iter().map(|e| e.rel.clone()).collect::<Vec<_>>(),
            },
        })
    };

    // ------------------------------------------------------------------
    // orphan_vs_incomplete (junction)
    // ------------------------------------------------------------------
    let junction_read_only_proof;
    let orphan_section = {
        let root = TempRoot::new("junction-evidence");
        let left = root.path().join("left");
        let right = root.path().join("right");
        let target = root.path().join("target");
        std::fs::create_dir_all(&left).expect("create left");
        std::fs::create_dir_all(&target).expect("create target");
        write_file_with_mtime(&target.join("inside_a.csv"), b"a", MTIME_SECONDS);
        write_file_with_mtime(&target.join("inside_b.csv"), b"b", MTIME_SECONDS);
        write_file_with_mtime(
            &right.join("link").join("inside_a.csv"),
            b"a",
            MTIME_SECONDS,
        );
        write_file_with_mtime(
            &right.join("link").join("inside_b.csv"),
            b"b",
            MTIME_SECONDS,
        );
        write_file_with_mtime(&left.join("orphan_left.csv"), b"orphan", MTIME_SECONDS);
        let link_path = left.join("link");
        let junction_result = create_junction(&link_path, &target);
        let junction_created = junction_result.is_ok();
        checks.check("orphan_vs_incomplete.junction_created", junction_created);
        if let Err(error) = &junction_result {
            checks.record("orphan_vs_incomplete.junction_error", false, error.clone());
        }
        if junction_created {
            stabilize_directory_mtimes(root.path());
        }

        let mut raw_scan_fields = Value::Null;
        let mut listing_incomplete = false;
        let mut descent_reported_inside_a: Option<bool> = None;
        if junction_created {
            let raw_cancel = diff_local::scan::DirectoryCancel::new();
            let raw_scan = diff_local::scan::scan_local_tree(&left, &raw_cancel, &NoopControl)
                .expect("raw local scan of junction root");
            if let Some(entry) = raw_scan.entries.get(Path::new("link")) {
                listing_incomplete = entry.listing_incomplete;
                descent_reported_inside_a = Some(
                    raw_scan
                        .entries
                        .contains_key(&Path::new("link").join("inside_a.csv")),
                );
                raw_scan_fields = json!({
                    "entry_rel": "link",
                    "is_dir": entry.is_dir(),
                    "is_link": entry.is_link(),
                    "kind": enum_str(&entry.kind),
                    "listing_incomplete": entry.listing_incomplete,
                    "descent_reported_inside_a": descent_reported_inside_a,
                    "scan_errors": tv(&raw_scan.errors.iter().map(|e| json!({"rel": slash_rel(&e.rel), "message": e.message})).collect::<Vec<_>>()),
                    "scan_root_incomplete": raw_scan.root_incomplete,
                });
            }
            checks.check(
                "orphan_vs_incomplete.local_scanner_lists_junction_incomplete",
                listing_incomplete,
            );
        } else {
            checks.check(
                "orphan_vs_incomplete.local_scanner_lists_junction_incomplete",
                false,
            );
        }

        let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
        let cancel = diff_local::scan::DirectoryCancel::new();
        let report = compare_directories(&left, &right, &options, &cancel);
        checks.check_eq(
            "orphan_vs_incomplete.state",
            &report.state,
            &DirectoryState::Partial,
        );
        checks.check("orphan_vs_incomplete.results_valid", report.results_valid);
        checks.check("orphan_vs_incomplete.read_only", report.read_only);
        checks.check("orphan_vs_incomplete.drift_none", report.drift.is_none());
        checks.check_eq(
            "orphan_vs_incomplete.adapter_calls",
            &report.adapter_calls,
            &AdapterCalls::default(),
        );
        let mut unknown_rels = Vec::new();
        let mut forbidden_orphan_claims = false;
        for entry in &report.entries {
            if entry.rel.starts_with("link/") {
                if matches!(
                    entry.outcome,
                    PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. }
                ) {
                    forbidden_orphan_claims = true;
                }
                if let PairOutcome::Unknown { reason, detail } = &entry.outcome {
                    checks.check_eq(
                        &format!("orphan_vs_incomplete.{}.reason", entry.rel),
                        &enum_str(reason),
                        &"incomplete_subtree".to_owned(),
                    );
                    checks.check(
                        &format!("orphan_vs_incomplete.{}.detail", entry.rel),
                        !detail.is_empty(),
                    );
                    unknown_rels.push(entry.rel.clone());
                }
            }
        }
        checks.check_eq(
            "orphan_vs_incomplete.unknown_children",
            &unknown_rels,
            &vec![
                "link/inside_a.csv".to_owned(),
                "link/inside_b.csv".to_owned(),
            ],
        );
        checks.check_eq(
            "orphan_vs_incomplete.entries_exact",
            &report
                .entries
                .iter()
                .map(|entry| entry.rel.as_str())
                .collect::<Vec<_>>(),
            &vec!["link/inside_a.csv", "link/inside_b.csv", "orphan_left.csv"],
        );
        checks.check(
            "orphan_vs_incomplete.no_link_directory_entry",
            report.entries.iter().all(|entry| entry.rel != "link"),
        );
        checks.check_eq(
            "orphan_vs_incomplete.local_scanner_descent_reported_inside_a",
            &descent_reported_inside_a,
            &Some(false),
        );
        checks.check(
            "orphan_vs_incomplete.no_orphan_claim_for_junction_children",
            !forbidden_orphan_claims,
        );
        checks.check_eq(
            "orphan_vs_incomplete.top_level_orphan",
            &report_entry(&report, "orphan_left.csv").outcome,
            &PairOutcome::LeftOnly { is_dir: false },
        );
        let link_issue_ok = report.scan_issues.iter().any(|issue| {
            issue.side == diff_core::Side::Left
                && issue.rel == "link"
                && issue.message.contains("incomplete")
        });
        checks.check(
            "orphan_vs_incomplete.scan_issues_link_incomplete",
            link_issue_ok,
        );
        let snapshot_link = report
            .left_before
            .entries
            .iter()
            .find(|entry| entry.rel == "link");
        checks.check(
            "orphan_vs_incomplete.snapshot_records_junction",
            snapshot_link.is_some_and(|entry| entry.is_dir && entry.is_link),
        );
        checks.check(
            "orphan_vs_incomplete.snapshot_link_listing_incomplete",
            snapshot_link.is_some_and(|entry| entry.listing_incomplete),
        );
        checks.check(
            "orphan_vs_incomplete.snapshots_equal",
            report.left_before == report.left_after && report.right_before == report.right_after,
        );
        junction_read_only_proof = json!({
            "case": "junction_incomplete_subtree",
            "read_only": report.read_only,
            "state": enum_str(&report.state),
            "drift": tv(&report.drift),
            "left_before_equals_after": report.left_before == report.left_after,
            "right_before_equals_after": report.right_before == report.right_after,
            "left_before_entries": tv(&report.left_before.entries),
            "left_after_entries": tv(&report.left_after.entries),
            "right_before_entries": tv(&report.right_before.entries),
            "right_after_entries": tv(&report.right_after.entries),
        });

        if junction_created {
            let _ = std::fs::remove_dir(&link_path);
        }

        json!({
            "simulation": junction_simulation_description(),
            "junction_created": junction_created,
            "junction_error": junction_result.err(),
            "local_scanner_scan": raw_scan_fields,
            "local_scanner_listing_incomplete": listing_incomplete,
            "local_scanner_descent_reported_inside_a": descent_reported_inside_a,
            "directory_report": {
                "state": enum_str(&report.state),
                "results_valid": report.results_valid,
                "read_only": report.read_only,
                "drift": tv(&report.drift),
                "adapter_calls": tv(&report.adapter_calls),
                "scan_issues": tv(&report.scan_issues),
                "entries": tv(&report.entries),
                "entries_rels": report.entries.iter().map(|entry| entry.rel.clone()).collect::<Vec<_>>(),
                "no_link_directory_entry": report.entries.iter().all(|entry| entry.rel != "link"),
                "unknown_rels": unknown_rels,
                "forbidden_orphan_claims_present": forbidden_orphan_claims,
                "top_level_orphan_rel": "orphan_left.csv",
                "top_level_orphan_outcome": tv(&report_entry(&report, "orphan_left.csv").outcome),
                "left_before_equals_after": report.left_before == report.left_after,
                "right_before_equals_after": report.right_before == report.right_after,
                "scan_issues_link_incomplete": link_issue_ok,
                "left_snapshot_link": snapshot_link.map(tv),
                "left_snapshot_link_listing_incomplete": snapshot_link.map(|entry| entry.listing_incomplete),
                "right_snapshot_children": report.right_before.entries.iter().filter(|e| e.rel.starts_with("link/")).map(tv).collect::<Vec<_>>(),
            },
        })
    };

    // ------------------------------------------------------------------
    // scan_failure
    // ------------------------------------------------------------------
    let scan_failure_section = {
        let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
        let cancel = diff_local::scan::DirectoryCancel::new();

        let root_missing = TempRoot::new("missing-evidence");
        let left = root_missing.path().join("left");
        let right = root_missing.path().join("missing");
        write_file_with_mtime(&left.join("a.csv"), WITHIN_LHS.as_bytes(), MTIME_SECONDS);
        write_file_with_mtime(&left.join("b.csv"), WITHIN_LHS.as_bytes(), MTIME_SECONDS);
        stabilize_directory_mtimes(root_missing.path());
        let report_missing = compare_directories(&left, &right, &options, &cancel);
        checks.check_eq(
            "scan_failure.missing_root.state",
            &report_missing.state,
            &DirectoryState::Failed,
        );
        checks.check(
            "scan_failure.missing_root.results_invalid",
            !report_missing.results_valid,
        );
        checks.check(
            "scan_failure.missing_root.entries_empty",
            report_missing.entries.is_empty(),
        );
        checks.check(
            "scan_failure.missing_root.has_root_issue",
            report_missing.scan_issues.iter().any(|issue| {
                issue.side == diff_core::Side::Right
                    && issue.rel.is_empty()
                    && !issue.message.is_empty()
            }),
        );
        checks.check_eq(
            "scan_failure.missing_root.adapter_calls",
            &report_missing.adapter_calls,
            &AdapterCalls::default(),
        );

        let root_file = TempRoot::new("file-root-evidence");
        let left_file = root_file.path().join("left_file.txt");
        let right_dir = root_file.path().join("right");
        std::fs::write(&left_file, b"not a directory").expect("write root file fixture");
        write_file_with_mtime(
            &right_dir.join("c.csv"),
            WITHIN_RHS.as_bytes(),
            MTIME_SECONDS,
        );
        stabilize_directory_mtimes(root_file.path());
        let report_file = compare_directories(&left_file, &right_dir, &options, &cancel);
        checks.check_eq(
            "scan_failure.root_is_file.state",
            &report_file.state,
            &DirectoryState::Failed,
        );
        checks.check(
            "scan_failure.root_is_file.results_invalid",
            !report_file.results_valid,
        );
        checks.check(
            "scan_failure.root_is_file.entries_empty",
            report_file.entries.is_empty(),
        );
        checks.check(
            "scan_failure.root_is_file.has_root_issue",
            report_file.scan_issues.iter().any(|issue| {
                issue.side == diff_core::Side::Left
                    && issue.rel.is_empty()
                    && !issue.message.is_empty()
            }),
        );

        json!({
            "missing_root": {
                "state": enum_str(&report_missing.state),
                "results_valid": report_missing.results_valid,
                "read_only": report_missing.read_only,
                "entries_count": report_missing.entries.len(),
                "adapter_calls": tv(&report_missing.adapter_calls),
                "scan_issues": tv(&report_missing.scan_issues),
                "no_orphan_claims": report_missing.entries.is_empty(),
                "drift": tv(&report_missing.drift),
            },
            "root_is_file": {
                "state": enum_str(&report_file.state),
                "results_valid": report_file.results_valid,
                "read_only": report_file.read_only,
                "entries_count": report_file.entries.len(),
                "adapter_calls": tv(&report_file.adapter_calls),
                "scan_issues": tv(&report_file.scan_issues),
                "no_orphan_claims": report_file.entries.is_empty() && !matches!(report_file.entries.first().map(|e| &e.outcome), Some(PairOutcome::RightOnly { .. })),
                "drift": tv(&report_file.drift),
            },
        })
    };

    // ------------------------------------------------------------------
    // cancellation
    // ------------------------------------------------------------------
    let cancellation_section = {
        let root = TempRoot::new("cancel-evidence");
        let (left, right) = write_fixed_sample_dirs(root.path());
        let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
        let cancel = diff_local::scan::DirectoryCancel::new();
        cancel.cancel();
        let report = compare_directories(&left, &right, &options, &cancel);
        checks.check_eq(
            "cancellation.state",
            &report.state,
            &DirectoryState::Cancelled,
        );
        checks.check("cancellation.results_valid_false", !report.results_valid);
        checks.check("cancellation.read_only_false", !report.read_only);
        checks.check_eq("cancellation.entries_count", &report.entries.len(), &0);
        checks.check("cancellation.entries_empty", report.entries.is_empty());
        checks.check(
            "cancellation.no_content_verdict_emitted",
            no_content_verdict_emitted(&report.entries),
        );
        checks.check(
            "cancellation.no_equivalent_or_same_verdict",
            report.entries.iter().all(|entry| match &entry.outcome {
                PairOutcome::Compared { result, .. } => {
                    result.semantic.verdict != SemanticVerdict::Equivalent
                        && result.bytes.verdict != BytesVerdict::Same
                }
                _ => true,
            }),
        );
        checks.check_eq(
            "cancellation.adapter_calls",
            &report.adapter_calls,
            &AdapterCalls::default(),
        );
        checks.check("cancellation.drift_none", report.drift.is_none());
        let snapshots_empty = report.left_before.entries.is_empty()
            && report.right_before.entries.is_empty()
            && report.left_after.entries.is_empty()
            && report.right_after.entries.is_empty();
        checks.check("cancellation.snapshots_empty", snapshots_empty);
        json!({
            "pre_cancelled_before_scan": true,
            "state": enum_str(&report.state),
            "results_valid": report.results_valid,
            "read_only": report.read_only,
            "entries_count": report.entries.len(),
            "entries": tv(&report.entries),
            "no_content_verdict_emitted": no_content_verdict_emitted(&report.entries),
            "adapter_calls": tv(&report.adapter_calls),
            "drift": tv(&report.drift),
            "snapshots_empty": snapshots_empty,
        })
    };

    // ------------------------------------------------------------------
    // template_validation
    // ------------------------------------------------------------------
    let template_validation_section = {
        let cancel = diff_local::scan::DirectoryCancel::new();
        let root_schema = TempRoot::new("evidence-bad-schema");
        let left_s = root_schema.path().join("left");
        let right_s = root_schema.path().join("right");
        std::fs::create_dir_all(&left_s).expect("create left");
        std::fs::create_dir_all(&right_s).expect("create right");
        let mut bad_schema = csv_template(CompareMode::Semantic);
        bad_schema.schema_version = "diff-engine/999".to_owned();
        let report_schema = compare_directories(
            &left_s,
            &right_s,
            &DirectoryOptions::new(bad_schema),
            &cancel,
        );
        let schema_error_ok = report_schema.request_errors.first().is_some_and(|error| {
            error.code == ErrorCode::InvalidRequest && error.message.contains("schema_version")
        });
        checks.check_eq(
            "template_validation.bad_schema.state",
            &report_schema.state,
            &DirectoryState::Failed,
        );
        checks.check(
            "template_validation.bad_schema.results_invalid",
            !report_schema.results_valid,
        );
        checks.check(
            "template_validation.bad_schema.read_only_false",
            !report_schema.read_only,
        );
        checks.check(
            "template_validation.bad_schema.entries_empty",
            report_schema.entries.is_empty(),
        );
        checks.check(
            "template_validation.bad_schema.scan_issues_empty",
            report_schema.scan_issues.is_empty(),
        );
        checks.check_eq(
            "template_validation.bad_schema.request_errors_len",
            &report_schema.request_errors.len(),
            &1,
        );
        checks.check(
            "template_validation.bad_schema.request_error",
            schema_error_ok,
        );
        checks.check_eq(
            "template_validation.bad_schema.adapter_calls",
            &report_schema.adapter_calls,
            &AdapterCalls::default(),
        );

        let root_id = TempRoot::new("evidence-bad-request-id");
        let (left_id, right_id) = single_sample_dirs(root_id.path());
        let mut bad_id = csv_template(CompareMode::Semantic);
        bad_id.request_id.clear();
        let report_id =
            compare_directories(&left_id, &right_id, &DirectoryOptions::new(bad_id), &cancel);
        let id_error_ok = report_id.request_errors.first().is_some_and(|error| {
            error.code == ErrorCode::InvalidRequest && error.message.contains("request_id")
        });
        checks.check_eq(
            "template_validation.empty_request_id.state",
            &report_id.state,
            &DirectoryState::Failed,
        );
        checks.check(
            "template_validation.empty_request_id.results_invalid",
            !report_id.results_valid,
        );
        checks.check(
            "template_validation.empty_request_id.entries_empty",
            report_id.entries.is_empty(),
        );
        checks.check(
            "template_validation.empty_request_id.scan_issues_empty",
            report_id.scan_issues.is_empty(),
        );
        checks.check_eq(
            "template_validation.empty_request_id.request_errors_len",
            &report_id.request_errors.len(),
            &1,
        );
        checks.check(
            "template_validation.empty_request_id.request_error",
            id_error_ok,
        );

        let root_ok = TempRoot::new("evidence-valid-empty");
        let left_ok = root_ok.path().join("left");
        let right_ok = root_ok.path().join("right");
        std::fs::create_dir_all(&left_ok).expect("create left");
        std::fs::create_dir_all(&right_ok).expect("create right");
        let report_ok = compare_directories(
            &left_ok,
            &right_ok,
            &DirectoryOptions::new(csv_template(CompareMode::Semantic)),
            &cancel,
        );
        checks.check_eq(
            "template_validation.valid_empty.state",
            &report_ok.state,
            &DirectoryState::Complete,
        );
        checks.check(
            "template_validation.valid_empty.results_valid",
            report_ok.results_valid,
        );
        checks.check(
            "template_validation.valid_empty.read_only",
            report_ok.read_only,
        );
        checks.check(
            "template_validation.valid_empty.entries_empty",
            report_ok.entries.is_empty(),
        );
        checks.check(
            "template_validation.valid_empty.request_errors_empty",
            report_ok.request_errors.is_empty(),
        );
        checks.check(
            "template_validation.valid_empty.scan_issues_empty",
            report_ok.scan_issues.is_empty(),
        );

        json!({
            "bad_schema_version": {
                "state": enum_str(&report_schema.state),
                "results_valid": report_schema.results_valid,
                "read_only": report_schema.read_only,
                "entries_count": report_schema.entries.len(),
                "scan_issues": tv(&report_schema.scan_issues),
                "request_errors": tv(&report_schema.request_errors),
                "adapter_calls": tv(&report_schema.adapter_calls),
                "drift": tv(&report_schema.drift),
                "error_mentions_schema_version": schema_error_ok,
            },
            "empty_request_id": {
                "state": enum_str(&report_id.state),
                "results_valid": report_id.results_valid,
                "entries_count": report_id.entries.len(),
                "scan_issues": tv(&report_id.scan_issues),
                "request_errors": tv(&report_id.request_errors),
                "error_mentions_request_id": id_error_ok,
            },
            "valid_empty_dirs": {
                "state": enum_str(&report_ok.state),
                "results_valid": report_ok.results_valid,
                "read_only": report_ok.read_only,
                "entries_count": report_ok.entries.len(),
                "request_errors": tv(&report_ok.request_errors),
                "scan_issues": tv(&report_ok.scan_issues),
            },
        })
    };

    // ------------------------------------------------------------------
    // stale_invalidation
    // ------------------------------------------------------------------
    let stale_invalidation_section = {
        let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
        let cancel = diff_local::scan::DirectoryCancel::new();
        let root = TempRoot::new("evidence-stale-all");
        let left = root.path().join("left");
        let right = root.path().join("right");
        for name in ["a.csv", "b.csv"] {
            write_file_with_mtime(&left.join(name), WITHIN_LHS.as_bytes(), MTIME_SECONDS);
            write_file_with_mtime(&right.join(name), WITHIN_RHS.as_bytes(), MTIME_SECONDS);
        }
        stabilize_directory_mtimes(root.path());
        let state = RefCell::new((false, false));
        let observer = |event: DirectoryEvent| match event {
            DirectoryEvent::BeforePairRead { rel } if rel == "b.csv" => {
                let change = {
                    let mut state = state.borrow_mut();
                    if !state.0 {
                        state.0 = true;
                        true
                    } else {
                        false
                    }
                };
                if change {
                    replace_file_with_same_metadata(
                        &right.join("b.csv"),
                        OUTSIDE_RHS.as_bytes(),
                        MTIME_SECONDS,
                    );
                }
            }
            DirectoryEvent::AfterPairCompared { rel } if rel == "b.csv" => {
                let restore = {
                    let mut state = state.borrow_mut();
                    if state.0 && !state.1 {
                        state.1 = true;
                        true
                    } else {
                        false
                    }
                };
                if restore {
                    replace_file_with_same_metadata(
                        &right.join("b.csv"),
                        WITHIN_RHS.as_bytes(),
                        MTIME_SECONDS,
                    );
                }
            }
            _ => {}
        };
        let report = compare_directories_observed(&left, &right, &options, &cancel, &observer);
        let (changed_b, restored_b) = *state.borrow();
        let rels: Vec<&str> = report
            .entries
            .iter()
            .map(|entry| entry.rel.as_str())
            .collect();
        let all_stale = report.entries.iter().all(
            |entry| matches!(&entry.outcome, PairOutcome::Stale { reason } if !reason.is_empty()),
        );
        let no_compared = report
            .entries
            .iter()
            .all(|entry| !matches!(entry.outcome, PairOutcome::Compared { .. }));
        let a_stale = matches!(
            report_entry(&report, "a.csv").outcome,
            PairOutcome::Stale { .. }
        );
        let b_stale = matches!(
            report_entry(&report, "b.csv").outcome,
            PairOutcome::Stale { .. }
        );
        checks.check(
            "stale_invalidation.good_entries.observer_changed_b",
            changed_b,
        );
        checks.check(
            "stale_invalidation.good_entries.observer_restored_b",
            restored_b,
        );
        checks.check_eq(
            "stale_invalidation.good_entries.state",
            &report.state,
            &DirectoryState::Stale,
        );
        checks.check(
            "stale_invalidation.good_entries.results_invalid",
            !report.results_valid,
        );
        checks.check(
            "stale_invalidation.good_entries.read_only_false",
            !report.read_only,
        );
        checks.check(
            "stale_invalidation.good_entries.drift_none",
            report.drift.is_none(),
        );
        checks.check(
            "stale_invalidation.good_entries.snapshots_equal",
            report.left_before == report.left_after && report.right_before == report.right_after,
        );
        checks.check_eq(
            "stale_invalidation.good_entries.entries_count",
            &report.entries.len(),
            &2,
        );
        checks.check_eq(
            "stale_invalidation.good_entries.entries_rels",
            &rels,
            &vec!["a.csv", "b.csv"],
        );
        checks.check("stale_invalidation.good_entries.all_stale", all_stale);
        checks.check("stale_invalidation.good_entries.a_is_stale", a_stale);
        checks.check("stale_invalidation.good_entries.b_is_stale", b_stale);
        checks.check("stale_invalidation.good_entries.no_compared", no_compared);
        checks.check_eq(
            "stale_invalidation.good_entries.adapter_calls_csv",
            &report.adapter_calls.csv,
            &1,
        );

        let root_p = TempRoot::new("evidence-stale-presence");
        let left_p = root_p.path().join("left");
        let right_p = root_p.path().join("right");
        write_file_with_mtime(&left_p.join("a.csv"), WITHIN_LHS.as_bytes(), MTIME_SECONDS);
        write_file_with_mtime(&right_p.join("a.csv"), WITHIN_RHS.as_bytes(), MTIME_SECONDS);
        write_file_with_mtime(&left_p.join("extra.csv"), b"extra", MTIME_SECONDS);
        stabilize_directory_mtimes(root_p.path());
        let fired_p = Cell::new(false);
        let observer_p = |event: DirectoryEvent| {
            if let DirectoryEvent::BeforePairRead { rel } = &event {
                if rel == "a.csv" && !fired_p.get() {
                    fired_p.set(true);
                    write_file_with_mtime(&right_p.join("extra.csv"), b"extra", MTIME_SECONDS);
                }
            }
        };
        let report_p =
            compare_directories_observed(&left_p, &right_p, &options, &cancel, &observer_p);
        let rels_p: Vec<&str> = report_p
            .entries
            .iter()
            .map(|entry| entry.rel.as_str())
            .collect();
        let all_stale_p = report_p.entries.iter().all(
            |entry| matches!(&entry.outcome, PairOutcome::Stale { reason } if !reason.is_empty()),
        );
        let no_compared_p = report_p
            .entries
            .iter()
            .all(|entry| !matches!(entry.outcome, PairOutcome::Compared { .. }));
        let extra_stale = matches!(
            report_entry(&report_p, "extra.csv").outcome,
            PairOutcome::Stale { .. }
        );
        let extra_not_left_only = !matches!(
            report_entry(&report_p, "extra.csv").outcome,
            PairOutcome::LeftOnly { .. }
        );
        let drift_p = report_p.drift.as_ref();
        checks.check("stale_invalidation.presence.observer_fired", fired_p.get());
        checks.check_eq(
            "stale_invalidation.presence.state",
            &report_p.state,
            &DirectoryState::Stale,
        );
        checks.check(
            "stale_invalidation.presence.results_invalid",
            !report_p.results_valid,
        );
        checks.check(
            "stale_invalidation.presence.read_only_false",
            !report_p.read_only,
        );
        checks.check("stale_invalidation.presence.drift_some", drift_p.is_some());
        checks.check(
            "stale_invalidation.presence.drift_extra_changed",
            drift_p.is_some_and(|drift| drift.right_changed.contains(&"extra.csv".to_owned())),
        );
        checks.check(
            "stale_invalidation.presence.drift_left_unchanged",
            drift_p.is_some_and(|drift| drift.left_changed.is_empty()),
        );
        checks.check(
            "stale_invalidation.presence.left_snapshots_equal",
            report_p.left_before == report_p.left_after,
        );
        checks.check(
            "stale_invalidation.presence.right_snapshots_differ",
            report_p.right_before != report_p.right_after,
        );
        checks.check_eq(
            "stale_invalidation.presence.entries_rels",
            &rels_p,
            &vec!["a.csv", "extra.csv"],
        );
        checks.check("stale_invalidation.presence.all_stale", all_stale_p);
        checks.check("stale_invalidation.presence.extra_is_stale", extra_stale);
        checks.check(
            "stale_invalidation.presence.extra_not_left_only",
            extra_not_left_only,
        );
        checks.check("stale_invalidation.presence.no_compared", no_compared_p);

        json!({
            "good_entries_invalidated": {
                "state": enum_str(&report.state),
                "results_valid": report.results_valid,
                "read_only": report.read_only,
                "drift": tv(&report.drift),
                "entries_count": report.entries.len(),
                "entries_rels": rels,
                "entries": tv(&report.entries),
                "all_stale": all_stale,
                "a_is_stale": a_stale,
                "b_is_stale": b_stale,
                "no_compared": no_compared,
                "adapter_calls": tv(&report.adapter_calls),
                "left_before_equals_after": report.left_before == report.left_after,
                "right_before_equals_after": report.right_before == report.right_after,
                "observer": {"changed_b": changed_b, "restored_b": restored_b},
            },
            "presence_claim_invalidated": {
                "state": enum_str(&report_p.state),
                "results_valid": report_p.results_valid,
                "read_only": report_p.read_only,
                "drift": tv(&report_p.drift),
                "entries_count": report_p.entries.len(),
                "entries_rels": rels_p,
                "entries": tv(&report_p.entries),
                "all_stale": all_stale_p,
                "extra_is_stale": extra_stale,
                "extra_not_left_only": extra_not_left_only,
                "no_compared": no_compared_p,
                "left_before_equals_after": report_p.left_before == report_p.left_after,
                "right_before_equals_after": report_p.right_before == report_p.right_after,
            },
        })
    };

    // ------------------------------------------------------------------
    // unreadable_files
    // ------------------------------------------------------------------
    let unreadable_files_section = {
        let cancel = diff_local::scan::DirectoryCancel::new();
        let orphan_json = {
            let root = TempRoot::new("evidence-locked-orphan");
            let left = root.path().join("left");
            let right = root.path().join("right");
            write_file_with_mtime(
                &left.join("locked.csv"),
                WITHIN_LHS.as_bytes(),
                MTIME_SECONDS,
            );
            std::fs::create_dir_all(&right).expect("create empty right");
            stabilize_directory_mtimes(root.path());
            if let Some(guard) = open_unreadable_guard(&left.join("locked.csv")) {
                let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
                let report = compare_directories(&left, &right, &options, &cancel);
                guard.restore();
                let entry = report_entry(&report, "locked.csv");
                let unreadable_left = matches!(
                    &entry.outcome,
                    PairOutcome::Unreadable { side, reason }
                        if *side == diff_core::Side::Left && !reason.is_empty()
                );
                let not_orphan = !matches!(
                    entry.outcome,
                    PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. }
                );
                let scan_issue_ok = report.scan_issues.iter().any(|issue| {
                    issue.side == diff_core::Side::Left
                        && issue.rel == "locked.csv"
                        && !issue.message.is_empty()
                });
                let snapshots_equal = report.left_before == report.left_after
                    && report.right_before == report.right_after;
                checks.check_eq(
                    "unreadable_files.orphan.state",
                    &report.state,
                    &DirectoryState::Partial,
                );
                checks.check(
                    "unreadable_files.orphan.results_valid",
                    report.results_valid,
                );
                checks.check("unreadable_files.orphan.read_only", report.read_only);
                checks.check("unreadable_files.orphan.drift_none", report.drift.is_none());
                checks.check_eq(
                    "unreadable_files.orphan.adapter_calls",
                    &report.adapter_calls,
                    &AdapterCalls::default(),
                );
                checks.check_eq(
                    "unreadable_files.orphan.entries_count",
                    &report.entries.len(),
                    &1,
                );
                checks.check(
                    "unreadable_files.orphan.entry_rel",
                    entry.rel == "locked.csv",
                );
                checks.check(
                    "unreadable_files.orphan.entry_unreadable_left",
                    unreadable_left,
                );
                checks.check(
                    "unreadable_files.orphan.not_left_only_or_right_only",
                    not_orphan,
                );
                checks.check("unreadable_files.orphan.scan_issue_rel", scan_issue_ok);
                checks.check("unreadable_files.orphan.snapshots_equal", snapshots_equal);
                json!({
                    "supported": true,
                    "state": enum_str(&report.state),
                    "results_valid": report.results_valid,
                    "read_only": report.read_only,
                    "drift": tv(&report.drift),
                    "adapter_calls": tv(&report.adapter_calls),
                    "entries_count": report.entries.len(),
                    "entries": tv(&report.entries),
                    "entry_unreadable_left": unreadable_left,
                    "not_left_only_or_right_only": not_orphan,
                    "scan_issues": tv(&report.scan_issues),
                    "scan_issue_rel_present": scan_issue_ok,
                    "left_before_equals_after": report.left_before == report.left_after,
                    "right_before_equals_after": report.right_before == report.right_after,
                    "left_snapshot_entries": tv(&report.left_before.entries),
                })
            } else {
                checks.check("unreadable_files.orphan.lock_supported", false);
                json!({"supported": false})
            }
        };

        let paired_quick_json = {
            let root = TempRoot::new("evidence-locked-quick");
            let left = root.path().join("left");
            let right = root.path().join("right");
            write_file_with_mtime(
                &left.join("locked.csv"),
                WITHIN_LHS.as_bytes(),
                MTIME_SECONDS,
            );
            write_file_with_mtime(
                &right.join("locked.csv"),
                WITHIN_RHS.as_bytes(),
                MTIME_SECONDS,
            );
            stabilize_directory_mtimes(root.path());
            if let Some(guard) = open_unreadable_guard(&left.join("locked.csv")) {
                let options = DirectoryOptions::new(csv_template(CompareMode::Quick));
                let report = compare_directories(&left, &right, &options, &cancel);
                guard.restore();
                let entry = report_entry(&report, "locked.csv");
                let unreadable_left = matches!(
                    &entry.outcome,
                    PairOutcome::Unreadable { side, reason }
                        if *side == diff_core::Side::Left && !reason.is_empty()
                );
                let not_compared = !matches!(entry.outcome, PairOutcome::Compared { .. });
                let scan_issue_ok = report.scan_issues.iter().any(|issue| {
                    issue.side == diff_core::Side::Left
                        && issue.rel == "locked.csv"
                        && !issue.message.is_empty()
                });
                let snapshots_equal = report.left_before == report.left_after
                    && report.right_before == report.right_after;
                checks.check_eq(
                    "unreadable_files.paired_quick.state",
                    &report.state,
                    &DirectoryState::Partial,
                );
                checks.check(
                    "unreadable_files.paired_quick.state_not_complete",
                    report.state != DirectoryState::Complete,
                );
                checks.check(
                    "unreadable_files.paired_quick.results_valid",
                    report.results_valid,
                );
                checks.check("unreadable_files.paired_quick.read_only", report.read_only);
                checks.check(
                    "unreadable_files.paired_quick.drift_none",
                    report.drift.is_none(),
                );
                checks.check_eq(
                    "unreadable_files.paired_quick.adapter_calls",
                    &report.adapter_calls,
                    &AdapterCalls::default(),
                );
                checks.check_eq(
                    "unreadable_files.paired_quick.entries_count",
                    &report.entries.len(),
                    &1,
                );
                checks.check(
                    "unreadable_files.paired_quick.entry_unreadable_left",
                    unreadable_left,
                );
                checks.check("unreadable_files.paired_quick.not_compared", not_compared);
                checks.check(
                    "unreadable_files.paired_quick.scan_issue_rel",
                    scan_issue_ok,
                );
                checks.check(
                    "unreadable_files.paired_quick.snapshots_equal",
                    snapshots_equal,
                );
                json!({
                    "supported": true,
                    "mode": "quick",
                    "state": enum_str(&report.state),
                    "state_not_complete": report.state != DirectoryState::Complete,
                    "results_valid": report.results_valid,
                    "read_only": report.read_only,
                    "drift": tv(&report.drift),
                    "adapter_calls": tv(&report.adapter_calls),
                    "entries_count": report.entries.len(),
                    "entries": tv(&report.entries),
                    "entry_unreadable_left": unreadable_left,
                    "not_compared": not_compared,
                    "scan_issues": tv(&report.scan_issues),
                    "scan_issue_rel_present": scan_issue_ok,
                    "left_before_equals_after": report.left_before == report.left_after,
                    "right_before_equals_after": report.right_before == report.right_after,
                })
            } else {
                checks.check("unreadable_files.paired_quick.lock_supported", false);
                json!({"supported": false})
            }
        };

        json!({
            "orphan_left_locked": orphan_json,
            "paired_left_locked_quick_template": paired_quick_json,
        })
    };

    // ------------------------------------------------------------------
    // directory_mtime_tolerance
    // ------------------------------------------------------------------
    let directory_mtime_tolerance_section = {
        let root = TempRoot::new("evidence-dir-mtime");
        let (left, right) = write_fixed_sample_dirs(root.path());
        std::fs::create_dir_all(left.join("observed_dir")).expect("create observed_dir left");
        std::fs::create_dir_all(right.join("observed_dir")).expect("create observed_dir right");
        stabilize_directory_mtimes(root.path());
        let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
        let cancel = diff_local::scan::DirectoryCancel::new();
        let fired = Cell::new(false);
        let left_for_observer = left.clone();
        let observer = |event: DirectoryEvent| {
            if let DirectoryEvent::BeforePairRead { .. } = &event {
                if !fired.get() {
                    fired.set(true);
                    set_directory_mtime(&left_for_observer, MTIME_SECONDS + 100)
                        .expect("set left root dir mtime");
                    set_directory_mtime(
                        &left_for_observer.join("observed_dir"),
                        MTIME_SECONDS + 200,
                    )
                    .expect("set observed_dir mtime");
                }
            }
        };
        let report = compare_directories_observed(&left, &right, &options, &cancel, &observer);
        let all_compared = report
            .entries
            .iter()
            .all(|entry| matches!(entry.outcome, PairOutcome::Compared { .. }));
        let dir_before = report
            .left_before
            .entries
            .iter()
            .find(|entry| entry.rel == "observed_dir");
        let dir_after = report
            .left_after
            .entries
            .iter()
            .find(|entry| entry.rel == "observed_dir");
        let dir_mtime_changed = dir_before.zip(dir_after).is_some_and(|(before, after)| {
            before.is_dir && after.is_dir && before.mtime_unix_seconds != after.mtime_unix_seconds
        });
        let files_unchanged = ["within.csv", "boundary.csv", "outside.csv"]
            .iter()
            .all(|name| {
                let before = report
                    .left_before
                    .entries
                    .iter()
                    .find(|entry| entry.rel == *name);
                let after = report
                    .left_after
                    .entries
                    .iter()
                    .find(|entry| entry.rel == *name);
                before.is_some() && before == after
            });
        checks.check("directory_mtime_tolerance.observer_fired", fired.get());
        checks.check_eq(
            "directory_mtime_tolerance.state",
            &report.state,
            &DirectoryState::Complete,
        );
        checks.check(
            "directory_mtime_tolerance.results_valid",
            report.results_valid,
        );
        checks.check("directory_mtime_tolerance.read_only", report.read_only);
        checks.check(
            "directory_mtime_tolerance.drift_none",
            report.drift.is_none(),
        );
        checks.check_eq(
            "directory_mtime_tolerance.entries_count",
            &report.entries.len(),
            &3,
        );
        checks.check(
            "directory_mtime_tolerance.all_entries_compared",
            all_compared,
        );
        checks.check(
            "directory_mtime_tolerance.dir_mtime_changed",
            dir_mtime_changed,
        );
        checks.check(
            "directory_mtime_tolerance.observed_dir_after_mtime",
            dir_after.is_some_and(|entry| {
                entry.mtime_unix_seconds == Some((MTIME_SECONDS + 200) as i64)
            }),
        );
        checks.check(
            "directory_mtime_tolerance.left_snapshots_differ_by_dir_mtime",
            report.left_before != report.left_after,
        );
        checks.check(
            "directory_mtime_tolerance.right_snapshots_equal",
            report.right_before == report.right_after,
        );
        checks.check("directory_mtime_tolerance.files_unchanged", files_unchanged);

        json!({
            "state": enum_str(&report.state),
            "results_valid": report.results_valid,
            "read_only": report.read_only,
            "drift": tv(&report.drift),
            "entries_count": report.entries.len(),
            "entries_rels": report.entries.iter().map(|entry| entry.rel.clone()).collect::<Vec<_>>(),
            "all_entries_compared": all_compared,
            "left_before_not_equal_after": report.left_before != report.left_after,
            "right_before_equals_after": report.right_before == report.right_after,
            "observed_dir_before": dir_before.map(tv),
            "observed_dir_after": dir_after.map(tv),
            "dir_mtime_changed": dir_mtime_changed,
            "files_unchanged": files_unchanged,
        })
    };

    // ------------------------------------------------------------------
    // pre_epoch
    // ------------------------------------------------------------------
    let pre_epoch_section = {
        let root = TempRoot::new("evidence-pre-epoch");
        let left = root.path().join("left");
        let right = root.path().join("right");
        let requested = UNIX_EPOCH - Duration::new(1, 500_000_000);
        let actual_left =
            write_file_with_system_time(&left.join("old.csv"), WITHIN_LHS.as_bytes(), requested);
        let actual_right =
            write_file_with_system_time(&right.join("old.csv"), WITHIN_RHS.as_bytes(), requested);
        stabilize_directory_mtimes(root.path());
        let expected_left = system_time_floor_parts(actual_left);
        let expected_right = system_time_floor_parts(actual_right);
        let exact_roundtrip = actual_left == requested && actual_right == requested;
        let options = DirectoryOptions::new(csv_template(CompareMode::Quick));
        let cancel = diff_local::scan::DirectoryCancel::new();
        let report = compare_directories(&left, &right, &options, &cancel);
        let (pre_result, pre_adapter, _, pre_skip) = compared(report_entry(&report, "old.csv"));
        let pre_validate_ok = validate_result(
            &mut checks,
            &mut validations,
            "pre_epoch",
            "old_quick",
            pre_result,
        );
        let left_row = report
            .left_before
            .entries
            .iter()
            .find(|entry| entry.rel == "old.csv")
            .expect("left pre-epoch snapshot row");
        let right_row = report
            .right_before
            .entries
            .iter()
            .find(|entry| entry.rel == "old.csv")
            .expect("right pre-epoch snapshot row");
        let left_snapshot_parts = (left_row.mtime_unix_seconds, left_row.mtime_nanos);
        let right_snapshot_parts = (right_row.mtime_unix_seconds, right_row.mtime_nanos);
        let left_matches_floor =
            left_snapshot_parts == (Some(expected_left.0), Some(expected_left.1));
        let right_matches_floor =
            right_snapshot_parts == (Some(expected_right.0), Some(expected_right.1));
        checks.check("pre_epoch.fs_roundtrip_exact", exact_roundtrip);
        checks.check_eq(
            "pre_epoch.requested_floor_parts",
            &system_time_floor_parts(requested),
            &(-2_i64, 500_000_000_u32),
        );
        checks.check_eq(
            "pre_epoch.actual_left_floor_parts",
            &expected_left,
            &(-2_i64, 500_000_000_u32),
        );
        checks.check_eq(
            "pre_epoch.actual_right_floor_parts",
            &expected_right,
            &(-2_i64, 500_000_000_u32),
        );
        checks.check("pre_epoch.left_snapshot_matches_floor", left_matches_floor);
        checks.check(
            "pre_epoch.right_snapshot_matches_floor",
            right_matches_floor,
        );
        checks.check_eq(
            "pre_epoch.left_snapshot_seconds",
            &left_row.mtime_unix_seconds,
            &Some(-2_i64),
        );
        checks.check_eq(
            "pre_epoch.left_snapshot_nanos",
            &left_row.mtime_nanos,
            &Some(500_000_000_u32),
        );
        checks.check_eq(
            "pre_epoch.right_snapshot_seconds",
            &right_row.mtime_unix_seconds,
            &Some(-2_i64),
        );
        checks.check_eq(
            "pre_epoch.right_snapshot_nanos",
            &right_row.mtime_nanos,
            &Some(500_000_000_u32),
        );
        checks.check_eq("pre_epoch.state", &report.state, &DirectoryState::Complete);
        checks.check("pre_epoch.results_valid", report.results_valid);
        checks.check("pre_epoch.read_only", report.read_only);
        checks.check("pre_epoch.drift_none", report.drift.is_none());
        checks.check_eq("pre_epoch.entries_count", &report.entries.len(), &1);
        checks.check_eq("pre_epoch.adapter", &pre_adapter, &AdapterKind::None);
        checks.check("pre_epoch.semantic_skip_none", pre_skip.is_none());
        checks.check("pre_epoch.validate_ok", pre_validate_ok);

        let root_s = TempRoot::new("evidence-subsecond-drift");
        let left_s = root_s.path().join("left");
        let right_s = root_s.path().join("right");
        let base_time = UNIX_EPOCH + Duration::new(MTIME_SECONDS, 250_000_000);
        write_file_with_system_time(&left_s.join("sample.csv"), WITHIN_LHS.as_bytes(), base_time);
        write_file_with_system_time(
            &right_s.join("sample.csv"),
            WITHIN_RHS.as_bytes(),
            base_time,
        );
        stabilize_directory_mtimes(root_s.path());
        let options_s = DirectoryOptions::new(csv_template(CompareMode::Semantic));
        let fired_s = Cell::new(false);
        let right_for_observer = right_s.clone();
        let observer_s = |event: DirectoryEvent| {
            if let DirectoryEvent::BeforePairRead { rel } = &event {
                if rel == "sample.csv" && !fired_s.get() {
                    fired_s.set(true);
                    let file = std::fs::File::options()
                        .write(true)
                        .open(right_for_observer.join("sample.csv"))
                        .expect("open for subsecond mtime change");
                    file.set_modified(UNIX_EPOCH + Duration::new(MTIME_SECONDS, 750_000_000))
                        .expect("set subsecond mtime");
                }
            }
        };
        let report_s =
            compare_directories_observed(&left_s, &right_s, &options_s, &cancel, &observer_s);
        let drift_s = report_s.drift.as_ref();
        let before_row = report_s
            .right_before
            .entries
            .iter()
            .find(|entry| entry.rel == "sample.csv")
            .expect("right before subsecond row");
        let after_row = report_s
            .right_after
            .entries
            .iter()
            .find(|entry| entry.rel == "sample.csv")
            .expect("right after subsecond row");
        let content_revision_unchanged = before_row.content_revision == after_row.content_revision;
        let no_compared_s = report_s
            .entries
            .iter()
            .all(|entry| !matches!(entry.outcome, PairOutcome::Compared { .. }));
        let entry_stale_s = report_s
            .entries
            .iter()
            .all(|entry| matches!(entry.outcome, PairOutcome::Stale { .. }));
        checks.check("pre_epoch.subsecond_drift.observer_fired", fired_s.get());
        checks.check_eq(
            "pre_epoch.subsecond_drift.state",
            &report_s.state,
            &DirectoryState::Stale,
        );
        checks.check(
            "pre_epoch.subsecond_drift.results_invalid",
            !report_s.results_valid,
        );
        checks.check(
            "pre_epoch.subsecond_drift.read_only_false",
            !report_s.read_only,
        );
        checks.check("pre_epoch.subsecond_drift.drift_some", drift_s.is_some());
        checks.check(
            "pre_epoch.subsecond_drift.drift_right_changed",
            drift_s.is_some_and(|drift| drift.right_changed.contains(&"sample.csv".to_owned())),
        );
        checks.check(
            "pre_epoch.subsecond_drift.drift_left_unchanged",
            drift_s.is_some_and(|drift| drift.left_changed.is_empty()),
        );
        checks.check_eq(
            "pre_epoch.subsecond_drift.before_seconds",
            &before_row.mtime_unix_seconds,
            &Some(MTIME_SECONDS as i64),
        );
        checks.check_eq(
            "pre_epoch.subsecond_drift.before_nanos",
            &before_row.mtime_nanos,
            &Some(250_000_000_u32),
        );
        checks.check_eq(
            "pre_epoch.subsecond_drift.after_seconds",
            &after_row.mtime_unix_seconds,
            &Some(MTIME_SECONDS as i64),
        );
        checks.check_eq(
            "pre_epoch.subsecond_drift.after_nanos",
            &after_row.mtime_nanos,
            &Some(750_000_000_u32),
        );
        checks.check(
            "pre_epoch.subsecond_drift.content_revision_unchanged",
            content_revision_unchanged,
        );
        checks.check(
            "pre_epoch.subsecond_drift.entry_stale",
            entry_stale_s && no_compared_s,
        );

        json!({
            "pre_epoch_file": {
                "requested_floor": {"seconds": -2, "nanos": 500_000_000},
                "fs_roundtrip_exact": exact_roundtrip,
                "actual_left_floor": {"seconds": expected_left.0, "nanos": expected_left.1},
                "actual_right_floor": {"seconds": expected_right.0, "nanos": expected_right.1},
                "left_snapshot": tv(left_row),
                "right_snapshot": tv(right_row),
                "left_snapshot_matches_floor": left_matches_floor,
                "right_snapshot_matches_floor": right_matches_floor,
                "state": enum_str(&report.state),
                "results_valid": report.results_valid,
                "read_only": report.read_only,
                "drift": tv(&report.drift),
                "entries_count": report.entries.len(),
                "entries": tv(&report.entries),
                "result_summary": result_summary(pre_result),
                "adapter": enum_str(&pre_adapter),
                "semantic_skip": tv(&pre_skip),
                "validate_ok": pre_validate_ok,
            },
            "subsecond_mtime_drift": {
                "observer_fired": fired_s.get(),
                "state": enum_str(&report_s.state),
                "results_valid": report_s.results_valid,
                "read_only": report_s.read_only,
                "drift": tv(&report_s.drift),
                "right_before": tv(before_row),
                "right_after": tv(after_row),
                "content_revision_unchanged": content_revision_unchanged,
                "entries_count": report_s.entries.len(),
                "entries": tv(&report_s.entries),
                "no_compared": no_compared_s,
            },
        })
    };

    // ------------------------------------------------------------------
    // drift
    // ------------------------------------------------------------------
    let drift_section = {
        let left_replacement = "id,score\n1,10.50\n2,20.00\n";
        let right_replacement = "id,score\n2,20.00\n1,10.06\n";
        checks.check_eq(
            "drift.replacement_left_len",
            &left_replacement.len(),
            &FIXED_LEN,
        );
        checks.check_eq(
            "drift.replacement_right_len",
            &right_replacement.len(),
            &FIXED_LEN,
        );
        let template = csv_template(CompareMode::Semantic);
        let options = DirectoryOptions::new(template.clone());
        let cancel = diff_local::scan::DirectoryCancel::new();

        let root_brl = TempRoot::new("evidence-drift-before-left");
        let (left_brl, right_brl) = single_sample_dirs(root_brl.path());
        let fired_brl = Cell::new(false);
        let observer_brl = |event: DirectoryEvent| {
            if let DirectoryEvent::BeforePairRead { rel } = &event {
                if rel == "sample.csv" && !fired_brl.get() {
                    fired_brl.set(true);
                    replace_file_with_same_metadata(
                        &left_brl.join("sample.csv"),
                        left_replacement.as_bytes(),
                        MTIME_SECONDS,
                    );
                }
            }
        };
        let report_brl =
            compare_directories_observed(&left_brl, &right_brl, &options, &cancel, &observer_brl);
        let brl_json = drift_case(
            &mut checks,
            "before_pair_read_left",
            &report_brl,
            fired_brl.get(),
            true,
            false,
            0,
        );

        let root_brr = TempRoot::new("evidence-drift-before-right");
        let (left_brr, right_brr) = single_sample_dirs(root_brr.path());
        let fired_brr = Cell::new(false);
        let observer_brr = |event: DirectoryEvent| {
            if let DirectoryEvent::BeforePairRead { rel } = &event {
                if rel == "sample.csv" && !fired_brr.get() {
                    fired_brr.set(true);
                    replace_file_with_same_metadata(
                        &right_brr.join("sample.csv"),
                        right_replacement.as_bytes(),
                        MTIME_SECONDS,
                    );
                }
            }
        };
        let report_brr =
            compare_directories_observed(&left_brr, &right_brr, &options, &cancel, &observer_brr);
        let brr_json = drift_case(
            &mut checks,
            "before_pair_read_right",
            &report_brr,
            fired_brr.get(),
            false,
            true,
            0,
        );

        let root_ar = TempRoot::new("evidence-drift-after-right");
        let (left_ar, right_ar) = single_sample_dirs(root_ar.path());
        let fired_ar = Cell::new(false);
        let observer_ar = |event: DirectoryEvent| {
            if let DirectoryEvent::AfterPairCompared { rel } = &event {
                if rel == "sample.csv" && !fired_ar.get() {
                    fired_ar.set(true);
                    replace_file_with_same_metadata(
                        &right_ar.join("sample.csv"),
                        right_replacement.as_bytes(),
                        MTIME_SECONDS,
                    );
                }
            }
        };
        let report_ar =
            compare_directories_observed(&left_ar, &right_ar, &options, &cancel, &observer_ar);
        let ar_json = drift_case(
            &mut checks,
            "after_pair_compared_right",
            &report_ar,
            fired_ar.get(),
            false,
            true,
            1,
        );
        let fresh = compare_directories(&left_ar, &right_ar, &options, &cancel);
        let (fresh_result, fresh_adapter, _, fresh_skip) =
            compared(report_entry(&fresh, "sample.csv"));
        let fresh_ok = validate_result(
            &mut checks,
            &mut validations,
            "drift",
            "fresh_rerun",
            fresh_result,
        );
        checks.check_eq(
            "drift.fresh_rerun.state",
            &fresh.state,
            &DirectoryState::Complete,
        );
        checks.check("drift.fresh_rerun.results_valid", fresh.results_valid);
        checks.check("drift.fresh_rerun.read_only", fresh.read_only);
        checks.check("drift.fresh_rerun.drift_none", fresh.drift.is_none());
        checks.check_eq(
            "drift.fresh_rerun.adapter_calls",
            &fresh.adapter_calls,
            &AdapterCalls {
                csv: 1,
                text: 0,
                total: 1,
            },
        );
        checks.check_eq(
            "drift.fresh_rerun.adapter",
            &fresh_adapter,
            &AdapterKind::Csv,
        );
        checks.check("drift.fresh_rerun.skip_none", fresh_skip.is_none());
        checks.check_eq(
            "drift.fresh_rerun.semantic_verdict",
            &fresh_result.semantic.verdict,
            &SemanticVerdict::Different,
        );
        checks.check_eq(
            "drift.fresh_rerun.bytes_verdict",
            &fresh_result.bytes.verdict,
            &BytesVerdict::Different,
        );
        checks.check_eq(
            "drift.fresh_rerun.changes_len",
            &fresh_result.changes.len(),
            &1,
        );
        checks.check_eq(
            "drift.fresh_rerun.importance",
            &fresh_result.changes[0].importance,
            &Importance::Major,
        );
        checks.check_eq(
            "drift.fresh_rerun.left_span",
            &fresh_result.changes[0]
                .left
                .as_ref()
                .map(|loc| (loc.span.start, loc.span.end)),
            &Some((11, 16)),
        );
        checks.check_eq(
            "drift.fresh_rerun.right_span",
            &fresh_result.changes[0]
                .right
                .as_ref()
                .map(|loc| (loc.span.start, loc.span.end)),
            &Some((19, 24)),
        );

        let root_al = TempRoot::new("evidence-drift-after-left");
        let (left_al, right_al) = single_sample_dirs(root_al.path());
        let fired_al = Cell::new(false);
        let observer_al = |event: DirectoryEvent| {
            if let DirectoryEvent::AfterPairCompared { rel } = &event {
                if rel == "sample.csv" && !fired_al.get() {
                    fired_al.set(true);
                    replace_file_with_same_metadata(
                        &left_al.join("sample.csv"),
                        left_replacement.as_bytes(),
                        MTIME_SECONDS,
                    );
                }
            }
        };
        let report_al =
            compare_directories_observed(&left_al, &right_al, &options, &cancel, &observer_al);
        let al_json = drift_case(
            &mut checks,
            "after_pair_compared_left",
            &report_al,
            fired_al.get(),
            true,
            false,
            1,
        );

        json!({
            "before_pair_read_left": brl_json,
            "before_pair_read_right": brr_json,
            "after_pair_compared_right": ar_json,
            "after_pair_compared_left": al_json,
            "fresh_rerun": {
                "state": enum_str(&fresh.state),
                "results_valid": fresh.results_valid,
                "read_only": fresh.read_only,
                "drift": tv(&fresh.drift),
                "adapter_calls": tv(&fresh.adapter_calls),
                "adapter": enum_str(&fresh_adapter),
                "semantic_skip": tv(&fresh_skip),
                "semantic_verdict": enum_str(&fresh_result.semantic.verdict),
                "bytes_verdict": enum_str(&fresh_result.bytes.verdict),
                "change": fresh_result.changes.first().map(change_to_json),
                "validate_ok": fresh_ok,
                "raw": tv(fresh_result),
            },
        })
    };

    // ------------------------------------------------------------------
    // partial_mixed
    // ------------------------------------------------------------------
    let partial_section = {
        let root = TempRoot::new("partial-evidence");
        let left = root.path().join("left");
        let right = root.path().join("right");
        write_file_with_mtime(
            &left.join("valid.csv"),
            WITHIN_LHS.as_bytes(),
            MTIME_SECONDS,
        );
        write_file_with_mtime(
            &right.join("valid.csv"),
            WITHIN_RHS.as_bytes(),
            MTIME_SECONDS,
        );
        let invalid_left = b"id,score\n1,\xff\n";
        let invalid_right = b"id,score\n1,\xfe\n";
        write_file_with_mtime(&left.join("invalid.csv"), invalid_left, MTIME_SECONDS);
        write_file_with_mtime(&right.join("invalid.csv"), invalid_right, MTIME_SECONDS);
        write_file_with_mtime(
            &left.join("orphan.csv"),
            b"id,score\n1,1.00\n",
            MTIME_SECONDS,
        );
        stabilize_directory_mtimes(root.path());
        let template = csv_template(CompareMode::Semantic);
        let options = DirectoryOptions::new(template.clone());
        let cancel = diff_local::scan::DirectoryCancel::new();
        let report = compare_directories(&left, &right, &options, &cancel);
        checks.check_eq(
            "partial_mixed.state",
            &report.state,
            &DirectoryState::Partial,
        );
        checks.check("partial_mixed.results_valid", report.results_valid);
        checks.check("partial_mixed.read_only", report.read_only);
        checks.check_eq(
            "partial_mixed.adapter_calls",
            &report.adapter_calls,
            &AdapterCalls {
                csv: 2,
                text: 0,
                total: 2,
            },
        );
        checks.check_eq(
            "partial_mixed.entries_order",
            &report
                .entries
                .iter()
                .map(|entry| entry.rel.as_str())
                .collect::<Vec<_>>(),
            &vec!["invalid.csv", "orphan.csv", "valid.csv"],
        );
        let (valid_result, valid_adapter, _, valid_skip) =
            compared(report_entry(&report, "valid.csv"));
        let valid_ok = validate_result(
            &mut checks,
            &mut validations,
            "partial_mixed",
            "valid",
            valid_result,
        );
        let valid_standalone = standalone_result(
            &template,
            "valid.csv",
            WITHIN_LHS.as_bytes(),
            WITHIN_RHS.as_bytes(),
            FIXED_LEN as u64,
            Some(MTIME_SECONDS as i64),
        );
        let valid_equal = serde_json::to_value(&valid_standalone).ok()
            == serde_json::to_value(valid_result).ok()
            && valid_result == &valid_standalone;
        checks.check("partial_mixed.valid_standalone_equal", valid_equal);
        checks.check_eq(
            "partial_mixed.valid_adapter",
            &valid_adapter,
            &AdapterKind::Csv,
        );
        checks.check("partial_mixed.valid_skip_none", valid_skip.is_none());

        let (invalid_result, invalid_adapter, _, invalid_skip) =
            compared(report_entry(&report, "invalid.csv"));
        let invalid_ok = validate_result(
            &mut checks,
            &mut validations,
            "partial_mixed",
            "invalid",
            invalid_result,
        );
        checks.check_eq(
            "partial_mixed.invalid_adapter",
            &invalid_adapter,
            &AdapterKind::Csv,
        );
        checks.check("partial_mixed.invalid_skip_none", invalid_skip.is_none());
        checks.check_eq(
            "partial_mixed.invalid.semantic_verdict",
            &invalid_result.semantic.verdict,
            &SemanticVerdict::Unknown,
        );
        checks.check_eq(
            "partial_mixed.invalid.bytes_verdict",
            &invalid_result.bytes.verdict,
            &BytesVerdict::Different,
        );
        checks.check_eq(
            "partial_mixed.invalid.bytes_basis",
            &invalid_result.bytes.basis,
            &Basis::Bytewise,
        );
        checks.check_eq(
            "partial_mixed.invalid.coverage_state",
            &invalid_result.coverage.state,
            &CoverageState::Partial,
        );
        checks.check_eq(
            "partial_mixed.invalid.coverage_reason",
            &invalid_result.coverage.reason,
            &Some(GapReason::DecodeError),
        );
        checks.check(
            "partial_mixed.invalid.decode_error",
            invalid_result
                .errors
                .iter()
                .any(|error| error.code == ErrorCode::DecodeError),
        );
        checks.check_eq(
            "partial_mixed.orphan_outcome",
            &report_entry(&report, "orphan.csv").outcome,
            &PairOutcome::LeftOnly { is_dir: false },
        );

        json!({
            "state": enum_str(&report.state),
            "results_valid": report.results_valid,
            "read_only": report.read_only,
            "drift": tv(&report.drift),
            "scan_issues": tv(&report.scan_issues),
            "adapter_calls": tv(&report.adapter_calls),
            "entries": report.entries.iter().map(|entry| {
                let mut value = json!({
                    "rel": entry.rel,
                    "outcome_kind": outcome_kind(&entry.outcome),
                    "outcome": tv(&entry.outcome),
                });
                if let PairOutcome::Compared { result, adapter, semantic_skip, .. } = &entry.outcome {
                    value["adapter"] = json!(enum_str(adapter));
                    value["semantic_skip"] = tv(semantic_skip);
                    value["result_summary"] = result_summary(result);
                    value["result"] = tv(result);
                }
                value
            }).collect::<Vec<_>>(),
            "valid_standalone_equal": valid_equal,
            "valid_validate_ok": valid_ok,
            "invalid_validate_ok": invalid_ok,
            "invalid_semantic_unknown_bytes_retained": invalid_result.semantic.verdict == SemanticVerdict::Unknown
                && invalid_result.bytes.verdict == BytesVerdict::Different
                && invalid_result.coverage.reason == Some(GapReason::DecodeError),
        })
    };

    // ------------------------------------------------------------------
    // read_only_proof
    // ------------------------------------------------------------------
    let read_only_proof_section = {
        let fixed = fixed_read_only_proof.clone();
        checks.check(
            "read_only_proof.fixed.read_only",
            fixed["read_only"] == Value::Bool(true),
        );
        checks.check(
            "read_only_proof.fixed.left_snapshots_equal",
            fixed["left_before_equals_after"] == Value::Bool(true),
        );
        checks.check(
            "read_only_proof.fixed.right_snapshots_equal",
            fixed["right_before_equals_after"] == Value::Bool(true),
        );
        let junction = junction_read_only_proof.clone();
        checks.check(
            "read_only_proof.junction.read_only",
            junction["read_only"] == Value::Bool(true),
        );
        checks.check(
            "read_only_proof.junction.left_snapshots_equal",
            junction["left_before_equals_after"] == Value::Bool(true),
        );
        checks.check(
            "read_only_proof.junction.right_snapshots_equal",
            junction["right_before_equals_after"] == Value::Bool(true),
        );
        json!({
            "fixed_sample": fixed,
            "junction_incomplete": junction,
            "note": "read_only is true exactly when before and after snapshots match with no drift; no writes, renames, deletes, temp files or logs were created inside input roots",
        })
    };

    // ------------------------------------------------------------------
    // review_fixes (dispatch, budget preflight, events, path normalization)
    // ------------------------------------------------------------------
    let review_fixes_section = {
        let cancel = diff_local::scan::DirectoryCancel::new();
        let root = TempRoot::new("evidence-budget-preflight");
        let (left, right) = single_sample_dirs(root.path());
        let mut budget_template = csv_template(CompareMode::Semantic);
        budget_template.limits.read_bytes = 10;
        let options = DirectoryOptions::new(budget_template);
        let events = RefCell::new(Vec::new());
        let observer = |event: DirectoryEvent| events.borrow_mut().push(event);
        let report = compare_directories_observed(&left, &right, &options, &cancel, &observer);
        let (budget_result, budget_adapter, _, _) = compared(report_entry(&report, "sample.csv"));
        let budget_snapshot_skipped = [
            &report.left_before,
            &report.right_before,
            &report.left_after,
            &report.right_after,
        ]
        .iter()
        .all(|snapshot| {
            snapshot
                .entries
                .iter()
                .find(|entry| entry.rel == "sample.csv")
                .is_some_and(|entry| entry.content_hash_skipped && entry.content_revision.is_none())
        });
        let budget_read_limit = budget_result.errors.iter().any(|error| {
            error.code == ErrorCode::LimitExceeded
                && error.limit == Some(diff_core::LimitKind::ReadBytes)
        });
        checks.check(
            "review_fixes.budget.state_partial",
            report.state == DirectoryState::Partial,
        );
        checks.check(
            "review_fixes.budget.no_adapter_call",
            report.adapter_calls == AdapterCalls::default()
                && budget_adapter == AdapterKind::None
                && !budget_result.semantic_adapter_invoked,
        );
        checks.check(
            "review_fixes.budget.engine_read_limit",
            budget_result.state == RunState::Failed && budget_read_limit,
        );
        checks.check(
            "review_fixes.budget.snapshot_content_skipped",
            budget_snapshot_skipped,
        );
        checks.check(
            "review_fixes.budget.read_only_false_without_digest_proof",
            !report.read_only && report.drift.is_none(),
        );
        let budget_events = events.into_inner();
        checks.check_eq(
            "review_fixes.budget.events",
            &budget_events,
            &vec![
                DirectoryEvent::BeforePairRead {
                    rel: "sample.csv".to_owned(),
                },
                DirectoryEvent::AfterPairCompared {
                    rel: "sample.csv".to_owned(),
                },
            ],
        );

        // Normal semantic results record adapter dispatch explicitly while the
        // quick proof never does.
        let root_ok = TempRoot::new("evidence-dispatch-flag");
        let (left_ok, right_ok) = single_sample_dirs(root_ok.path());
        let options_ok = DirectoryOptions::new(csv_template(CompareMode::Semantic));
        let report_ok = compare_directories(&left_ok, &right_ok, &options_ok, &cancel);
        let (ok_result, ok_adapter, ok_quick, _) = compared(report_entry(&report_ok, "sample.csv"));
        checks.check(
            "review_fixes.dispatch.result_flag",
            ok_result.semantic_adapter_invoked && ok_adapter == AdapterKind::Csv,
        );
        checks.check(
            "review_fixes.dispatch.quick_flag_false",
            ok_quick
                .as_ref()
                .is_some_and(|quick| !quick.semantic_adapter_invoked),
        );

        // Observer cancellation still emits one AfterPairCompared per paired
        // outcome and BeforePairRead only for the pair that was about to read.
        let root_c = TempRoot::new("evidence-cancel-events");
        let (left_c, right_c) = write_fixed_sample_dirs(root_c.path());
        let cancel_c = diff_local::scan::DirectoryCancel::new();
        let fired = Cell::new(false);
        let cancel_events = RefCell::new(Vec::new());
        let observer_c = |event: DirectoryEvent| {
            cancel_events.borrow_mut().push(event.clone());
            if let DirectoryEvent::BeforePairRead { rel } = &event {
                if rel == "boundary.csv" && !fired.get() {
                    fired.set(true);
                    cancel_c.cancel();
                }
            }
        };
        let report_c = compare_directories_observed(
            &left_c,
            &right_c,
            &DirectoryOptions::new(csv_template(CompareMode::Semantic)),
            &cancel_c,
            &observer_c,
        );
        let events_c = cancel_events.into_inner();
        let before_count = events_c
            .iter()
            .filter(|event| matches!(event, DirectoryEvent::BeforePairRead { .. }))
            .count();
        let after_rels: BTreeSet<String> = events_c
            .iter()
            .filter_map(|event| match event {
                DirectoryEvent::AfterPairCompared { rel } => Some(rel.clone()),
                _ => None,
            })
            .collect();
        let entry_rels: BTreeSet<String> = report_c
            .entries
            .iter()
            .map(|entry| entry.rel.clone())
            .collect();
        checks.check(
            "review_fixes.events.before_only_for_read_pair",
            fired.get() && before_count == 1,
        );
        checks.check(
            "review_fixes.events.after_covers_every_paired_outcome",
            after_rels == entry_rels && after_rels.len() == 3,
        );
        checks.check(
            "review_fixes.events.cancelled_state",
            report_c.state == DirectoryState::Cancelled && !report_c.results_valid,
        );

        // Path normalization joins native path components instead of rewriting
        // literal backslashes into separators on every platform.
        let normalized = slash_rel(Path::new("dir/child.csv"));
        let literal_ok = if cfg!(windows) {
            slash_rel(Path::new("dir\\child.csv")) == "dir/child.csv"
        } else {
            slash_rel(Path::new("a\\b")) == "a\\b"
        };
        checks.check(
            "review_fixes.path.native_components",
            normalized == "dir/child.csv" && literal_ok,
        );

        json!({
            "budget_preflight": {
                "state": enum_str(&report.state),
                "read_only": report.read_only,
                "adapter_calls": tv(&report.adapter_calls),
                "snapshot_content_skipped": budget_snapshot_skipped,
                "result_errors": tv(&budget_result.errors),
                "events": tv(&budget_events),
            },
            "dispatch": {
                "semantic_adapter_invoked": ok_result.semantic_adapter_invoked,
                "quick_semantic_adapter_invoked": ok_quick.as_ref().map(|quick| quick.semantic_adapter_invoked),
                "adapter": enum_str(&ok_adapter),
                "adapter_calls": tv(&report_ok.adapter_calls),
            },
            "events": {
                "before_count": before_count,
                "after_rels": after_rels.iter().cloned().collect::<Vec<_>>(),
                "entry_rels": entry_rels.iter().cloned().collect::<Vec<_>>(),
                "state": enum_str(&report_c.state),
            },
            "normalization": {
                "native_join": normalized,
                "literal_backslash_ok": literal_ok,
            },
        })
    };

    // ------------------------------------------------------------------
    // validate
    // ------------------------------------------------------------------
    let validated_result_count = validations.len();
    checks.check(
        "validate.validated_result_count_positive",
        validated_result_count > 0,
    );
    checks.check(
        "validate.validated_result_count_at_least_parity_entries",
        validated_result_count >= parity_entries_count,
    );
    let validate_all_ok = validated_result_count > 0
        && validated_result_count >= parity_entries_count
        && validations
            .iter()
            .all(|entry| entry["ok"] == Value::Bool(true));
    checks.check("validate.all_result_checks_ok", validate_all_ok);
    let validate_section = json!({
        "validated_result_count": validated_result_count,
        "parity_entries_count": parity_entries_count,
        "all_ok": validate_all_ok,
        "checks": validations,
        "invariants": [
            "every compared result satisfies CompareResult::validate()",
            "quick metadata match never promotes bytes past unknown",
            "quick results report unchecked spans [0, declared size) when metadata size is present",
            "threshold skip keeps bytes complete/bytewise but semantic unknown with SemanticThresholdExceeded",
            "drift invalidates every Compared outcome",
            "no content verdict is emitted for pre-cancelled, failed or stale runs",
        ],
    });

    let (assertion_list, failures) = checks.take();
    let assertion_total = assertion_list.len();
    let assertion_passed = assertion_list
        .iter()
        .filter(|entry| entry["passed"] == Value::Bool(true))
        .count();
    let assertion_failed = assertion_total.saturating_sub(assertion_passed);
    let all_passed = assertion_failed == 0 && failures.is_empty();
    let assertion_summary = json!({
        "total": assertion_total,
        "passed": assertion_passed,
        "failed": assertion_failed,
        "all_assertions_passed": all_passed,
    });
    let now = now_secs();
    let command = format!(
        "DIFF_ENGINE_RUN_ID={run_id} cargo run --locked --offline -p diff-local --features directory --example parity_evidence"
    );
    let notes = "Generated from real diff_local::scan, diff_core::compare_pair and std::fs calls against temporary fixtures; stdout is JSON only; diagnostics go to stderr; exits 1 after printing if any named assertion failed.";
    let header = json!({
        "schema": "diff-engine/evidence/1",
        "generated_unix_seconds": now,
        "generated_at_utc": utc_iso8601(now),
        "gate": "G1.3",
        "run_id": run_id,
        "task": "T08",
        "case_id": "V08",
        "product": {
            "workspace": "diff-engine",
            "package": env!("CARGO_PKG_NAME"),
            "version": env!("CARGO_PKG_VERSION"),
            "contract_schema_version": SCHEMA_VERSION,
        },
        "toolchain": {
            "rustc": command_version("rustc"),
            "cargo": command_version("cargo"),
            "target_arch": std::env::consts::ARCH,
            "target_os": std::env::consts::OS,
            "target": format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        },
        "command": command,
        "notes": notes,
    });
    let document = json!({
        "header": header,
        "gate": "G1.3",
        "run_id": run_id,
        "task": "T08",
        "case_id": "V08",
        "cases": {
            "parity": parity_section,
            "quick_skip": quick_skip_section,
            "threshold": threshold_section,
            "type_conflict": type_conflict_section,
            "orphan_vs_incomplete": orphan_section,
            "scan_failure": scan_failure_section,
            "cancellation": cancellation_section,
            "template_validation": template_validation_section,
            "stale_invalidation": stale_invalidation_section,
            "unreadable_files": unreadable_files_section,
            "directory_mtime_tolerance": directory_mtime_tolerance_section,
            "pre_epoch": pre_epoch_section,
            "drift": drift_section,
            "read_only_proof": read_only_proof_section,
            "review_fixes": review_fixes_section,
            "partial_mixed": partial_section,
            "validate": validate_section,
        },
        "assertions": assertion_list,
        "assertion_summary": assertion_summary,
        "all_assertions_passed": all_passed,
    });
    let serialized = serde_json::to_string_pretty(&document).expect("serialize evidence document");
    println!("{serialized}");
    let _ = std::io::stdout().flush();
    if !all_passed {
        eprintln!(
            "parity_evidence: {} of {} assertions failed",
            assertion_failed, assertion_total
        );
        for failure in &failures {
            eprintln!("  - {failure}");
        }
        std::process::exit(1);
    }
}
