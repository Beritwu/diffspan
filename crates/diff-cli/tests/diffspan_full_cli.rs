//! Full black-box CLI integration tests for DiffSpan P8a-3.
//!
//! These tests exercise the real `diffspan` binary across the new subcommands
//! (`compare`, `batch`, `merge`, `drafts`, `dup`, `quarantine`, `search`,
//! `watch`, `backup`, `restore`, `outbound`, `storage`, and `clean`) using
//! four-contrast flows: positive, input change, failure without confirmation,
//! and boundary/error behavior.

#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory rooted under the platform temp directory.
struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(label: &str) -> Self {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("diffspan-p8a3-{label}-{pid}-{counter}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp root");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, relative: impl AsRef<Path>) -> PathBuf {
        self.path.join(relative)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Captured process output.
struct RunOutput {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

fn diffspan() -> Command {
    Command::new(env!("CARGO_BIN_EXE_diffspan"))
}

fn run_with_stdin(args: &[&str], stdin: Option<&str>) -> RunOutput {
    let mut command = diffspan();
    command.args(args);
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    command.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });

    let mut child = command.spawn().expect("spawn diffspan");
    if let Some(input) = stdin {
        let mut child_stdin = child.stdin.take().expect("take child stdin");
        child_stdin
            .write_all(input.as_bytes())
            .expect("write child stdin");
    }
    let output = child.wait_with_output().expect("wait for diffspan");
    RunOutput {
        status: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn run(args: &[&str]) -> RunOutput {
    run_with_stdin(args, None)
}

fn assert_exit(out: &RunOutput, expected: i32, context: &str) {
    let status = out.status;
    let stdout = &out.stdout;
    let stderr = &out.stderr;
    assert_eq!(
        status,
        Some(expected),
        "{context}: expected exit {expected}, got {status:?}\nstdout: {stdout}\nstderr: {stderr}"
    );
}

fn assert_nonzero(out: &RunOutput, context: &str) {
    let status = out.status;
    let stdout = &out.stdout;
    let stderr = &out.stderr;
    assert!(
        !matches!(status, Some(0)),
        "{context}: expected non-zero exit, got {status:?}\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stderr.contains("panicked"),
        "{context}: process panicked\nstderr: {stderr}"
    );
}

fn parse_json(out: &RunOutput) -> Value {
    let stdout = &out.stdout;
    let stderr = &out.stderr;
    serde_json::from_str(stdout).unwrap_or_else(|err| {
        panic!("invalid JSON stdout: {err}\nstdout: {stdout}\nstderr: {stderr}")
    })
}

fn json_u64(json: &Value, pointer: &str) -> u64 {
    json.pointer(pointer)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("missing u64 at {pointer} in {json}"))
}

fn json_bool(json: &Value, pointer: &str) -> bool {
    json.pointer(pointer)
        .and_then(Value::as_bool)
        .unwrap_or_else(|| panic!("missing bool at {pointer} in {json}"))
}

fn json_str<'a>(json: &'a Value, pointer: &str) -> &'a str {
    json.pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing string at {pointer} in {json}"))
}

fn find_string_containing_all<'a>(value: &'a Value, needles: &[&str]) -> Option<&'a str> {
    match value {
        Value::String(text) if needles.iter().all(|needle| text.contains(needle)) => Some(text),
        Value::Array(items) => items
            .iter()
            .find_map(|item| find_string_containing_all(item, needles)),
        Value::Object(map) => map
            .values()
            .find_map(|item| find_string_containing_all(item, needles)),
        _ => None,
    }
}

#[allow(dead_code)]
fn is_non_empty(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|v| v > 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn batch_results(json: &Value) -> &Value {
    json.get("results").unwrap_or(json)
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent directories");
    }
    fs::write(path, bytes).expect("write file");
}

fn read_bytes(path: &Path) -> Vec<u8> {
    match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => {
            let display = path.display();
            panic!("failed to read {display}: {err}");
        }
    }
}

fn read_text(path: &Path) -> String {
    let bytes = read_bytes(path);
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => {
            let display = path.display();
            panic!("non-UTF8 content in {display}: {err}");
        }
    }
}

fn count_files(root: &Path) -> usize {
    if !root.exists() {
        return 0;
    }
    let mut count = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = fs::read_dir(&current).expect("read directory");
        for entry in entries {
            let entry = entry.expect("read directory entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                count += 1;
            }
        }
    }
    count
}

fn path_str(path: &Path) -> String {
    path.display().to_string()
}

#[allow(dead_code)]
fn state_is_absent_or_empty(state_dir: &Path) -> bool {
    if !state_dir.exists() {
        return true;
    }
    fs::read_dir(state_dir)
        .map(|mut entries| entries.next().is_none())
        .unwrap_or(false)
}

/// Asserts that redacted output does not leak any host path for `temp`.
fn assert_redacted(output: &str, temp: &TempRoot) {
    let root = temp.path().display().to_string();
    assert!(
        !output.contains(&root),
        "output leaked temp root path: {output}"
    );
    let root_forward = root.replace('\\', "/");
    assert!(
        !output.contains(&root_forward),
        "output leaked forward-slash temp root path: {output}"
    );
    let temp_dir = std::env::temp_dir().display().to_string();
    assert!(
        !output.contains(&temp_dir),
        "output leaked host temp directory: {output}"
    );
    let temp_dir_forward = temp_dir.replace('\\', "/");
    assert!(
        !output.contains(&temp_dir_forward),
        "output leaked host temp directory (forward slashes): {output}"
    );
    for var in ["USERPROFILE", "HOME"] {
        let Ok(host_home) = std::env::var(var) else {
            continue;
        };
        if host_home.is_empty() {
            continue;
        }
        assert!(
            !output.contains(&host_home),
            "output leaked host home path from {var}: {output}"
        );
        let host_home_forward = host_home.replace('\\', "/");
        assert!(
            !output.contains(&host_home_forward),
            "output leaked host home path from {var} (forward slashes): {output}"
        );
    }
}

fn make_batch_json(requests: &[(&str, &str, &str)]) -> String {
    let encoded: Vec<Value> = requests
        .iter()
        .map(|(id, left, right)| {
            let req = diff_sdk::SdkRequest {
                format: Some("text".to_string()),
                request: diff_sdk::CompareRequest::new(
                    *id,
                    format!("{id}.txt"),
                    diff_sdk::CompareMode::Semantic,
                    diff_sdk::SourceInput::new(format!("left/{id}.txt")),
                    diff_sdk::SourceInput::new(format!("right/{id}.txt")),
                ),
                input: diff_sdk::CompareInput::Inline {
                    left: diff_sdk::ByteInput::utf8(left),
                    right: diff_sdk::ByteInput::utf8(right),
                },
            };
            serde_json::to_value(req).expect("serialize SdkRequest")
        })
        .collect();
    serde_json::json!({
        "schema_version": "diff-engine/1",
        "requests": encoded,
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// Pure-Rust stored-ZIP fixture builders (no external `zip` crate required).
// ---------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn build_stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for (name, data) in files {
        let name_bytes = name.as_bytes();
        let checksum = crc32(data);
        let size = data.len() as u32;
        let offset = out.len() as u32;

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&checksum.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);

    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_docx() -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>
</Types>
"#;
    let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
"#;
    let document = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Public summary</w:t></w:r></w:p>
    <w:p>
      <w:del w:id="1" w:author="Reviewer" w:date="2026-01-01T00:00:00Z">
        <w:r><w:delText>Deleted secret</w:delText></w:r>
      </w:del>
    </w:p>
    <w:p>
      <w:commentRangeStart w:id="0"/>
      <w:r><w:t>Release notes</w:t></w:r>
      <w:commentRangeEnd w:id="0"/>
      <w:r><w:commentReference w:id="0"/></w:r>
    </w:p>
  </w:body>
</w:document>
"#;
    let comments = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:comment w:id="0" w:author="Internal Reviewer" w:date="2026-01-01T00:00:00Z" w:initials="IR">
    <w:p><w:r><w:t>Internal review comment</w:t></w:r></w:p>
  </w:comment>
</w:comments>
"#;
    let document_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>
</Relationships>
"#;

    build_stored_zip(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("word/document.xml", document.as_bytes()),
        ("word/comments.xml", comments.as_bytes()),
        ("word/_rels/document.xml.rels", document_rels.as_bytes()),
    ])
}

fn build_xlsx() -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/comments1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/>
</Types>
"#;
    let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>
"#;
    let workbook = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Public" sheetId="1" r:id="rId1"/>
    <sheet name="InternalMargin" sheetId="2" state="hidden" r:id="rId2"/>
  </sheets>
</workbook>
"#;
    let workbook_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments1.xml"/>
</Relationships>
"#;
    let sheet1 = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>Public</t></is></c></row>
  </sheetData>
</worksheet>
"#;
    let sheet2 = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>InternalMargin</t></is></c></row>
  </sheetData>
</worksheet>
"#;
    let comments = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <authors><author>Internal Reviewer</author></authors>
  <commentList>
    <comment ref="A1" authorId="0">
      <text><t>Margin note</t></text>
    </comment>
  </commentList>
</comments>
"#;

    build_stored_zip(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ("xl/worksheets/sheet2.xml", sheet2.as_bytes()),
        ("xl/comments1.xml", comments.as_bytes()),
    ])
}

// ---------------------------------------------------------------------------
// 1. compare alias + help index + clean safety
// ---------------------------------------------------------------------------

#[test]
fn compare_alias_and_help_index() {
    let temp = TempRoot::new("compare");

    let help = run(&["--help"]);
    assert_exit(&help, 0, "diffspan --help");
    let help_stdout = &help.stdout;
    for subcommand in [
        "compare",
        "batch",
        "merge",
        "drafts",
        "dup",
        "quarantine",
        "search",
        "watch",
        "backup",
        "restore",
        "outbound",
        "storage",
        "clean",
    ] {
        assert!(
            help_stdout.contains(subcommand),
            "help output missing subcommand {subcommand}: {help_stdout}"
        );
    }

    let left = temp.join("left.txt");
    let right = temp.join("right.txt");
    write_file(&left, b"same content\n");
    write_file(&right, b"same content\n");
    let left_str = path_str(&left);
    let right_str = path_str(&right);

    let identical = run(&["compare", &left_str, &right_str, "--json"]);
    assert_exit(&identical, 0, "compare identical files");
    let identical_json = parse_json(&identical);
    assert!(
        identical_json.is_object(),
        "compare JSON should be an object: {identical_json}"
    );

    write_file(&right, b"changed content\n");
    let changed = run(&["compare", &left_str, &right_str, "--json"]);
    assert_exit(&changed, 1, "compare different files");
    let changed_json = parse_json(&changed);
    assert!(
        changed_json.is_object(),
        "compare JSON should be an object: {changed_json}"
    );

    let unknown = run(&["unknown-subcmd-xyz"]);
    assert_exit(&unknown, 2, "unknown subcommand");
    let unknown_stderr = &unknown.stderr;
    assert!(
        !unknown_stderr.contains("panicked"),
        "unknown subcommand panicked: {unknown_stderr}"
    );

    let clean_dir = temp.join("clean-dir");
    fs::create_dir_all(&clean_dir).expect("create clean dir");
    let sentinel = clean_dir.join("sentinel.txt");
    write_file(&sentinel, b"do not touch\n");
    let clean_dir_str = path_str(&clean_dir);
    let clean = run(&["clean", &clean_dir_str]);
    assert_exit(&clean, 2, "clean without preview");
    assert_eq!(read_text(&sentinel), "do not touch\n");
}

// ---------------------------------------------------------------------------
// 2. batch: positive, input change via stdin, empty, invalid JSON
// ---------------------------------------------------------------------------

#[test]
fn batch_positive_change_and_empty_error() {
    let temp = TempRoot::new("batch");

    let batch_path = temp.join("batch.json");
    let batch = make_batch_json(&[
        ("same", "identical text\n", "identical text\n"),
        ("diff", "left text\n", "right text\n"),
    ]);
    write_file(&batch_path, batch.as_bytes());
    let batch_str = path_str(&batch_path);

    let out = run(&["batch", "--input", &batch_str, "--json", "--redact-paths"]);
    assert_exit(&out, 0, "batch file run");
    assert_redacted(&out.stdout, &temp);
    let json = parse_json(&out);
    assert_eq!(json_u64(&json, "/total"), 2);
    assert_eq!(json_u64(&json, "/succeeded"), 2);
    assert_eq!(json_u64(&json, "/failed"), 0);

    let modified = make_batch_json(&[
        ("same", "now changed\n", "identical text\n"),
        ("diff", "left text\n", "right text\n"),
    ]);
    let stdin_out = run_with_stdin(
        &["batch", "--input", "-", "--json", "--redact-paths"],
        Some(&modified),
    );
    assert_exit(&stdin_out, 0, "batch stdin modified");
    let stdin_json = parse_json(&stdin_out);
    assert_eq!(json_u64(&stdin_json, "/total"), 2);
    assert_eq!(json_u64(&stdin_json, "/succeeded"), 2);
    assert_eq!(json_u64(&stdin_json, "/failed"), 0);
    assert_ne!(
        batch_results(&json),
        batch_results(&stdin_json),
        "batch results should change when request content changes"
    );

    let empty_batch = r#"{"schema_version":"diff-engine/1","requests":[]}"#;
    let empty_out = run_with_stdin(
        &["batch", "--input", "-", "--json", "--redact-paths"],
        Some(empty_batch),
    );
    assert_exit(&empty_out, 0, "empty batch");
    let empty_json = parse_json(&empty_out);
    assert_eq!(json_u64(&empty_json, "/total"), 0);
    assert_eq!(json_u64(&empty_json, "/succeeded"), 0);
    assert_eq!(json_u64(&empty_json, "/failed"), 0);

    let bad_path = temp.join("bad.json");
    write_file(&bad_path, b"{ this is not valid json");
    let bad_str = path_str(&bad_path);
    let bad_out = run(&["batch", "--input", &bad_str, "--json", "--redact-paths"]);
    assert_exit(&bad_out, 1, "invalid batch JSON");
    assert_redacted(&bad_out.stdout, &temp);
    assert_redacted(&bad_out.stderr, &temp);

    let empty_input = run_with_stdin(
        &["batch", "--input", "-", "--json", "--redact-paths"],
        Some(""),
    );
    assert_exit(&empty_input, 1, "empty batch input");
    assert_redacted(&empty_input.stderr, &temp);
}

// ---------------------------------------------------------------------------
// 3. merge: text and tree, preview/apply/confirm/conflict/overwrite
// ---------------------------------------------------------------------------

#[test]
fn merge_text_and_tree_four_contrasts() {
    let temp = TempRoot::new("merge");

    let base = temp.join("base.txt");
    let left = temp.join("left.txt");
    let right = temp.join("right.txt");
    write_file(
        &base,
        b"common-one\ncommon-two\ncommon-three\ncommon-four\ncommon-five\n",
    );
    write_file(
        &left,
        b"left-edit\ncommon-two\ncommon-three\ncommon-four\ncommon-five\n",
    );
    write_file(
        &right,
        b"common-one\ncommon-two\ncommon-three\ncommon-four\nright-edit\n",
    );
    let base_str = path_str(&base);
    let left_str = path_str(&left);
    let right_str = path_str(&right);

    let preview = run(&["merge", &base_str, &left_str, &right_str, "--json"]);
    assert_exit(&preview, 0, "merge text preview");
    let preview_json = parse_json(&preview);
    assert!(json_bool(&preview_json, "/read_only"));
    assert!(!json_bool(&preview_json, "/applied"));
    assert!(json_bool(&preview_json, "/is_clean"));
    assert!(
        find_string_containing_all(&preview_json, &["left-edit", "common-two", "right-edit"])
            .is_some(),
        "preview should contain merged text with both edits: {preview_json}"
    );

    let unconfirmed_out = temp.join("unconfirmed.txt");
    let unconfirmed_str = path_str(&unconfirmed_out);
    let unconfirmed = run(&[
        "merge",
        &base_str,
        &left_str,
        &right_str,
        "--apply",
        "--out",
        &unconfirmed_str,
        "--json",
    ]);
    assert_exit(&unconfirmed, 2, "merge apply without confirm");
    assert!(
        !unconfirmed_out.exists(),
        "apply without confirm must not create output"
    );

    let applied_out = temp.join("applied.txt");
    let applied_str = path_str(&applied_out);
    let applied = run(&[
        "merge",
        &base_str,
        &left_str,
        &right_str,
        "--apply",
        "--confirm",
        "--out",
        &applied_str,
        "--json",
    ]);
    assert_exit(&applied, 0, "merge apply with confirm");
    let merged = read_text(&applied_out);
    assert!(
        merged.contains("left-edit"),
        "merged text missing left edit: {merged}"
    );
    assert!(
        merged.contains("right-edit"),
        "merged text missing right edit: {merged}"
    );
    let original_bytes = read_bytes(&applied_out);

    let rerun = run(&[
        "merge",
        &base_str,
        &left_str,
        &right_str,
        "--apply",
        "--confirm",
        "--out",
        &applied_str,
        "--json",
    ]);
    assert_nonzero(&rerun, "merge apply without overwrite");
    assert_eq!(
        read_bytes(&applied_out),
        original_bytes,
        "failed overwrite must preserve existing output bytes"
    );

    // Conflict handling.
    let conflict_base = temp.join("conflict-base.txt");
    let conflict_left = temp.join("conflict-left.txt");
    let conflict_right = temp.join("conflict-right.txt");
    write_file(&conflict_base, b"base-line\n");
    write_file(&conflict_left, b"left-conflict\n");
    write_file(&conflict_right, b"right-conflict\n");
    let conflict_base_str = path_str(&conflict_base);
    let conflict_left_str = path_str(&conflict_left);
    let conflict_right_str = path_str(&conflict_right);

    let conflict_out = temp.join("conflict-out.txt");
    let conflict_out_str = path_str(&conflict_out);
    let refused = run(&[
        "merge",
        &conflict_base_str,
        &conflict_left_str,
        &conflict_right_str,
        "--apply",
        "--confirm",
        "--out",
        &conflict_out_str,
        "--json",
    ]);
    assert_nonzero(&refused, "merge conflict without strategy");
    assert!(
        !conflict_out.exists(),
        "conflicting merge without strategy must not write output"
    );

    let prefer_left_out = temp.join("prefer-left.txt");
    let prefer_left_str = path_str(&prefer_left_out);
    let prefer_left = run(&[
        "merge",
        &conflict_base_str,
        &conflict_left_str,
        &conflict_right_str,
        "--strategy",
        "prefer-left",
        "--apply",
        "--confirm",
        "--out",
        &prefer_left_str,
        "--json",
    ]);
    assert_exit(&prefer_left, 0, "merge conflict prefer-left");
    assert_eq!(read_text(&prefer_left_out), "left-conflict\n");

    let prefer_right_out = temp.join("prefer-right.txt");
    let prefer_right_str = path_str(&prefer_right_out);
    let prefer_right = run(&[
        "merge",
        &conflict_base_str,
        &conflict_left_str,
        &conflict_right_str,
        "--strategy",
        "prefer-right",
        "--apply",
        "--confirm",
        "--out",
        &prefer_right_str,
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&prefer_right, 0, "merge conflict prefer-right");
    assert_eq!(read_text(&prefer_right_out), "right-conflict\n");
    assert_redacted(&prefer_right.stdout, &temp);

    // Tree mode.
    let tree_base = temp.join("tree-base");
    let tree_left = temp.join("tree-left");
    let tree_right = temp.join("tree-right");
    for dir in [&tree_base, &tree_left, &tree_right] {
        fs::create_dir_all(dir).expect("create tree input dir");
    }
    // Base tree content.
    write_file(&tree_base.join("a.txt"), b"a-base\n");
    write_file(&tree_base.join("b.txt"), b"b-base\n");
    // Left modifies only a.txt.
    write_file(&tree_left.join("a.txt"), b"a-left\n");
    write_file(&tree_left.join("b.txt"), b"b-base\n");
    // Right modifies b.txt and adds sub/c.txt (absent in base and left).
    write_file(&tree_right.join("a.txt"), b"a-base\n");
    write_file(&tree_right.join("b.txt"), b"b-right\n");
    write_file(&tree_right.join("sub/c.txt"), b"c-right-added\n");
    let tree_base_str = path_str(&tree_base);
    let tree_left_str = path_str(&tree_left);
    let tree_right_str = path_str(&tree_right);

    let tree_preview = run(&[
        "merge",
        &tree_base_str,
        &tree_left_str,
        &tree_right_str,
        "--json",
    ]);
    assert_exit(&tree_preview, 0, "merge tree preview");
    let tree_preview_json = parse_json(&tree_preview);
    assert!(json_bool(&tree_preview_json, "/read_only"));

    let tree_unconfirmed = temp.join("tree-unconfirmed");
    let tree_unconfirmed_str = path_str(&tree_unconfirmed);
    let tree_unconfirmed_out = run(&[
        "merge",
        &tree_base_str,
        &tree_left_str,
        &tree_right_str,
        "--apply",
        "--out",
        &tree_unconfirmed_str,
        "--json",
    ]);
    assert_exit(&tree_unconfirmed_out, 2, "merge tree apply without confirm");
    assert_eq!(
        count_files(&tree_unconfirmed),
        0,
        "tree apply without confirm must not create files"
    );

    let tree_target = temp.join("tree-target");
    let tree_target_str = path_str(&tree_target);
    let journal = temp.join("merge-journal");
    let journal_str = path_str(&journal);
    let tree_apply = run(&[
        "merge",
        &tree_base_str,
        &tree_left_str,
        &tree_right_str,
        "--apply",
        "--confirm",
        "--out",
        &tree_target_str,
        "--journal",
        &journal_str,
        "--json",
    ]);
    assert_exit(&tree_apply, 0, "merge tree apply with confirm");
    assert_eq!(read_text(&tree_target.join("a.txt")), "a-left\n");
    assert_eq!(read_text(&tree_target.join("b.txt")), "b-right\n");
    assert_eq!(read_text(&tree_target.join("sub/c.txt")), "c-right-added\n");
}

// ---------------------------------------------------------------------------
// 4. drafts: positive, identical drafts, empty args, sensitive path
// ---------------------------------------------------------------------------

#[test]
fn drafts_four_contrasts() {
    let temp = TempRoot::new("drafts");
    let root = temp.join("workspace");
    fs::create_dir_all(&root).expect("create drafts root");

    let v1 = root.join("draft-alpha.txt");
    let v2 = root.join("draft-beta.txt");
    write_file(&v1, b"Shared paragraph\n");
    write_file(&v2, b"Shared paragraph\n\nUNIQUE_PARAGRAPH_BETA\n");
    let v1_str = path_str(&v1);
    let v2_str = path_str(&v2);
    let root_str = path_str(&root);

    let out = run(&[
        "drafts",
        &v1_str,
        &v2_str,
        "--root",
        &root_str,
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&out, 0, "drafts positive");
    assert_redacted(&out.stdout, &temp);
    let json = parse_json(&out);
    assert!(json_bool(&json, "/read_only"));
    let blocked = json
        .get("blocked_from_removal")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing blocked_from_removal array in {json}"));
    let blocked_text = serde_json::to_string(blocked).expect("serialize blocked_from_removal");
    assert!(
        blocked_text.contains("draft-beta"),
        "blocked_from_removal should contain the draft with unique content: {blocked_text}"
    );

    // Input change: make v2 identical to v1.
    write_file(&v2, b"Shared paragraph\n");
    let identical_out = run(&[
        "drafts",
        &v1_str,
        &v2_str,
        "--root",
        &root_str,
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&identical_out, 0, "drafts identical");
    let identical_json = parse_json(&identical_out);
    let identical_blocked = identical_json
        .get("blocked_from_removal")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing blocked_from_removal array in {identical_json}"));
    assert!(
        identical_blocked.is_empty(),
        "identical drafts should not block removal: {identical_blocked:?}"
    );

    let empty_args = run(&["drafts"]);
    assert_exit(&empty_args, 2, "drafts with empty args");

    let env_file = root.join(".env");
    write_file(&env_file, b"SYNTHETIC_PLACEHOLDER=1\n");
    let env_str = path_str(&env_file);
    let sensitive = run(&["drafts", &v1_str, &env_str, "--root", &root_str, "--json"]);
    assert_nonzero(&sensitive, "drafts sensitive .env path");
}

// ---------------------------------------------------------------------------
// 5. dup + storage: positive, changed bytes, empty directory
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
#[test]
fn dup_four_contrasts() {
    let temp = TempRoot::new("dup");
    let dir = temp.join("scan");
    fs::create_dir_all(&dir).expect("create dup dir");

    let duplicate_payload = vec![b'D'; 2048];
    let excluded_payload = vec![b'X'; 1024];
    write_file(&dir.join("a.bin"), &duplicate_payload);
    write_file(&dir.join("b.bin"), &duplicate_payload);
    write_file(&dir.join("unique.txt"), b"unique content\n");
    write_file(&dir.join(".git/config"), &excluded_payload);
    write_file(&dir.join(".env"), &excluded_payload);
    let dir_str = path_str(&dir);

    let out = run(&["dup", &dir_str, "--json", "--redact-paths"]);
    assert_exit(&out, 0, "dup positive");
    assert_redacted(&out.stdout, &temp);
    let json = parse_json(&out);
    assert!(json_bool(&json, "/read_only"));
    assert_eq!(json_u64(&json, "/group_count"), 1);
    assert!(json_bool(&json, "/complete"));
    let reclaimable = json_u64(&json, "/reclaimable_min_bytes");
    assert!(
        reclaimable > 0,
        "expected reclaimable bytes for duplicate pair, got {reclaimable}"
    );

    // Input change: break the duplicate pair.
    let mut modified_payload = duplicate_payload.clone();
    modified_payload[0] = b'M';
    write_file(&dir.join("b.bin"), &modified_payload);
    let changed = run(&["dup", &dir_str, "--json", "--redact-paths"]);
    assert_exit(&changed, 0, "dup changed");
    let changed_json = parse_json(&changed);
    assert_eq!(json_u64(&changed_json, "/group_count"), 0);
    assert!(json_bool(&changed_json, "/complete"));

    // Empty directory behavior for dup and storage.
    let empty = temp.join("empty");
    fs::create_dir_all(&empty).expect("create empty dir");
    let empty_str = path_str(&empty);

    let empty_dup = run(&["dup", &empty_str, "--json"]);
    assert_exit(&empty_dup, 0, "dup empty dir");
    let empty_json = parse_json(&empty_dup);
    assert_eq!(json_u64(&empty_json, "/group_count"), 0);
    assert!(json_bool(&empty_json, "/complete"));

    let storage = run(&["storage", &empty_str, "--json"]);
    assert_exit(&storage, 0, "storage empty dir");
    let storage_json = parse_json(&storage);
    assert_eq!(json_u64(&storage_json, "/total_scanned_bytes"), 0);
}

// ---------------------------------------------------------------------------
// 6. quarantine: stage, list, restore, purge (preview/token/confirm)
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
#[test]
fn quarantine_stage_list_restore_and_purge_four_contrasts() {
    let temp = TempRoot::new("quarantine");
    let root = temp.join("root");
    let state = temp.join("state");
    let cache_a = root.join("node_modules/cache_a.tmp");
    let cache_b = root.join("node_modules/cache_b.tmp");
    let original_a = vec![b'A'; 1024];
    write_file(&cache_a, &original_a);
    write_file(&cache_b, &vec![b'B'; 1024]);
    let root_str = path_str(&root);
    let state_str = path_str(&state);

    // Stage without confirm must fail and leave the file in place.
    let stage_unconfirmed = run(&[
        "quarantine",
        "stage",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_a.tmp",
        "--json",
    ]);
    assert_exit(&stage_unconfirmed, 2, "quarantine stage without confirm");
    assert!(
        cache_a.exists(),
        "stage without confirm must leave source file in place"
    );

    // Positive stage.
    let stage_ok = run(&[
        "quarantine",
        "stage",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_a.tmp",
        "--confirm",
        "--json",
    ]);
    assert_exit(&stage_ok, 0, "quarantine stage with confirm");
    assert!(
        !cache_a.exists(),
        "staged file must be moved out of the root"
    );

    // List is read-only and redacted.
    let list = run(&[
        "quarantine",
        "list",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&list, 0, "quarantine list");
    assert_redacted(&list.stdout, &temp);
    let list_json = parse_json(&list);
    assert_eq!(json_u64(&list_json, "/active_count"), 1);

    // Restore without confirm fails and leaves the file absent.
    let restore_unconfirmed = run(&[
        "quarantine",
        "restore",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_a.tmp",
        "--json",
    ]);
    assert_exit(
        &restore_unconfirmed,
        2,
        "quarantine restore without confirm",
    );
    assert!(
        !cache_a.exists(),
        "restore without confirm must not restore the file"
    );

    // Positive restore restores byte-for-byte.
    let restore_ok = run(&[
        "quarantine",
        "restore",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_a.tmp",
        "--confirm",
        "--json",
    ]);
    assert_exit(&restore_ok, 0, "quarantine restore with confirm");
    assert_eq!(read_bytes(&cache_a), original_a);

    // Stage again for purge tests.
    let stage_again = run(&[
        "quarantine",
        "stage",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_a.tmp",
        "--confirm",
        "--json",
    ]);
    assert_exit(&stage_again, 0, "quarantine stage again");

    let purge_preview = run(&[
        "quarantine",
        "purge",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--preview",
        "--json",
    ]);
    assert_exit(&purge_preview, 0, "quarantine purge preview");
    let preview_json = parse_json(&purge_preview);
    let token = json_str(&preview_json, "/confirmation_token").to_owned();
    assert!(!token.is_empty(), "purge preview must return a token");

    let purge_unconfirmed = run(&[
        "quarantine",
        "purge",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--token",
        &token,
        "--json",
    ]);
    assert_exit(&purge_unconfirmed, 2, "quarantine purge without confirm");

    let purge_wrong_token = run(&[
        "quarantine",
        "purge",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--confirm",
        "--token",
        "wrong-tok",
        "--json",
    ]);
    assert_nonzero(&purge_wrong_token, "quarantine purge with wrong token");

    let list_after_wrong = run(&[
        "quarantine",
        "list",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&list_after_wrong, 0, "quarantine list after wrong token");
    let after_wrong_json = parse_json(&list_after_wrong);
    assert_eq!(json_u64(&after_wrong_json, "/active_count"), 1);

    let purge_ok = run(&[
        "quarantine",
        "purge",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--confirm",
        "--token",
        &token,
        "--json",
    ]);
    assert_exit(&purge_ok, 0, "quarantine purge with confirm and token");
    let purge_json = parse_json(&purge_ok);
    assert!(
        is_non_empty(&purge_json),
        "purge response should be non-empty: {purge_json}"
    );
    assert!(
        purge_json
            .pointer("/receipt/purged")
            .is_some_and(is_non_empty),
        "receipt.purged must be non-empty: {purge_json}"
    );
    let deleted = json_u64(
        &purge_json,
        "/receipt/space_release_metrics/deleted_logical_bytes",
    );
    assert!(
        deleted > 0,
        "expected deleted_logical_bytes > 0, got {deleted}"
    );

    let list_after_purge = run(&[
        "quarantine",
        "list",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&list_after_purge, 0, "quarantine list after purge");
    let after_purge_json = parse_json(&list_after_purge);
    assert_eq!(json_u64(&after_purge_json, "/active_count"), 0);
}

// ---------------------------------------------------------------------------
// 7. search + watch: registration, sync, poll, G19 reverify, removal
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
#[test]
fn search_and_watch_four_contrasts() {
    let temp = TempRoot::new("search");
    let root = temp.join("root");
    fs::create_dir_all(&root).expect("create search root");
    let alpha_file = root.join("alpha.txt");
    write_file(&alpha_file, b"AlphaToken");
    write_file(&root.join("notes.md"), b"project notes for search\n");
    let root_str = path_str(&root);
    let state = temp.join("state");
    let state_str = path_str(&state);

    // Failure without confirm: registry must not be created.
    let register_unconfirmed = run(&[
        "search",
        "--register",
        "proj1",
        "Demo",
        &root_str,
        "--state-dir",
        &state_str,
        "--json",
    ]);
    assert_exit(&register_unconfirmed, 2, "search register without confirm");
    assert!(
        state_is_absent_or_empty(&state),
        "register without confirm must not create the registry"
    );

    // Query on an uninitialized state directory succeeds with zero hits and
    // does not create the state directory.
    let empty_state = temp.join("empty-state");
    let empty_state_str = path_str(&empty_state);
    let uninitialized = run(&[
        "search",
        "nonexistent",
        "--state-dir",
        &empty_state_str,
        "--json",
    ]);
    assert_exit(&uninitialized, 0, "search uninitialized state");
    let uninitialized_json = parse_json(&uninitialized);
    assert_eq!(json_u64(&uninitialized_json, "/hit_count"), 0);
    assert!(
        !empty_state.exists(),
        "read-only search must not create the state directory"
    );

    // Positive lifecycle: register then sync.
    let register = run(&[
        "search",
        "--register",
        "proj1",
        "Demo",
        &root_str,
        "--state-dir",
        &state_str,
        "--confirm",
        "--json",
    ]);
    assert_exit(&register, 0, "search register with confirm");

    let sync = run(&[
        "search",
        "--sync",
        "proj1",
        "--state-dir",
        &state_str,
        "--confirm",
        "--json",
    ]);
    assert_exit(&sync, 0, "search sync with confirm");

    let alpha_hits = run(&[
        "search",
        "AlphaToken",
        "--state-dir",
        &state_str,
        "--project",
        "proj1",
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&alpha_hits, 0, "search AlphaToken");
    assert_redacted(&alpha_hits.stdout, &temp);
    let alpha_json = parse_json(&alpha_hits);
    let alpha_count = json_u64(&alpha_json, "/hit_count");
    assert!(
        alpha_count >= 1,
        "expected AlphaToken hits, got {alpha_json}"
    );

    let status = run(&[
        "watch",
        "status",
        "--state-dir",
        &state_str,
        "--project",
        "proj1",
        "--json",
    ]);
    assert_exit(&status, 0, "watch status");
    let status_json = parse_json(&status);
    assert!(json_bool(&status_json, "/read_only"));
    assert!(json_bool(&status_json, "/index_exists"));

    // Input change (new file): watch poll indexes BetaToken.
    write_file(&root.join("beta.txt"), b"BetaToken");
    let poll = run(&[
        "watch",
        "poll",
        "--state-dir",
        &state_str,
        "--project",
        "proj1",
        "--json",
    ]);
    assert_exit(&poll, 0, "watch poll");
    let beta_hits = run(&[
        "search",
        "BetaToken",
        "--state-dir",
        &state_str,
        "--project",
        "proj1",
        "--json",
    ]);
    assert_exit(&beta_hits, 0, "search BetaToken after poll");
    let beta_json = parse_json(&beta_hits);
    assert!(
        json_u64(&beta_json, "/hit_count") >= 1,
        "expected BetaToken hits after poll, got {beta_json}"
    );

    // Input change (G19 same-size + same-mtime rewrite): AlphaToken -> GammaToken.
    let original_mtime = fs::metadata(&alpha_file)
        .expect("stat alpha file")
        .modified()
        .expect("read alpha mtime");
    write_file(&alpha_file, b"GammaToken");
    let alpha_handle = fs::OpenOptions::new()
        .write(true)
        .open(&alpha_file)
        .expect("open alpha file for mtime restore");
    alpha_handle
        .set_modified(original_mtime)
        .expect("restore original mtime");
    drop(alpha_handle);

    let reverify = run(&[
        "watch",
        "reverify",
        "--state-dir",
        &state_str,
        "--project",
        "proj1",
        "--json",
    ]);
    assert_exit(&reverify, 0, "watch reverify");

    let gamma_hits = run(&[
        "search",
        "GammaToken",
        "--state-dir",
        &state_str,
        "--project",
        "proj1",
        "--json",
    ]);
    assert_exit(&gamma_hits, 0, "search GammaToken after reverify");
    let gamma_json = parse_json(&gamma_hits);
    assert!(
        json_u64(&gamma_json, "/hit_count") >= 1,
        "expected GammaToken hits after reverify, got {gamma_json}"
    );

    let stale_alpha = run(&[
        "search",
        "AlphaToken",
        "--state-dir",
        &state_str,
        "--project",
        "proj1",
        "--json",
    ]);
    assert_exit(&stale_alpha, 0, "search stale AlphaToken after reverify");
    let stale_alpha_json = parse_json(&stale_alpha);
    assert_eq!(
        json_u64(&stale_alpha_json, "/hit_count"),
        0,
        "stale AlphaToken must not remain indexed: {stale_alpha_json}"
    );

    // Removal: confirm required, then zero zombie hits.
    let remove_unconfirmed = run(&[
        "search",
        "--remove",
        "proj1",
        "--state-dir",
        &state_str,
        "--json",
    ]);
    assert_exit(&remove_unconfirmed, 2, "search remove without confirm");

    let remove = run(&[
        "search",
        "--remove",
        "proj1",
        "--state-dir",
        &state_str,
        "--confirm",
        "--json",
    ]);
    assert_exit(&remove, 0, "search remove with confirm");

    let after_remove = run(&[
        "search",
        "GammaToken",
        "--state-dir",
        &state_str,
        "--project",
        "proj1",
        "--json",
    ]);
    assert_exit(&after_remove, 0, "search after remove");
    let after_remove_json = parse_json(&after_remove);
    assert_eq!(
        json_u64(&after_remove_json, "/hit_count"),
        0,
        "removed project must leave zero zombie hits: {after_remove_json}"
    );
}

// ---------------------------------------------------------------------------
// 8. backup + restore: create, list, verify, prune, preview, apply, overwrite
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
#[test]
fn backup_and_restore_four_contrasts() {
    let temp = TempRoot::new("backup");
    let root = temp.join("root");
    write_file(&root.join("doc.txt"), b"v1 content\n");
    write_file(&root.join("sub/nested.txt"), b"nested v1\n");
    let root_str = path_str(&root);
    let state = temp.join("state");
    let state_str = path_str(&state);

    // Create without confirm: no anchor created.
    let create_unconfirmed = run(&[
        "backup",
        "create",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--label",
        "snap1",
        "--json",
    ]);
    assert_exit(&create_unconfirmed, 2, "backup create without confirm");
    assert!(
        state_is_absent_or_empty(&state),
        "backup create without confirm must not create anchors"
    );

    let create = run(&[
        "backup",
        "create",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--label",
        "snap1",
        "--confirm",
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&create, 0, "backup create with confirm");
    assert_redacted(&create.stdout, &temp);
    let create_json = parse_json(&create);
    let anchor_id = json_str(&create_json, "/anchor_id").to_owned();
    assert!(!anchor_id.is_empty(), "anchor_id must not be empty");

    let list = run(&[
        "backup",
        "list",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--json",
    ]);
    assert_exit(&list, 0, "backup list");
    let list_json = parse_json(&list);
    assert_eq!(json_u64(&list_json, "/count"), 1);

    let verify = run(&[
        "backup",
        "verify",
        "--state-dir",
        &state_str,
        "--anchor-id",
        &anchor_id,
        "--json",
    ]);
    assert_exit(&verify, 0, "backup verify");
    let verify_json = parse_json(&verify);
    assert!(json_bool(&verify_json, "/verified"));
    assert!(json_bool(&verify_json, "/restorable"));

    // Prune without confirm fails.
    let prune_unconfirmed = run(&[
        "backup",
        "prune",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--quota-mb",
        "0",
        "--json",
    ]);
    assert_exit(&prune_unconfirmed, 2, "backup prune without confirm");

    // Prune with quota 0 must never delete the sole usable anchor.
    let prune = run(&[
        "backup",
        "prune",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--quota-mb",
        "0",
        "--confirm",
        "--json",
    ]);
    assert_exit(&prune, 0, "backup prune with confirm");
    let prune_json = parse_json(&prune);
    let revoked = prune_json
        .get("revoked_anchors")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing revoked_anchors array in {prune_json}"));
    assert!(
        revoked.is_empty(),
        "sole usable anchor must not be pruned: {revoked:?}"
    );

    // Restore preview into a fresh destination.
    let fresh_dest = temp.join("fresh-dest");
    let fresh_dest_str = path_str(&fresh_dest);
    let preview = run(&[
        "restore",
        "preview",
        "--state-dir",
        &state_str,
        "--anchor-id",
        &anchor_id,
        "--dest",
        &fresh_dest_str,
        "--json",
    ]);
    assert_exit(&preview, 0, "restore preview");
    let preview_json = parse_json(&preview);
    assert!(json_bool(&preview_json, "/read_only"));
    assert!(!json_bool(&preview_json, "/blocked"));

    // Restore apply without confirm fails and writes nothing.
    let apply_unconfirmed = run(&[
        "restore",
        "apply",
        "--state-dir",
        &state_str,
        "--anchor-id",
        &anchor_id,
        "--dest",
        &fresh_dest_str,
        "--json",
    ]);
    assert_exit(&apply_unconfirmed, 2, "restore apply without confirm");
    assert!(
        !fresh_dest.join("doc.txt").exists(),
        "restore without confirm must not write files"
    );

    let apply = run(&[
        "restore",
        "apply",
        "--state-dir",
        &state_str,
        "--anchor-id",
        &anchor_id,
        "--dest",
        &fresh_dest_str,
        "--confirm",
        "--json",
    ]);
    assert_exit(&apply, 0, "restore apply with confirm");
    assert_eq!(read_text(&fresh_dest.join("doc.txt")), "v1 content\n");
    assert_eq!(read_text(&fresh_dest.join("sub/nested.txt")), "nested v1\n");

    // Overwrite protection without --authorize.
    let restored_doc = fresh_dest.join("doc.txt");
    write_file(&restored_doc, b"local newer edit\n");
    let blocked = run(&[
        "restore",
        "apply",
        "--state-dir",
        &state_str,
        "--anchor-id",
        &anchor_id,
        "--dest",
        &fresh_dest_str,
        "--confirm",
        "--json",
    ]);
    assert_nonzero(&blocked, "restore apply overwrite without authorize");
    assert_eq!(
        read_text(&restored_doc),
        "local newer edit\n",
        "blocked restore must preserve local bytes"
    );

    // Overwrite protection with --authorize.
    let rev = diff_sdk::ContentRevision::of_bytes(b"local newer edit\n");
    let authorization = format!("doc.txt={rev}");
    let authorized = run(&[
        "restore",
        "apply",
        "--state-dir",
        &state_str,
        "--anchor-id",
        &anchor_id,
        "--dest",
        &fresh_dest_str,
        "--authorize",
        &authorization,
        "--confirm",
        "--json",
    ]);
    assert_exit(&authorized, 0, "restore apply with authorize");
    assert_eq!(read_text(&restored_doc), "v1 content\n");
}

// ---------------------------------------------------------------------------
// 9. outbound: scan + sanitize DOCX/XLSX/text, confirm and overwrite guards
// ---------------------------------------------------------------------------

#[test]
fn outbound_scan_and_sanitize_four_contrasts() {
    let temp = TempRoot::new("outbound");

    // DOCX fixture: visible text, tracked deletion, and comment.
    let docx = temp.join("fixture.docx");
    write_file(&docx, &build_docx());
    let docx_bytes = read_bytes(&docx);
    let docx_str = path_str(&docx);

    let scan_docx = run(&["outbound", "scan", &docx_str, "--json", "--redact-paths"]);
    assert_exit(&scan_docx, 1, "outbound scan docx");
    assert_redacted(&scan_docx.stdout, &temp);
    let scan_docx_json = parse_json(&scan_docx);
    assert!(json_bool(&scan_docx_json, "/read_only"));
    assert!(!json_bool(&scan_docx_json, "/ok"));
    assert!(!json_bool(&scan_docx_json, "/gate_passed"));
    assert!(!json_bool(&scan_docx_json, "/passed"));
    let docx_findings = json_u64(&scan_docx_json, "/total_findings");
    assert!(
        docx_findings >= 2,
        "docx should report deletion + comment findings, got {scan_docx_json}"
    );

    // XLSX fixture: visible Public sheet, hidden InternalMargin sheet, comment.
    let xlsx = temp.join("fixture.xlsx");
    write_file(&xlsx, &build_xlsx());
    let xlsx_str = path_str(&xlsx);

    let scan_xlsx = run(&["outbound", "scan", &xlsx_str, "--json", "--redact-paths"]);
    assert_exit(&scan_xlsx, 1, "outbound scan xlsx");
    assert_redacted(&scan_xlsx.stdout, &temp);
    let scan_xlsx_json = parse_json(&scan_xlsx);
    assert!(json_bool(&scan_xlsx_json, "/read_only"));
    assert!(!json_bool(&scan_xlsx_json, "/ok"));
    assert!(!json_bool(&scan_xlsx_json, "/gate_passed"));
    assert!(!json_bool(&scan_xlsx_json, "/passed"));

    // Text fixture with a dynamically constructed synthetic token.
    let token_file = temp.join("token.txt");
    let prefix = "sk_li";
    let suffix = "ve_0123456789abcdef0123456789abcdef";
    let synthetic_token = format!("{prefix}{suffix}");
    write_file(
        &token_file,
        format!("export TOKEN={synthetic_token}\n").as_bytes(),
    );
    let token_file_str = path_str(&token_file);

    let scan_token = run(&["outbound", "scan", &token_file_str, "--json"]);
    assert_exit(&scan_token, 1, "outbound scan synthetic token");
    let scan_token_json = parse_json(&scan_token);
    assert!(!json_bool(&scan_token_json, "/ok"));
    assert!(!json_bool(&scan_token_json, "/gate_passed"));
    assert!(!json_bool(&scan_token_json, "/passed"));
    assert!(
        json_u64(&scan_token_json, "/total_findings") >= 1,
        "synthetic token should be flagged: {scan_token_json}"
    );

    // Input change: replace with clean text; scan passes.
    write_file(&token_file, b"public release notes\n");
    let scan_clean_text = run(&["outbound", "scan", &token_file_str, "--json"]);
    assert_exit(&scan_clean_text, 0, "outbound scan clean text");
    let scan_clean_text_json = parse_json(&scan_clean_text);
    assert!(json_bool(&scan_clean_text_json, "/ok"));
    assert!(json_bool(&scan_clean_text_json, "/gate_passed"));
    assert!(json_bool(&scan_clean_text_json, "/passed"));
    assert_eq!(json_u64(&scan_clean_text_json, "/total_findings"), 0);

    // Sanitize without confirm must fail and not create the output.
    let clean_docx = temp.join("clean.docx");
    let clean_docx_str = path_str(&clean_docx);
    let sanitize_unconfirmed = run(&[
        "outbound",
        "sanitize",
        &docx_str,
        "--out",
        &clean_docx_str,
        "--json",
    ]);
    assert_exit(&sanitize_unconfirmed, 2, "sanitize without confirm");
    assert!(
        !clean_docx.exists(),
        "sanitize without confirm must not create output"
    );

    // Sanitize with a forbidden allowance must be refused.
    let forbidden_out = temp.join("forbidden.docx");
    let forbidden_out_str = path_str(&forbidden_out);
    let forbidden = run(&[
        "outbound",
        "sanitize",
        &docx_str,
        "--out",
        &forbidden_out_str,
        "--allow-hidden-content",
        "ApiSecretOrToken",
        "--reason",
        "test",
        "--confirm",
        "--json",
    ]);
    assert_exit(&forbidden, 2, "sanitize forbidden allowance");
    assert!(
        !forbidden_out.exists(),
        "forbidden allowance must not create output"
    );

    // Positive DOCX sanitize.
    let sanitize_docx = run(&[
        "outbound",
        "sanitize",
        &docx_str,
        "--out",
        &clean_docx_str,
        "--confirm",
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&sanitize_docx, 0, "sanitize docx");
    assert_redacted(&sanitize_docx.stdout, &temp);
    let sanitize_docx_json = parse_json(&sanitize_docx);
    assert!(json_bool(&sanitize_docx_json, "/is_clean_export"));
    assert_eq!(
        read_bytes(&docx),
        docx_bytes,
        "sanitize must leave original docx untouched"
    );
    let clean_docx_bytes = read_bytes(&clean_docx);

    let rescan_docx = run(&["outbound", "scan", &clean_docx_str, "--json"]);
    assert_exit(&rescan_docx, 0, "rescan clean docx");
    let rescan_docx_json = parse_json(&rescan_docx);
    assert!(json_bool(&rescan_docx_json, "/passed"));
    assert_eq!(json_u64(&rescan_docx_json, "/total_findings"), 0);

    // Positive XLSX sanitize.
    let clean_xlsx = temp.join("clean.xlsx");
    let clean_xlsx_str = path_str(&clean_xlsx);
    let sanitize_xlsx = run(&[
        "outbound",
        "sanitize",
        &xlsx_str,
        "--out",
        &clean_xlsx_str,
        "--confirm",
        "--json",
    ]);
    assert_exit(&sanitize_xlsx, 0, "sanitize xlsx");
    let sanitize_xlsx_json = parse_json(&sanitize_xlsx);
    assert!(json_bool(&sanitize_xlsx_json, "/is_clean_export"));

    let rescan_xlsx = run(&["outbound", "scan", &clean_xlsx_str, "--json"]);
    assert_exit(&rescan_xlsx, 0, "rescan clean xlsx");
    let rescan_xlsx_json = parse_json(&rescan_xlsx);
    assert!(json_bool(&rescan_xlsx_json, "/passed"));
    assert_eq!(json_u64(&rescan_xlsx_json, "/total_findings"), 0);

    // Overwrite guard: re-running sanitize to an existing output fails.
    let overwrite_guard = run(&[
        "outbound",
        "sanitize",
        &docx_str,
        "--out",
        &clean_docx_str,
        "--confirm",
        "--json",
    ]);
    assert_nonzero(&overwrite_guard, "sanitize overwrite without --overwrite");
    assert_eq!(
        read_bytes(&clean_docx),
        clean_docx_bytes,
        "failed overwrite must preserve existing sanitized bytes"
    );
}

#[test]
fn b5_b6_tree_merge_rejects_overlapping_out_journal_and_nonempty_target() {
    let temp = TempRoot::new("b5b6");
    let base = temp.join("base");
    let left = temp.join("left");
    let right = temp.join("right");

    write_file(&base.join("a.txt"), b"base-a\n");
    write_file(&base.join("b.txt"), b"base-b\n");
    write_file(&left.join("a.txt"), b"left-a\n");
    write_file(&left.join("b.txt"), b"base-b\n");
    write_file(&right.join("a.txt"), b"base-a\n");
    write_file(&right.join("b.txt"), b"right-b\n");

    let base_str = path_str(&base);
    let left_str = path_str(&left);
    let right_str = path_str(&right);

    // --out inside an input tree must be rejected before anything is written.
    let nested_out = left.join("nested_out");
    let nested_out_str = path_str(&nested_out);
    let journal_out_str = path_str(&temp.join("journal_out_overlap.json"));
    let out = run(&[
        "merge",
        &base_str,
        &left_str,
        &right_str,
        "--apply",
        "--confirm",
        "--out",
        &nested_out_str,
        "--journal",
        &journal_out_str,
        "--json",
    ]);
    assert_nonzero(&out, "b5 merge must reject --out inside input tree");
    assert!(
        !nested_out.exists(),
        "b5 rejected merge must not create nested out dir"
    );

    // --journal pointing at an input file must be rejected and leave it untouched.
    let base_a_before = read_bytes(&base.join("a.txt"));
    let out_journal_str = path_str(&temp.join("out_journal_overlap"));
    let journal_in_str = path_str(&base.join("a.txt"));
    let out = run(&[
        "merge",
        &base_str,
        &left_str,
        &right_str,
        "--apply",
        "--confirm",
        "--out",
        &out_journal_str,
        "--journal",
        &journal_in_str,
        "--json",
    ]);
    assert_nonzero(&out, "b6 merge must reject --journal inside input tree");
    assert_eq!(
        read_bytes(&base.join("a.txt")),
        base_a_before,
        "b6 rejected merge must not clobber base/a.txt"
    );

    // A non-empty existing --out directory requires --overwrite.
    let existing_out = temp.join("existing_out");
    let keep = existing_out.join("keep.txt");
    write_file(&keep, b"keep-me\n");
    let keep_before = read_bytes(&keep);
    let existing_out_str = path_str(&existing_out);
    let journal_nonempty_str = path_str(&temp.join("journal_nonempty_out.json"));
    let out = run(&[
        "merge",
        &base_str,
        &left_str,
        &right_str,
        "--apply",
        "--confirm",
        "--out",
        &existing_out_str,
        "--journal",
        &journal_nonempty_str,
        "--json",
    ]);
    assert_nonzero(
        &out,
        "b6 merge must reject non-empty --out without --overwrite",
    );
    assert_eq!(
        read_bytes(&keep),
        keep_before,
        "b6 rejected merge must leave existing out contents untouched"
    );
}

#[test]
fn b10_outbound_scan_fail_closed_on_synthetic_secret() {
    let temp = TempRoot::new("b10");
    let token = format!("{}{}", "sk_li", "ve_99887766554433221100aabbccddeeff");
    let target = temp.join("leak.txt");
    let payload = format!("api_token = {}\n", token);
    write_file(&target, payload.as_bytes());

    let target_str = path_str(&target);
    let out = run(&["outbound", "scan", &target_str, "--json"]);
    assert_exit(&out, 1, "b10 outbound scan of synthetic secret");
    let j = parse_json(&out);
    assert!(
        !json_bool(&j, "/ok"),
        "b10 outbound scan must report ok=false"
    );
    assert!(
        !json_bool(&j, "/passed"),
        "b10 outbound scan must report passed=false"
    );
    assert!(
        !json_bool(&j, "/gate_passed"),
        "b10 outbound scan must report gate_passed=false"
    );
    assert!(
        json_u64(&j, "/total_findings") >= 1,
        "b10 outbound scan must report at least one finding"
    );
}

#[test]
fn outbound_scan_redact_paths_hides_distinctive_dir_in_docx_comment_location() {
    let temp = TempRoot::new("outbound_redact_docx");
    let docx = temp
        .join("outer-scope")
        .join("acme-distinctive-dir-2029")
        .join("leaky.docx");
    write_file(&docx, &build_docx());

    let docx_str = path_str(&docx);
    let out = run(&["outbound", "scan", &docx_str, "--json", "--redact-paths"]);
    assert_exit(&out, 1, "outbound scan with --redact-paths on leaky docx");
    assert_redacted(&out.stdout, &temp);

    assert!(
        !out.stdout.contains("acme-distinctive-dir-2029"),
        "redacted output must not expose the distinctive directory"
    );
    assert!(
        !out.stdout.contains("outer-scope"),
        "redacted output must not expose the outer directory"
    );
    assert!(
        !out.stdout.contains("//?/"),
        "redacted output must not expose verbatim path prefixes"
    );
    assert!(
        !out.stdout.contains(r"\\?\"),
        "redacted output must not expose verbatim path prefixes"
    );

    let j = parse_json(&out);
    let reports = j
        .get("reports")
        .and_then(|value| value.as_array())
        .expect("outbound scan json must include reports array");
    let mut total_findings = 0usize;
    let mut saw_docx_comment = false;
    for report in reports {
        if let Some(target) = report.get("target").and_then(|value| value.as_str()) {
            assert!(
                !target.contains("acme-distinctive-dir-2029"),
                "report target must redact the distinctive directory: {}",
                target
            );
            assert!(
                !target.contains("outer-scope"),
                "report target must redact the outer directory: {}",
                target
            );
        }
        if let Some(summary) = report
            .get("shareable_redacted_summary")
            .and_then(|value| value.as_str())
        {
            assert!(
                !summary.contains("acme-distinctive-dir-2029"),
                "shareable redacted summary must hide the distinctive directory: {}",
                summary
            );
            assert!(
                !summary.contains("outer-scope"),
                "shareable redacted summary must hide the outer directory: {}",
                summary
            );
        }
        let findings = report
            .get("findings")
            .and_then(|value| value.as_array())
            .map(|value| value.as_slice())
            .unwrap_or(&[]);
        total_findings += findings.len();
        for finding in findings {
            if let Some(location) = finding.get("location").and_then(|value| value.as_str()) {
                assert!(
                    !location.contains("acme-distinctive-dir-2029"),
                    "finding location must redact the distinctive directory: {}",
                    location
                );
                assert!(
                    !location.contains("outer-scope"),
                    "finding location must redact the outer directory: {}",
                    location
                );
            }
            let category = finding
                .get("category")
                .and_then(|value| value.as_str())
                .unwrap_or_default();
            let lowered = category.to_ascii_lowercase();
            if lowered == "docxuncleanedcomment"
                || lowered == "docx_uncleaned_comment"
                || (lowered.contains("docx") && lowered.contains("comment"))
            {
                saw_docx_comment = true;
            }
        }
    }
    assert!(
        total_findings >= 1,
        "outbound scan of leaky docx must report at least one finding"
    );
    assert!(
        saw_docx_comment,
        "outbound scan must report a DocxUncleanedComment finding"
    );
}

#[test]
fn b16_drafts_and_dup_emit_valid_json_errors() {
    let out = run(&["drafts", "missing-file-xyz.txt", "--json"]);
    assert_exit(&out, 1, "b16 drafts missing file");
    let j = parse_json(&out);
    assert!(
        !json_bool(&j, "/ok"),
        "b16 drafts missing file must report ok=false"
    );
    assert_eq!(
        json_str(&j, "/error_code"),
        "not_found",
        "b16 drafts missing file error_code"
    );

    let out = run(&["drafts", "--json"]);
    assert_exit(&out, 2, "b16 drafts without positional arg");
    let j = parse_json(&out);
    assert!(
        !json_bool(&j, "/ok"),
        "b16 drafts without arg must report ok=false"
    );

    #[cfg(feature = "directory")]
    {
        let temp = TempRoot::new("b16dup");
        let missing = temp.join("missing_dir");
        let missing_str = path_str(&missing);
        let out = run(&["dup", &missing_str, "--json"]);
        assert_exit(&out, 2, "b16 dup missing directory");
        let j = parse_json(&out);
        assert!(
            !json_bool(&j, "/ok"),
            "b16 dup missing directory must report ok=false"
        );
    }
}

#[cfg(feature = "directory")]
#[test]
fn b3_quarantine_rejects_unmatched_purge_and_traversal_stage() {
    let temp = TempRoot::new("b3q");
    let root = temp.join("root");
    let state = temp.join("state");
    let root_str = path_str(&root);
    let state_str = path_str(&state);

    write_file(&root.join("node_modules/cache_a.tmp"), &[b'A'; 1024]);
    write_file(&root.join("cache_b.tmp"), &[b'B'; 1024]);

    let stage = run(&[
        "quarantine",
        "stage",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_a.tmp",
        "--confirm",
        "--json",
    ]);
    assert_exit(&stage, 0, "quarantine stage cache_a");

    let preview = run(&[
        "quarantine",
        "purge",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--preview",
        "--json",
    ]);
    assert_exit(&preview, 0, "quarantine purge preview");
    let preview_json = parse_json(&preview);
    let token = json_str(&preview_json, "/confirmation_token").to_owned();

    let traversal_purge = run(&[
        "quarantine",
        "purge",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "../outside",
        "--confirm",
        "--token",
        &token,
        "--json",
    ]);
    assert_nonzero(&traversal_purge, "quarantine purge rejects traversal path");

    let list = run(&[
        "quarantine",
        "list",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--json",
    ]);
    assert_exit(&list, 0, "quarantine list after traversal purge");
    let list_json = parse_json(&list);
    assert_eq!(json_u64(&list_json, "/active_count"), 1);

    let missing = run(&[
        "quarantine",
        "purge",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/does_not_exist.tmp",
        "--confirm",
        "--token",
        &token,
        "--json",
    ]);
    assert_exit(&missing, 1, "quarantine purge missing entry");
    let missing_json = parse_json(&missing);
    assert_eq!(
        json_str(&missing_json, "/error_code"),
        "quarantine_entry_not_found"
    );

    let list_after_missing = run(&[
        "quarantine",
        "list",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--json",
    ]);
    assert_exit(
        &list_after_missing,
        0,
        "quarantine list after missing purge",
    );
    let list_after_missing_json = parse_json(&list_after_missing);
    assert_eq!(json_u64(&list_after_missing_json, "/active_count"), 1);

    let traversal_stage = run(&[
        "quarantine",
        "stage",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "../outside",
        "--confirm",
        "--json",
    ]);
    assert_nonzero(&traversal_stage, "quarantine stage rejects traversal path");

    let quaranine_without_subcommand = run(&["quarantine"]);
    assert_exit(
        &quaranine_without_subcommand,
        2,
        "quarantine requires a subcommand",
    );

    let conflicting_stage = run(&[
        "quarantine",
        "stage",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_b.tmp",
        "--preview",
        "--confirm",
        "--json",
    ]);
    assert_exit(
        &conflicting_stage,
        2,
        "quarantine stage rejects preview with confirm",
    );
}

#[cfg(feature = "directory")]
#[test]
fn b7_restore_rejects_windows_drive_ads_and_device_paths() {
    let temp = TempRoot::new("b7r");
    let root = temp.join("root");
    let state = temp.join("state");
    let dest = temp.join("dest");
    let root_str = path_str(&root);
    let state_str = path_str(&state);
    let dest_str = path_str(&dest);

    write_file(&root.join("doc.txt"), b"anchor document\n");

    let anchor = run(&[
        "backup",
        "create",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--confirm",
        "--json",
    ]);
    assert_exit(&anchor, 0, "restore anchor creation");
    let anchor_json = parse_json(&anchor);
    let anchor_id = json_str(&anchor_json, "/anchor_id").to_owned();

    for bad in ["C:/Windows/Temp/x", "a.txt:evil", "NUL", "CON.txt"] {
        let out = run(&[
            "restore",
            "apply",
            "--state-dir",
            &state_str,
            "--anchor-id",
            &anchor_id,
            "--dest",
            &dest_str,
            "--scope",
            "selected",
            "--path",
            bad,
            "--confirm",
            "--json",
        ]);
        assert_exit(
            &out,
            2,
            &format!("restore apply rejects invalid path {bad}"),
        );
    }

    let authorize = run(&[
        "restore",
        "apply",
        "--state-dir",
        &state_str,
        "--anchor-id",
        &anchor_id,
        "--dest",
        &dest_str,
        "--scope",
        "selected",
        "--path",
        "doc.txt",
        "--authorize",
        "C:/x=blake3:0000",
        "--confirm",
        "--json",
    ]);
    assert_exit(
        &authorize,
        2,
        "restore apply rejects drive-qualified authorize path",
    );
    assert_eq!(count_files(&dest), 0);
}

#[cfg(feature = "directory")]
#[test]
fn b9_redact_paths_blocks_host_segments_and_username_leaks() {
    let temp = TempRoot::new("b9r");
    let dir = temp.join("acme-secret-client-2027");
    let state = temp.join("state");
    let dir_str = path_str(&dir);
    let state_str = path_str(&state);
    let note = dir.join("note.txt");
    let note_str = path_str(&note);

    write_file(&dir.join("a.bin"), &[b'D'; 2048]);
    write_file(&dir.join("b.bin"), &[b'D'; 2048]);
    write_file(&note, b"clean release text\n");

    let backup = run(&[
        "backup",
        "create",
        "--root",
        &dir_str,
        "--state-dir",
        &state_str,
        "--confirm",
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&backup, 0, "backup create with redacted paths");
    assert_redacted(&backup.stdout, &temp);
    assert!(!backup.stdout.contains("acme-secret-client-2027"));
    assert!(!backup.stdout.contains("//?/"));

    let dup = run(&["dup", &dir_str, "--json", "--redact-paths"]);
    assert_exit(&dup, 0, "dup with redacted paths");
    assert_redacted(&dup.stdout, &temp);
    let dup_json = parse_json(&dup);
    assert_eq!(json_str(&dup_json, "/root"), "<redacted>");
    assert!(!dup.stdout.contains("acme-secret-client-2027"));
    assert!(!dup.stdout.contains("//?/"));

    let outbound = run(&["outbound", "scan", &note_str, "--json", "--redact-paths"]);
    assert_exit(&outbound, 0, "outbound scan with redacted paths");
    assert_redacted(&outbound.stdout, &temp);
    assert!(!outbound.stdout.contains("acme-secret-client-2027"));
    assert!(!outbound.stdout.contains("//?/"));
}

#[cfg(feature = "directory")]
#[test]
fn b12_search_fail_closed_on_corrupt_pending_removals() {
    let temp = TempRoot::new("b12s");
    let root = temp.join("root");
    let state = temp.join("state");
    let root_str = path_str(&root);
    let state_str = path_str(&state);

    write_file(&root.join("alpha.txt"), b"AlphaToken");

    let out = run(&[
        "search",
        "--register",
        "proj1",
        "Demo",
        &root_str,
        "--state-dir",
        &state_str,
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 0, "b12 register project");

    let out = run(&[
        "search",
        "--sync",
        "proj1",
        "--state-dir",
        &state_str,
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 0, "b12 sync project");

    write_file(&state.join("pending_removals.json"), b"{corrupt json");

    let out = run(&["search", "AlphaToken", "--state-dir", &state_str, "--json"]);
    assert_exit(&out, 1, "b12 corrupt pending removals");
    let j = parse_json(&out);
    assert!(!json_bool(&j, "/ok"));
    assert_eq!(json_str(&j, "/error_code"), "pending_removals_unreadable");
}

#[cfg(feature = "directory")]
#[test]
fn b13_backup_prune_preserves_sole_anchors_across_projects_under_zero_quota() {
    let temp = TempRoot::new("b13p");
    let proj_a = temp.join("proj-a");
    let proj_b = temp.join("proj-b");
    let state = temp.join("state");

    std::fs::create_dir_all(&proj_a).expect("mkdir a");
    std::fs::create_dir_all(&proj_b).expect("mkdir b");
    write_file(&proj_a.join("a.txt"), b"project a v1\n");
    write_file(&proj_b.join("b.txt"), b"project b v1\n");

    let a_str = path_str(&proj_a);
    let b_str = path_str(&proj_b);
    let state_str = path_str(&state);

    let out_create_a = run(&[
        "backup",
        "create",
        "--root",
        &a_str,
        "--state-dir",
        &state_str,
        "--label",
        "a0",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out_create_a, 0, "create a0");
    let created_a = parse_json(&out_create_a);
    let anchor_a0 = json_str(&created_a, "/anchor_id");

    let out_create_b = run(&[
        "backup",
        "create",
        "--root",
        &b_str,
        "--state-dir",
        &state_str,
        "--label",
        "b0",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out_create_b, 0, "create b0");
    let created_b = parse_json(&out_create_b);
    let anchor_b = json_str(&created_b, "/anchor_id");

    let a0 = anchor_a0;
    let b0 = anchor_b;

    let out_prune1 = run(&[
        "backup",
        "prune",
        "--root",
        &a_str,
        "--state-dir",
        &state_str,
        "--quota-mb",
        "0",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out_prune1, 0, "prune1");
    let j = parse_json(&out_prune1);

    let revoked = j["revoked_anchors"].as_array().expect("revoked");
    assert!(revoked.is_empty(), "revoked must stay empty");
    let preserved = j["preserved_sole_anchors"].as_array().expect("preserved");
    let kept_a0 = preserved.iter().any(|v| v.as_str() == Some(a0));
    let kept_b = preserved.iter().any(|v| v.as_str() == Some(b0));
    assert!(kept_a0, "preserved must include a0");
    assert!(kept_b, "preserved must include b0");
    let refused = json_str(&j, "/refused_reason");
    assert!(!refused.is_empty(), "refusal must be explained");

    let out_verify_a0 = run(&[
        "backup",
        "verify",
        "--state-dir",
        &state_str,
        "--anchor-id",
        a0,
        "--json",
    ]);
    assert_exit(&out_verify_a0, 0, "verify a0");

    let out_verify_b = run(&[
        "backup",
        "verify",
        "--state-dir",
        &state_str,
        "--anchor-id",
        b0,
        "--json",
    ]);
    assert_exit(&out_verify_b, 0, "verify b0");

    write_file(&proj_a.join("a.txt"), b"project a v2 updated\n");

    let out_create_a1 = run(&[
        "backup",
        "create",
        "--root",
        &a_str,
        "--state-dir",
        &state_str,
        "--label",
        "a1",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out_create_a1, 0, "create a1");
    let created_a1 = parse_json(&out_create_a1);
    let anchor_a1 = json_str(&created_a1, "/anchor_id");
    let a1 = anchor_a1;

    let out_prune2 = run(&[
        "backup",
        "prune",
        "--root",
        &a_str,
        "--state-dir",
        &state_str,
        "--quota-mb",
        "0",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out_prune2, 0, "prune2");
    let j2 = parse_json(&out_prune2);

    let revoked2 = j2["revoked_anchors"].as_array().expect("revoked");
    let dropped_a0 = revoked2.iter().any(|v| v.as_str() == Some(a0));
    let revoked_a1 = revoked2.iter().any(|v| v.as_str() == Some(a1));
    assert!(dropped_a0, "a0 must be revoked after a1");
    assert!(!revoked_a1, "a1 must not be revoked as sole");

    let out_verify_a1 = run(&[
        "backup",
        "verify",
        "--state-dir",
        &state_str,
        "--anchor-id",
        a1,
        "--json",
    ]);
    assert_exit(&out_verify_a1, 0, "verify a1");

    let out_verify_b2 = run(&[
        "backup",
        "verify",
        "--state-dir",
        &state_str,
        "--anchor-id",
        b0,
        "--json",
    ]);
    assert_exit(&out_verify_b2, 0, "verify b2");
}

#[cfg(feature = "directory")]
#[test]
fn b14_quarantine_restore_requires_matching_authorize_when_occupied() {
    let temp = TempRoot::new("b14q");
    let root = temp.join("root");
    let state = temp.join("state");
    let staged = root.join("node_modules/cache_a.tmp");
    let root_str = path_str(&root);
    let state_str = path_str(&state);

    let v1 = vec![b'V'; 1024];
    write_file(&staged, &v1);

    let out = run(&[
        "quarantine",
        "stage",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_a.tmp",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 0, "quarantine stage");

    let v2 = b"newer-user-edit-v2";
    write_file(&staged, v2);

    let out = run(&[
        "quarantine",
        "restore",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_a.tmp",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 1, "restore without authorize");
    assert_eq!(
        json_str(&parse_json(&out), "/error_code"),
        "restore_target_occupied"
    );
    assert_eq!(read_bytes(&staged), v2);

    let out = run(&[
        "quarantine",
        "restore",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_a.tmp",
        "--authorize",
        "node_modules/cache_a.tmp=blake3:0000000000000000000000000000000000000000000000000000000000000000",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 1, "restore with wrong authorize");
    assert_eq!(read_bytes(&staged), v2);

    let rev_v2 = diff_sdk::ContentRevision::of_bytes(v2);
    let auth = format!("node_modules/cache_a.tmp={rev_v2}");
    let out = run(&[
        "quarantine",
        "restore",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "node_modules/cache_a.tmp",
        "--authorize",
        &auth,
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 0, "restore with matching authorize");
    assert_eq!(read_bytes(&staged), v1);
}

#[cfg(feature = "directory")]
#[test]
fn b1_storage_scan_blocks_git_file_pointer_outside_root() {
    let temp = TempRoot::new("b1_gitfile");
    let outside = temp.join("outside");
    let root = temp.join("root");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(root.join("evil_abs")).unwrap();
    std::fs::create_dir_all(root.join("evil_rel")).unwrap();
    std::fs::write(outside.join("external_secret.txt"), vec![0x53u8; 4096]).unwrap();
    std::fs::write(root.join("inside.txt"), vec![0x49u8; 16]).unwrap();
    let abs_pointer = format!("gitdir: {}\n", outside.display());
    std::fs::write(root.join("evil_abs").join(".git"), abs_pointer).unwrap();
    std::fs::write(
        root.join("evil_rel").join(".git"),
        b"gitdir: ../../../outside\n",
    )
    .unwrap();

    let root_str = root.to_string_lossy().into_owned();
    let out = run(&["storage", &root_str, "--json", "--redact-paths"]);
    assert_exit(&out, 0, "storage scan with escaping git file pointers");
    let json: serde_json::Value =
        serde_json::from_str(&out.stdout).expect("valid storage scan json");
    let skipped = json
        .get("skipped_out_of_scope")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert!(
        skipped >= 2,
        "expected at least 2 out-of-scope worktrees, got {skipped}: {json}"
    );
    let worktrees = json
        .get("worktrees")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    assert!(
        !worktrees.to_string().contains("outside"),
        "worktrees must not mention outside root: {worktrees}"
    );
    assert!(
        !out.stdout.contains("outside"),
        "stdout leaked outside marker: {}",
        out.stdout
    );
    assert!(
        !out.stderr.contains("outside"),
        "stderr leaked outside marker: {}",
        out.stderr
    );
    assert_redacted(&out.stdout, &temp);
    assert_redacted(&out.stderr, &temp);
}

#[cfg(feature = "directory")]
#[test]
fn b3_quarantine_legacy_unscoped_journal_fails_closed_across_roots() {
    let temp = TempRoot::new("b3_legacy_cli");
    let root_a = temp.join("root-a");
    let root_b = temp.join("root-b");
    let state = temp.join("state");
    let cache_rel = "node_modules/cache_a.tmp";
    let original = vec![0x5Au8; 1024];
    std::fs::create_dir_all(root_a.join("node_modules")).unwrap();
    std::fs::create_dir_all(&root_b).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(root_a.join(cache_rel), &original).unwrap();

    let root_a_str = root_a.to_string_lossy().into_owned();
    let root_b_str = root_b.to_string_lossy().into_owned();
    let state_str = state.to_string_lossy().into_owned();
    let out = run(&[
        "quarantine",
        "stage",
        "--root",
        &root_a_str,
        "--state-dir",
        &state_str,
        "--path",
        cache_rel,
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 0, "stage cache_a.tmp");

    let journal_path = state.join("quarantine/journal/quarantine-journal.json");
    let raw = std::fs::read(&journal_path).expect("read quarantine journal");
    let mut journal: serde_json::Value = serde_json::from_slice(&raw).expect("valid journal json");
    let records = journal
        .get_mut("records")
        .and_then(|v| v.as_array_mut())
        .expect("journal records array");
    assert!(!records.is_empty(), "expected staged journal record");
    for record in records {
        let obj = record.as_object_mut().expect("journal record object");
        obj.remove("source_root");
    }
    std::fs::write(&journal_path, serde_json::to_vec_pretty(&journal).unwrap()).unwrap();

    let out = run(&[
        "quarantine",
        "list",
        "--root",
        &root_b_str,
        "--state-dir",
        &state_str,
        "--json",
    ]);
    assert_exit(&out, 0, "list legacy journal for other root");
    let listed: serde_json::Value = serde_json::from_str(&out.stdout).expect("valid list json");
    assert_eq!(
        listed.get("active_count").and_then(|v| v.as_u64()),
        Some(0),
        "no active records for other root: {listed}"
    );
    assert_eq!(
        listed
            .get("legacy_unscoped_records")
            .and_then(|v| v.as_u64()),
        Some(1),
        "legacy unscoped count: {listed}"
    );

    let out = run(&[
        "quarantine",
        "restore",
        "--root",
        &root_b_str,
        "--state-dir",
        &state_str,
        "--confirm",
        "--json",
    ]);
    assert_exit(
        &out,
        1,
        "restore legacy journal from other root fails closed",
    );
    assert!(
        !root_b.join(cache_rel).exists(),
        "must not restore into unrelated root"
    );

    let out = run(&[
        "quarantine",
        "purge",
        "--root",
        &root_b_str,
        "--state-dir",
        &state_str,
        "--preview",
        "--json",
    ]);
    assert_exit(
        &out,
        1,
        "purge preview legacy journal from other root fails closed",
    );
    let staged = state.join("quarantine/quarantine").join(cache_rel);
    assert!(
        staged.exists(),
        "staged file must remain after refused purge"
    );
    assert_eq!(
        read_bytes(&staged),
        original,
        "staged bytes must remain intact"
    );
}

#[cfg(feature = "directory")]
#[test]
fn reg3_b9_stderr_and_stdout_redacted_on_corrupt_pending_removals_and_invalid_paths() {
    let temp = TempRoot::new("reg3_stderr");
    let dir = temp.join("secret-client-acme-9911");
    let state = dir.join("state-box");
    let root = dir.join("ws-box");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.txt"), b"alpha").unwrap();
    std::fs::write(state.join("pending_removals.json"), b"{broken").unwrap();

    let state_str = state.to_string_lossy().into_owned();
    let root_str = root.to_string_lossy().into_owned();
    let out = run(&[
        "search",
        "AlphaToken",
        "--state-dir",
        &state_str,
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&out, 1, "search with corrupt pending_removals");
    for (name, text) in [("stdout", &out.stdout), ("stderr", &out.stderr)] {
        assert!(
            !text.contains("secret-client-acme-9911"),
            "{name} leaked client segment: {text}"
        );
        assert!(
            !text.contains("state-box"),
            "{name} leaked state segment: {text}"
        );
        assert!(
            !text.contains(r"\\?\"),
            "{name} leaked verbatim prefix: {text}"
        );
        assert!(
            !text.contains("//?/"),
            "{name} leaked forward verbatim prefix: {text}"
        );
    }
    assert_redacted(&out.stdout, &temp);
    assert_redacted(&out.stderr, &temp);

    let out = run(&[
        "quarantine",
        "stage",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--path",
        "../escape",
        "--confirm",
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&out, 1, "quarantine stage escaping path");
    for (name, text) in [("stdout", &out.stdout), ("stderr", &out.stderr)] {
        assert!(
            !text.contains("secret-client-acme-9911"),
            "{name} leaked client segment: {text}"
        );
        assert!(
            !text.contains("ws-box"),
            "{name} leaked workspace segment: {text}"
        );
        assert!(
            !text.contains(r"\\?\"),
            "{name} leaked verbatim prefix: {text}"
        );
    }
}

#[cfg(feature = "directory")]
#[test]
fn b13_backup_prune_reclaims_real_disk_chunks_while_preserving_other_project_sole_anchor() {
    fn dir_bytes(path: &std::path::Path) -> u64 {
        let entries = match std::fs::read_dir(path) {
            Ok(entries) => entries,
            Err(_) => return 0,
        };
        let mut total = 0;
        for entry in entries {
            let entry = entry.expect("read dir entry");
            let metadata = entry.metadata().expect("entry metadata");
            if metadata.is_dir() {
                total += dir_bytes(&entry.path());
            } else {
                total += metadata.len();
            }
        }
        total
    }

    fn anchor_field(value: &serde_json::Value) -> String {
        value
            .get("anchor_id")
            .or_else(|| value.get("anchor"))
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("create response missing anchor id: {value}"))
            .to_string()
    }

    let payload = |seed: u32, len: usize| -> Vec<u8> {
        (0..len)
            .map(|i| {
                ((i as u32)
                    .wrapping_mul(131)
                    .wrapping_add(seed)
                    .wrapping_mul(17)
                    % 251) as u8
            })
            .collect()
    };
    let temp = TempRoot::new("b13_disk_reclaim");
    let proj_a = temp.join("proj-a");
    let proj_b = temp.join("proj-b");
    let state = temp.join("state");
    std::fs::create_dir_all(&proj_a).unwrap();
    std::fs::create_dir_all(&proj_b).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let payload_a1 = payload(1, 32 * 1024);
    let payload_b1 = payload(2, 16 * 1024);
    let payload_a2 = payload(3, 32 * 1024);
    assert_ne!(payload_a1, payload_a2);
    std::fs::write(proj_a.join("blob.bin"), &payload_a1).unwrap();
    std::fs::write(proj_b.join("other.bin"), &payload_b1).unwrap();

    let proj_a_str = proj_a.to_string_lossy().into_owned();
    let proj_b_str = proj_b.to_string_lossy().into_owned();
    let state_str = state.to_string_lossy().into_owned();
    let create = |root: &str, project: &str, label: &str| {
        let out = run(&[
            "backup",
            "create",
            "--root",
            root,
            "--project",
            project,
            "--state-dir",
            &state_str,
            "--label",
            label,
            "--confirm",
            "--json",
        ]);
        assert_exit(&out, 0, "backup create");
        let json: serde_json::Value = serde_json::from_str(&out.stdout).expect("valid create json");
        anchor_field(&json)
    };
    let anchor_a1 = create(&proj_a_str, "proj-a", "a1");
    let anchor_b1 = create(&proj_b_str, "proj-b", "b1");
    std::fs::write(proj_a.join("blob.bin"), &payload_a2).unwrap();
    let anchor_a2 = create(&proj_a_str, "proj-a", "a2");
    assert_ne!(anchor_a1, anchor_a2);

    let chunks_dir = state.join("history_vault/chunks");
    let chunks_before = dir_bytes(&chunks_dir);
    assert!(chunks_before > 0, "expected chunks on disk before prune");
    let out = run(&[
        "backup",
        "prune",
        "--project",
        "proj-a",
        "--state-dir",
        &state_str,
        "--quota-mb",
        "0",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 0, "backup prune proj-a");
    let pruned: serde_json::Value = serde_json::from_str(&out.stdout).expect("valid prune json");
    let revoked: Vec<&str> = pruned
        .get("revoked_anchors")
        .and_then(|v| v.as_array())
        .expect("revoked_anchors array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        revoked.contains(&anchor_a1.as_str()),
        "A1 should be revoked: {revoked:?}"
    );
    assert!(
        !revoked.contains(&anchor_a2.as_str()),
        "A2 must survive prune: {revoked:?}"
    );
    assert!(
        !revoked.contains(&anchor_b1.as_str()),
        "B1 must survive prune: {revoked:?}"
    );
    let bytes_reclaimed = pruned
        .get("gc_report")
        .and_then(|v| v.get("bytes_reclaimed"))
        .and_then(|v| v.as_u64())
        .expect("gc_report.bytes_reclaimed");
    assert!(bytes_reclaimed > 0, "bytes_reclaimed must be > 0: {pruned}");
    let chunks_after = dir_bytes(&chunks_dir);
    assert!(
        chunks_after < chunks_before,
        "disk chunks should shrink: before={chunks_before} after={chunks_after}"
    );

    for (anchor, label) in [(&anchor_a2, "A2"), (&anchor_b1, "B1")] {
        let out = run(&[
            "backup",
            "verify",
            "--anchor-id",
            anchor.as_str(),
            "--state-dir",
            &state_str,
            "--json",
        ]);
        assert_exit(&out, 0, label);
    }
}

#[cfg(feature = "directory")]
#[test]
fn reg5_backup_prune_and_create_compatible_with_legacy_named_project_id() {
    fn project_field(value: &serde_json::Value) -> String {
        value
            .get("project_id")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("create response missing project_id: {value}"))
            .to_string()
    }

    fn anchor_field(value: &serde_json::Value) -> String {
        value
            .get("anchor_id")
            .or_else(|| value.get("anchor"))
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("create response missing anchor id: {value}"))
            .to_string()
    }

    let temp = TempRoot::new("reg5_compat");
    let root = temp.join("my-legacy-proj");
    let state = temp.join("state");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(root.join("doc.txt"), b"legacy v1").unwrap();
    let root_str = root.to_string_lossy().into_owned();
    let state_str = state.to_string_lossy().into_owned();

    let out = run(&[
        "backup",
        "create",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--label",
        "v1",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 0, "backup create v1");
    let v1: serde_json::Value = serde_json::from_str(&out.stdout).expect("valid v1 json");
    let project_id_v1 = project_field(&v1);
    let _anchor_v1 = anchor_field(&v1);
    assert!(
        project_id_v1.starts_with("proj-my-legacy-proj-"),
        "legacy project id: {project_id_v1}"
    );
    let prefix = "proj-my-legacy-proj-";
    let suffix = &project_id_v1[prefix.len()..];
    assert_eq!(
        suffix.len(),
        16,
        "expected 16-hex hash suffix: {project_id_v1}"
    );
    assert!(
        suffix.chars().all(|c| c.is_ascii_hexdigit()),
        "expected hex suffix: {project_id_v1}"
    );

    let out = run(&[
        "backup",
        "create",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--label",
        "v1_redacted",
        "--confirm",
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&out, 0, "backup create v1 redacted");
    let redacted: serde_json::Value =
        serde_json::from_str(&out.stdout).expect("valid redacted json");
    let project_id_redacted = project_field(&redacted);
    assert!(
        project_id_redacted.starts_with("proj-redacted-"),
        "redacted project id: {project_id_redacted}"
    );
    assert!(
        !project_id_redacted.contains("my-legacy-proj"),
        "redacted id leaked folder name: {project_id_redacted}"
    );
    assert!(
        !out.stdout.contains("my-legacy-proj"),
        "redacted stdout leaked folder name: {}",
        out.stdout
    );

    std::fs::write(root.join("doc.txt"), b"legacy v2").unwrap();
    let out = run(&[
        "backup",
        "create",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--label",
        "v2",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 0, "backup create v2");
    let v2: serde_json::Value = serde_json::from_str(&out.stdout).expect("valid v2 json");
    let project_id_v2 = project_field(&v2);
    assert_eq!(
        project_id_v2, project_id_v1,
        "project timeline must not split across versions"
    );

    let out = run(&[
        "backup",
        "prune",
        "--root",
        &root_str,
        "--state-dir",
        &state_str,
        "--quota-mb",
        "0",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 0, "backup prune legacy project");
    let pruned: serde_json::Value = serde_json::from_str(&out.stdout).expect("valid prune json");
    let revoked = pruned
        .get("revoked_anchors")
        .and_then(|v| v.as_array())
        .expect("revoked_anchors array");
    assert!(
        !revoked.is_empty(),
        "legacy prune must revoke historical anchors, got {pruned}"
    );
}

#[test]
fn reg4_outbound_scan_redact_paths_handles_unc_and_relative_payload_without_crash_or_leak() {
    let temp = TempRoot::new("reg4_unc");
    let dir = temp.join("acme-unc-case-42");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("hostile.txt");
    std::fs::write(
        &file,
        b"contact alice@example.com\npath \\\\?\\UNC\\nonexistent-evil-host-xyz\\share\\secret.txt\nrel relative/nonexistent/path.txt\n",
    )
    .unwrap();
    let file_str = file.to_string_lossy().into_owned();
    let out = run(&["outbound", "scan", &file_str, "--json", "--redact-paths"]);
    assert_exit(&out, 1, "outbound scan finds PII");
    assert_redacted(&out.stdout, &temp);
    assert_redacted(&out.stderr, &temp);
    for (name, text) in [("stdout", &out.stdout), ("stderr", &out.stderr)] {
        assert!(
            !text.contains("acme-unc-case-42"),
            "{name} leaked directory name: {text}"
        );
        assert!(
            !text.contains(r"\\?\"),
            "{name} leaked verbatim prefix: {text}"
        );
    }
}

#[test]
fn m1_backup_create_persists_canonical_root_path_for_five_dir_name_classes() {
    let temp = TempRoot::new("m1_root_path");
    let dirs = [
        "proj_with_underscore",
        "proj-with-hyphen",
        "ProjUpperCase",
        "Proj With Space",
        "项目目录_中文",
    ];
    for (index, dir_name) in dirs.iter().enumerate() {
        let dir = temp.join(*dir_name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("note.txt"), b"note\n").unwrap();
        let state = temp.join(format!("state-{index}"));
        let dir_str = dir.to_string_lossy().into_owned();
        let state_str = state.to_string_lossy().into_owned();
        let out = run(&[
            "backup",
            "create",
            "--root",
            &dir_str,
            "--state-dir",
            &state_str,
            "--label",
            "v1",
            "--confirm",
            "--json",
        ]);
        assert_exit(&out, 0, "backup create canonical root path");
        let created: serde_json::Value =
            serde_json::from_str(&out.stdout).expect("valid backup create json");
        let anchor_id = created
            .get("anchor_id")
            .and_then(|v| v.as_str())
            .expect("anchor_id in backup create output")
            .to_string();
        let anchor_path = state.join("anchors").join(format!("{anchor_id}.json"));
        let raw = std::fs::read_to_string(&anchor_path)
            .unwrap_or_else(|err| panic!("read anchor {anchor_path:?}: {err}"));
        let anchor: serde_json::Value = serde_json::from_str(&raw).expect("valid anchor json");
        let root_path = anchor
            .get("root_path")
            .and_then(|v| v.as_str())
            .expect("root_path string in anchor json");
        assert!(!root_path.is_empty(), "root_path must be non-empty");
        assert!(
            !root_path.starts_with(r"\\?\") && !root_path.starts_with("//?/"),
            "root_path must not be verbatim: {root_path}"
        );
        let recorded = std::path::Path::new(root_path);
        assert_eq!(
            recorded
                .canonicalize()
                .expect("recorded root canonicalizes"),
            dir.canonicalize().expect("test dir canonicalizes"),
            "canonical root path mismatch for {dir_name}"
        );
    }
}

#[test]
fn m2_reg3_spaced_path_error_redaction_discriminatory_contrast() {
    let temp = TempRoot::new("m2_reg3_spaced");
    let base = temp.join("secret-client-acme-9911").join("My Games Style");
    let state = base.join("state-box");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(base.join("ws-box")).unwrap();
    let missing_root = base.join("no-such-folder");
    let state_str = state.to_string_lossy().into_owned();
    let missing_str = missing_root.to_string_lossy().into_owned();

    let baseline = run(&[
        "backup",
        "create",
        "--root",
        &missing_str,
        "--state-dir",
        &state_str,
        "--confirm",
        "--json",
    ]);
    assert_ne!(
        baseline.status,
        Some(0),
        "missing root must fail: stdout={} stderr={}",
        baseline.stdout,
        baseline.stderr
    );
    let baseline_combined = format!("{}{}", baseline.stdout, baseline.stderr);
    assert!(
        baseline_combined.contains("My Games Style"),
        "unredacted baseline error must expose spaced path: {baseline_combined}"
    );

    let redacted = run(&[
        "backup",
        "create",
        "--root",
        &missing_str,
        "--state-dir",
        &state_str,
        "--confirm",
        "--json",
        "--redact-paths",
    ]);
    assert_ne!(
        redacted.status,
        Some(0),
        "missing root must fail with --redact-paths: stdout={} stderr={}",
        redacted.stdout,
        redacted.stderr
    );
    for (name, text) in [("stdout", &redacted.stdout), ("stderr", &redacted.stderr)] {
        for forbidden in [
            "secret-client-acme-9911",
            "My Games Style",
            "Games",
            "Style",
            "no-such-folder",
            r"\\?\",
            "//?/",
        ] {
            assert!(
                !text.contains(forbidden),
                "{name} leaked {forbidden}: {text}"
            );
        }
    }

    std::fs::write(state.join("pending_removals.json"), b"{broken").unwrap();
    let corrupt = run(&[
        "search",
        "AlphaToken",
        "--state-dir",
        &state_str,
        "--json",
        "--redact-paths",
    ]);
    assert_exit(&corrupt, 1, "corrupt pending_removals search fails");
    for (name, text) in [("stdout", &corrupt.stdout), ("stderr", &corrupt.stderr)] {
        for forbidden in [
            "secret-client-acme-9911",
            "My Games Style",
            "Games",
            "Style",
            "state-box",
            r"\\?\",
            "//?/",
        ] {
            assert!(
                !text.contains(forbidden),
                "{name} leaked {forbidden}: {text}"
            );
        }
    }
}

#[test]
fn m4_cli_backup_sole_anchor_protected_vs_unprotected_gc_contrast() {
    use diff_sdk::history_store::{HistoryVault, RetentionPolicy, CHUNK_SIZE_DEFAULT};
    use std::collections::BTreeSet;

    fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
        std::fs::create_dir_all(dst).unwrap();
        for entry in std::fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let file_type = entry.file_type().unwrap();
            let target = dst.join(entry.file_name());
            if file_type.is_dir() {
                copy_dir_recursive(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    fn dir_size(path: &std::path::Path) -> u64 {
        let mut total = 0u64;
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                let entry_path = entry.path();
                if entry_path.is_dir() {
                    total += dir_size(&entry_path);
                } else if let Ok(meta) = entry.metadata() {
                    total += meta.len();
                }
            }
        }
        total
    }

    let temp = TempRoot::new("m4_sole_anchor");
    let proj = temp.join("proj_m4");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("big.bin"), vec![b'a'; 24 * 1024]).unwrap();
    let state = temp.join("state");
    let proj_str = proj.to_string_lossy().into_owned();
    let state_str = state.to_string_lossy().into_owned();
    let out = run(&[
        "backup",
        "create",
        "--root",
        &proj_str,
        "--project",
        "proj-m4",
        "--state-dir",
        &state_str,
        "--label",
        "sole",
        "--confirm",
        "--json",
    ]);
    assert_exit(&out, 0, "backup create sole anchor");
    let created: serde_json::Value =
        serde_json::from_str(&out.stdout).expect("valid backup create json");
    let anchor_id = created
        .get("anchor_id")
        .and_then(|v| v.as_str())
        .expect("anchor_id in backup create output")
        .to_string();

    let prune = run(&[
        "backup",
        "prune",
        "--project",
        "proj-m4",
        "--state-dir",
        &state_str,
        "--quota-mb",
        "0",
        "--confirm",
        "--json",
    ]);
    assert_exit(&prune, 0, "backup prune sole anchor");
    let pruned: serde_json::Value = serde_json::from_str(&prune.stdout).expect("valid prune json");
    let preserved = pruned
        .get("preserved_sole_anchors")
        .and_then(|v| v.as_array())
        .expect("preserved_sole_anchors array");
    assert!(
        preserved
            .iter()
            .any(|value| value.as_str() == Some(anchor_id.as_str())),
        "sole anchor must be preserved, got {pruned}"
    );

    let source_vault = state.join("history_vault");
    let vault_keep = temp.join("vault_keep");
    let vault_drop = temp.join("vault_drop");
    copy_dir_recursive(&source_vault, &vault_keep);
    copy_dir_recursive(&source_vault, &vault_drop);

    let keep_before = dir_size(&vault_keep.join("chunks"));
    let vault_keep_store =
        HistoryVault::open(&vault_keep, CHUNK_SIZE_DEFAULT).expect("open keep vault");
    let restore_point = vault_keep_store
        .load_restore_point(&anchor_id)
        .expect("manifest exists");
    assert_eq!(restore_point.snapshot_id, anchor_id);

    let sole_set = BTreeSet::from([anchor_id.clone()]);
    let policy = RetentionPolicy {
        max_age_secs: 0,
        quota_bytes: 0,
        dry_run_authorized: true,
    };
    let future_now = u64::MAX / 8;
    let keep_report = vault_keep_store
        .plan_or_run_gc_with_protected_snapshots(future_now, &policy, true, &sole_set)
        .expect("keep gc runs");
    assert_eq!(keep_report.bytes_reclaimed, 0);
    assert!(keep_report.protected_chunks > 0);
    assert!(keep_report.protected_snapshots_intact);
    let keep_after = dir_size(&vault_keep.join("chunks"));
    assert_eq!(
        keep_after, keep_before,
        "protected vault chunks must not shrink"
    );

    let drop_before = dir_size(&vault_drop.join("chunks"));
    let vault_drop_store =
        HistoryVault::open(&vault_drop, CHUNK_SIZE_DEFAULT).expect("open drop vault");
    let drop_report = vault_drop_store
        .plan_or_run_gc_with_protected_snapshots(future_now, &policy, true, &BTreeSet::new())
        .expect("drop gc runs");
    assert!(drop_report.bytes_reclaimed > 0);
    let drop_after = dir_size(&vault_drop.join("chunks"));
    assert!(
        drop_after < drop_before,
        "unprotected vault chunks must shrink"
    );
}
