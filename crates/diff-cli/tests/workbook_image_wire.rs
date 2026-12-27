#![forbid(unsafe_code)]

//! Integration wire and session tests for workbook, HTML table, image raster,
//! and structured record adapters through `diff-cli`.
//!
//! Every test spawns the real compiled `diff-cli` binary via
//! `CARGO_BIN_EXE_diff-cli` and cross-checks protocol responses against the
//! real in-process `diff_sdk` library. No mocks, no ignored tests, and no
//! exit-code-only checks: every assertion verifies verdicts, coverage,
//! adapters, locations/pointers, and payload bytes.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Process and JSON/JSONL helpers
// ---------------------------------------------------------------------------

fn run_cli(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-cli"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diff-cli");
    let mut handle = child.stdin.take().expect("stdin pipe");
    let input = stdin.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = handle.write_all(&input);
    });
    let output = child.wait_with_output().expect("wait diff-cli");
    writer.join().expect("stdin writer thread");
    output
}

fn exit_code(output: &Output) -> i32 {
    output
        .status
        .code()
        .expect("diff-cli terminated by a signal")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout must be valid UTF-8")
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn parse_single_json(output: &Output) -> Value {
    let text = stdout_text(output);
    let trimmed = text.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "stdout must be one JSON object, got: {text:?}"
    );
    serde_json::from_str::<Value>(trimmed).unwrap_or_else(|err| {
        panic!("stdout must parse as one JSON document: {err}; text={text:?}")
    })
}

fn assert_single_document_protocol(output: &Output) -> Value {
    let text = stdout_text(output);
    assert!(
        text.ends_with("}\n") && !text.ends_with("}\n\n"),
        "stdout must be exactly one JSON line plus one newline: {text:?}"
    );
    parse_single_json(output)
}

fn session_replies(output: &Output) -> Vec<Value> {
    let text = stdout_text(output);
    let mut replies = Vec::new();
    for line in text.lines() {
        assert!(
            !line.trim().is_empty(),
            "session stdout must not contain blank lines: {text:?}"
        );
        assert!(
            line.trim_start().starts_with('{'),
            "session stdout line must be a JSON object: {line:?}"
        );
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("session line must parse: {err}; line={line:?}"));
        replies.push(value);
    }
    replies
}

fn run_session_ok(commands: &[Value], expected_replies: usize) -> Vec<Value> {
    let mut input = String::new();
    for command in commands {
        input.push_str(&serde_json::to_string(command).expect("serialize command"));
        input.push('\n');
    }
    let output = run_cli(&["session"], input.as_bytes());
    assert_eq!(
        exit_code(&output),
        0,
        "session exit; stderr: {}",
        stderr_text(&output)
    );
    let replies = session_replies(&output);
    assert_eq!(
        replies.len(),
        expected_replies,
        "one reply per command; replies: {replies:#?}"
    );
    for (index, reply) in replies.iter().enumerate() {
        assert_eq!(
            reply["framing_ok"], true,
            "reply {index} framing_ok: {reply}"
        );
        assert_eq!(reply["ok"], true, "reply {index} ok: {reply}");
        assert_eq!(reply["protocol_version"], "diff-sdk/2");
        assert_eq!(reply["schema_version"], "diff-engine/1");
    }
    replies
}

// ---------------------------------------------------------------------------
// Temp directory guard (removed on drop)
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
            "diff-cli-office-wire-{label}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, name: &str, content: &[u8]) {
        std::fs::write(self.path.join(name), content).expect("write fixture");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Session and request builders
// ---------------------------------------------------------------------------

fn limits_json() -> Value {
    json!({
        "read_bytes": 1_048_576u64,
        "decode_item_bytes": 1_048_576u64,
        "return_bytes": 1_048_576u64,
        "max_changes": 10_000u64,
        "time_ms": 60_000u64
    })
}

fn base_request(request_id: &str, format: &str, scope: &str) -> Value {
    json!({
        "schema_version": "diff-engine/1",
        "request_id": request_id,
        "scope": scope,
        "left": {"locator": format!("left/{scope}")},
        "right": {"locator": format!("right/{scope}")},
        "mode": "semantic",
        "profile": {"id": format!("{format}/default"), "rule_revision": "1"},
        "rules": {},
        "options": {"include_changes": true},
        "limits": limits_json(),
        "fallbacks": {"allow_byte_fallback_on_decode_error": true}
    })
}

fn inline_utf8_request(
    request_id: &str,
    format: &str,
    scope: &str,
    left: &str,
    right: &str,
) -> Value {
    json!({
        "format": format,
        "request": base_request(request_id, format, scope),
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": left},
            "right": {"encoding": "utf8", "data": right}
        }
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    encoded
}

fn inline_hex_request(
    request_id: &str,
    format: &str,
    scope: &str,
    left: &[u8],
    right: &[u8],
) -> Value {
    json!({
        "format": format,
        "request": base_request(request_id, format, scope),
        "input": {
            "kind": "inline",
            "left": {"encoding": "hex", "data": hex_encode(left)},
            "right": {"encoding": "hex", "data": hex_encode(right)}
        }
    })
}

fn compare_request(request: &Value) -> String {
    serde_json::to_string(request).expect("serialize request")
}

fn sdk_compare(request: &Value) -> Value {
    let sdk_req: diff_sdk::SdkRequest =
        serde_json::from_value(request.clone()).expect("request must deserialize as SdkRequest");
    serde_json::to_value(diff_sdk::compare(&sdk_req)).expect("serialize sdk response")
}

fn pair_result(response: &Value, context: &str) -> Value {
    assert_eq!(
        response["schema_version"], "diff-engine/1",
        "{context}: {response}"
    );
    assert_eq!(response["status"], "completed", "{context}: {response}");
    assert_eq!(response["read_only"], true, "{context}: {response}");
    assert_eq!(response["applicable"], false, "{context}: {response}");
    assert_eq!(response["outcome"]["kind"], "pair", "{context}: {response}");
    let result = &response["outcome"]["result"];
    assert!(result.is_object(), "{context}: result must be an object");
    result.clone()
}

fn session_envelope(op: &str, command_id: &str, extra: Value) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("protocol_version".to_string(), json!("diff-sdk/2"));
    object.insert("schema_version".to_string(), json!("diff-engine/1"));
    object.insert("op".to_string(), json!(op));
    object.insert("command_id".to_string(), json!(command_id));
    if let Value::Object(entries) = extra {
        for (key, value) in entries {
            object.insert(key, value);
        }
    }
    Value::Object(object)
}

fn job_create(command_id: &str, request: &Value) -> Value {
    session_envelope("job.create", command_id, json!({"request": request}))
}

fn next_page(command_id: &str, job_id: &str, cursor: Option<&str>, limit: Option<Value>) -> Value {
    let mut payload = json!({
        "job_id": job_id,
        "wait_ms": 30_000u64,
    });
    if let Some(cursor) = cursor {
        payload["cursor"] = json!(cursor);
    }
    if let Some(limit) = limit {
        payload["limit"] = limit;
    }
    session_envelope("next_page", command_id, payload)
}

fn job_status(command_id: &str, job_id: &str) -> Value {
    session_envelope("job.status", command_id, json!({"job_id": job_id}))
}

fn cancel_cmd(command_id: &str, job_id: &str, wait_ms: u64) -> Value {
    session_envelope(
        "cancel",
        command_id,
        json!({"job_id": job_id, "wait_ms": wait_ms}),
    )
}

fn release_cmd(command_id: &str, job_id: &str) -> Value {
    session_envelope("release", command_id, json!({"job_id": job_id}))
}

// ---------------------------------------------------------------------------
// Minimal deterministic synthetic fixture builders
// ---------------------------------------------------------------------------

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    struct CentralMeta<'a> {
        name: &'a str,
        crc: u32,
        size: u32,
        local_offset: u32,
    }

    let mut out = Vec::new();
    let mut metas = Vec::with_capacity(entries.len());

    for &(name, data) in entries {
        let local_offset = out.len() as u32;
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let name_bytes = name.as_bytes();

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        metas.push(CentralMeta {
            name,
            crc,
            size,
            local_offset,
        });
    }

    let cd_start = out.len() as u32;
    for meta in &metas {
        let name_bytes = meta.name.as_bytes();
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&meta.crc.to_le_bytes());
        out.extend_from_slice(&meta.size.to_le_bytes());
        out.extend_from_slice(&meta.size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&meta.local_offset.to_le_bytes());
        out.extend_from_slice(name_bytes);
    }
    let cd_size = (out.len() as u32) - cd_start;

    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(metas.len() as u16).to_le_bytes());
    out.extend_from_slice(&(metas.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

const WORKBOOK_XML_DEFAULT: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="Sheet2" sheetId="2" r:id="rId2"/></sheets></workbook>"#;

const WORKBOOK_XML_SWAPPED: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet2" sheetId="2" r:id="rId2"/><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;

const RELS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#;

const SHARED_STRINGS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2"><si><t>alpha</t></si><si><t>beta</t></si></sst>"#;

fn build_xlsx(workbook_xml: &str, sheet1_xml: &str, sheet2_xml: &str) -> Vec<u8> {
    build_stored_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", RELS_XML.as_bytes()),
        ("xl/sharedStrings.xml", SHARED_STRINGS_XML.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1_xml.as_bytes()),
        ("xl/worksheets/sheet2.xml", sheet2_xml.as_bytes()),
    ])
}

fn xlsx_pair_cells_and_formula() -> (Vec<u8>, Vec<u8>) {
    let sheet1_left = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><f>SUM(B1:B2)</f><v>42</v></c></row><row r="3"><c r="B3"><v>42</v></c></row></sheetData></worksheet>"#;
    let sheet1_right = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><f>SUM(B1:B3)</f><v>42</v></c></row><row r="3"><c r="B3"><v>43</v></c></row></sheetData></worksheet>"#;
    let sheet2_left = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>hello</t></is></c></row></sheetData></worksheet>"#;
    let sheet2_right = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>world</t></is></c></row></sheetData></worksheet>"#;
    (
        build_xlsx(WORKBOOK_XML_DEFAULT, sheet1_left, sheet2_left),
        build_xlsx(WORKBOOK_XML_DEFAULT, sheet1_right, sheet2_right),
    )
}

fn xlsx_pair_swapped_equivalent() -> (Vec<u8>, Vec<u8>) {
    let sheet1 = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>"#;
    let sheet2 = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="2"><c r="C2"><v>7</v></c></row></sheetData></worksheet>"#;
    (
        build_xlsx(WORKBOOK_XML_DEFAULT, sheet1, sheet2),
        build_xlsx(WORKBOOK_XML_SWAPPED, sheet1, sheet2),
    )
}

fn xlsx_pair_uncovered_formula() -> (Vec<u8>, Vec<u8>) {
    let sheet1_left = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><f>SUM(B1:B2)</f></c></row></sheetData></worksheet>"#;
    let sheet1_right = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><f>A1+1</f></c></row></sheetData></worksheet>"#;
    let sheet2 = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>"#;
    (
        build_xlsx(WORKBOOK_XML_DEFAULT, sheet1_left, sheet2),
        build_xlsx(WORKBOOK_XML_DEFAULT, sheet1_right, sheet2),
    )
}

const HTML_LEFT: &str = "<html><body>\n<table id=\"t1\"><caption>Summary</caption><tr><th>item</th><th>val</th></tr><tr><td>alpha</td><td>10</td></tr></table>\n<table id=\"t2\"><tr><td>keep</td><td>20</td></tr></table>\n</body></html>\n";
const HTML_RIGHT: &str = "<html><body>\n<table id=\"t1\"><caption>Summary</caption><tr><th>item</th><th>val</th></tr><tr><td>alpha</td><td>99</td></tr></table>\n<table id=\"t2\"><tr><td>keep</td><td colspan=\"2\">20</td></tr></table>\n</body></html>\n";

const HTML_PAGED_LEFT: &str = "<html><body><table id=\"paged\"><tr><td>k0</td><td>0</td></tr><tr><td>k1</td><td>1</td></tr><tr><td>k2</td><td>2</td></tr></table></body></html>";
const HTML_PAGED_RIGHT: &str = "<html><body><table id=\"paged\"><tr><td>k0</td><td>10</td></tr><tr><td>k1</td><td>11</td></tr><tr><td>k2</td><td>12</td></tr></table></body></html>";

fn build_bmp24(width: u32, height: u32, top_down: bool, rgba: &[[u8; 4]]) -> Vec<u8> {
    assert_eq!(rgba.len(), (width * height) as usize);
    let row_stride = (width as usize * 3).div_ceil(4) * 4;
    let pixel_bytes = row_stride * height as usize;
    let file_size = 54 + pixel_bytes;
    let raw_height: i32 = if top_down {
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
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&(raw_height as u32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);

    for row in 0..height as usize {
        let src_y = if top_down {
            row
        } else {
            height as usize - 1 - row
        };
        for col in 0..width as usize {
            let px = rgba[src_y * width as usize + col];
            out.push(px[2]);
            out.push(px[1]);
            out.push(px[0]);
        }
        out.resize(out.len() + row_stride.saturating_sub(width as usize * 3), 0);
    }
    out
}

fn bmp_pair_three_pixels() -> (Vec<u8>, Vec<u8>) {
    let left = build_bmp24(
        2,
        2,
        false,
        &[
            [10, 20, 30, 255],
            [40, 50, 60, 255],
            [70, 80, 90, 255],
            [0, 0, 0, 255],
        ],
    );
    let right = build_bmp24(
        2,
        2,
        false,
        &[
            [15, 20, 30, 255],
            [40, 50, 60, 255],
            [70, 95, 90, 255],
            [0, 200, 0, 255],
        ],
    );
    (left, right)
}

const REG_LEFT: &str = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\Software\\Demo\\App]\r\n\"Version\"=dword:00000001\r\n\"Mode\"=\"safe\"\r\n\"Keep\"=\"same\"\r\n";
const REG_RIGHT: &str = "Windows Registry Editor Version 5.00\r\n; updated export\r\n\r\n[HKEY_LOCAL_MACHINE\\Software\\Demo\\App]\r\n\"Keep\"=\"same\"\r\n\"Mode\"=\"strict\"\r\n\"Version\"=dword:00000002\r\n\"Extra\"=\"added\"\r\n";

const REG_REORDERED: &str = "Windows Registry Editor Version 5.00\r\n; comment only\r\n\r\n[HKEY_LOCAL_MACHINE\\Software\\Demo\\App]\r\n\"Keep\"=\"same\"\r\n\"Mode\"=\"safe\"\r\n\"Version\"=dword:00000001\r\n";

// ---------------------------------------------------------------------------
// Shared session paging & limit/cancel verification helpers
// ---------------------------------------------------------------------------

fn assert_session_paging_matches_compare(request: &Value, expected_changes: usize) {
    let scope = request["request"]["scope"]
        .as_str()
        .expect("scope string")
        .to_string();
    let compare_out = run_cli(&["compare"], compare_request(request).as_bytes());
    assert_eq!(
        exit_code(&compare_out),
        0,
        "compare exit; stderr: {}",
        stderr_text(&compare_out)
    );
    let compare = assert_single_document_protocol(&compare_out);
    assert_eq!(compare, sdk_compare(request));
    let result = pair_result(&compare, "paging ground truth");
    let ground = result["changes"].as_array().expect("ground changes");
    assert_eq!(ground.len(), expected_changes, "{result}");
    assert_eq!(result["total_changes"], expected_changes as u64, "{result}");

    let page_limit = json!({"max_items": 1u32, "max_bytes": 1_048_576u64});
    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-cli"))
        .args(["session"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn interactive diff-cli session");
    let mut child_stdin = child.stdin.take().expect("session stdin");
    let mut child_stdout = BufReader::new(child.stdout.take().expect("session stdout"));

    let mut send_cmd = |cmd: &Value| -> Value {
        let mut line = serde_json::to_string(cmd).expect("serialize cmd");
        line.push('\n');
        child_stdin
            .write_all(line.as_bytes())
            .expect("write session cmd");
        child_stdin.flush().expect("flush session cmd");
        let mut reply_line = String::new();
        let n = child_stdout.read_line(&mut reply_line).expect("read reply");
        assert!(n > 0, "unexpected EOF reading session reply");
        let reply: Value = serde_json::from_str(reply_line.trim()).expect("parse reply JSON");
        assert_eq!(reply["framing_ok"], true, "reply framing_ok: {reply}");
        assert_eq!(reply["ok"], true, "reply ok: {reply}");
        assert_eq!(reply["protocol_version"], "diff-sdk/2");
        assert_eq!(reply["schema_version"], "diff-engine/1");
        reply
    };

    let create_reply = send_cmd(&job_create("cmd-create", request));
    assert_eq!(create_reply["job_id"], "job-1");
    let mut reassembled = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages_served = 0u64;

    loop {
        let reply = send_cmd(&next_page(
            "cmd-page",
            "job-1",
            cursor.as_deref(),
            Some(page_limit.clone()),
        ));
        let data = &reply["data"];
        assert_eq!(data["status"], "completed", "{data}");
        assert_eq!(data["read_only"], true, "{data}");
        assert_eq!(data["applicable"], false, "{data}");
        assert_eq!(data["cursor_provided"], cursor.is_some(), "{data}");
        assert_eq!(data["total_changes"], expected_changes as u64, "{data}");
        assert_eq!(data["available_changes"], expected_changes as u64, "{data}");
        assert_eq!(data["changes_truncated"], false, "{data}");
        assert_eq!(data["coverage_state"], "complete", "{data}");
        assert_eq!(
            data["page"]["order_version"], "path-then-ordinal-v1",
            "{data}"
        );

        let items = data["page"]["items"].as_array().expect("page items");
        assert_eq!(items.len(), 1, "max_items=1 must emit 1 item: {data}");
        let item = &items[0];
        let expected_ordinal = reassembled.len() as u64;
        assert_eq!(item["ordinal"], expected_ordinal, "{item}");
        assert_eq!(item["path"], scope, "{item}");
        let change_index = item["change_index"].as_u64().expect("change_index") as usize;
        assert_eq!(item["change"], ground[change_index], "{item}");
        reassembled.push(item["change"].clone());

        pages_served += 1;
        assert_eq!(data["progress"]["pages_served"], pages_served, "{data}");
        cursor = data["page"]["next_cursor"].as_str().map(str::to_string);
        if cursor.is_none() {
            assert_eq!(data["page"]["has_more"], false, "{data}");
            break;
        }
        assert_eq!(data["page"]["has_more"], true, "{data}");
    }

    let status_reply = send_cmd(&job_status("cmd-status", "job-1"));
    let summary_result = &status_reply["data"]["result"]["outcome"]["result"];
    assert_eq!(summary_result["semantic"], result["semantic"]);
    assert_eq!(summary_result["bytes"], result["bytes"]);
    assert_eq!(summary_result["coverage"], result["coverage"]);
    assert_eq!(summary_result["changes"], json!([]));

    let release_reply = send_cmd(&release_cmd("cmd-release", "job-1"));
    assert_eq!(release_reply["data"]["released"], true);

    drop(child_stdin);
    let exit = child.wait_with_output().expect("wait interactive session");
    assert_eq!(exit_code(&exit), 0, "stderr: {}", stderr_text(&exit));
    assert_eq!(pages_served as usize, expected_changes);
    assert_eq!(reassembled, *ground);
}

fn assert_limit_and_cancel_coverage_gaps(
    label: &str,
    multi_change_inline: &Value,
    file_name_left: &str,
    file_name_right: &str,
    left_bytes: &[u8],
    right_bytes: &[u8],
) {
    // 1. Deterministic max_changes = 1 truncation preserves explicit gap.
    let mut truncated = multi_change_inline.clone();
    truncated["request"]["limits"]["max_changes"] = json!(1u64);
    let out = run_cli(&["compare"], compare_request(&truncated).as_bytes());
    assert_eq!(exit_code(&out), 0, "{label}: {}", stderr_text(&out));
    let response = assert_single_document_protocol(&out);
    let result = pair_result(&response, &format!("{label} max_changes=1"));
    assert_eq!(result["changes"].as_array().expect("changes").len(), 1);
    assert!(
        result["total_changes"].as_u64().expect("total_changes") >= 2,
        "{label}: {result}"
    );
    assert_eq!(result["changes_truncated"], true, "{label}: {result}");
    assert_eq!(result["has_more"], true, "{label}: {result}");
    assert_eq!(
        result["semantic"]["verdict"], "different",
        "{label}: truncated run must never claim equivalence: {result}"
    );

    // 2. Zero read_bytes budget on Files input -> limit_exceeded error.
    let temp = TempDir::new(label);
    temp.write(file_name_left, left_bytes);
    temp.write(file_name_right, right_bytes);
    let mut files_limited = multi_change_inline.clone();
    files_limited["request"]["limits"]["read_bytes"] = json!(0u64);
    files_limited["input"] = json!({
        "kind": "files",
        "left_path": temp.path().join(file_name_left).to_string_lossy(),
        "right_path": temp.path().join(file_name_right).to_string_lossy()
    });
    let out = run_cli(&["compare"], compare_request(&files_limited).as_bytes());
    assert_eq!(exit_code(&out), 0, "{label}: {}", stderr_text(&out));
    let files_resp = assert_single_document_protocol(&out);
    assert_eq!(files_resp, sdk_compare(&files_limited));
    assert_eq!(files_resp["status"], "failed", "{label}: {files_resp}");
    assert_eq!(files_resp["outcome"]["kind"], "error", "{label}");
    assert_eq!(
        files_resp["outcome"]["error"]["code"], "limit_exceeded",
        "{label}"
    );
    assert_eq!(
        files_resp["outcome"]["error"]["field"], "input.left",
        "{label}"
    );

    // 3. Zero read_bytes budget on Inline input -> Pair failed + session gap.
    let mut inline_limited = multi_change_inline.clone();
    inline_limited["request"]["limits"]["read_bytes"] = json!(0u64);
    let out = run_cli(&["compare"], compare_request(&inline_limited).as_bytes());
    assert_eq!(exit_code(&out), 0, "{label}: {}", stderr_text(&out));
    let inline_resp = assert_single_document_protocol(&out);
    assert_eq!(inline_resp, sdk_compare(&inline_limited));
    assert_eq!(inline_resp["status"], "failed", "{label}: {inline_resp}");
    let inline_result = &inline_resp["outcome"]["result"];
    assert_eq!(inline_result["state"], "failed", "{label}");
    assert_eq!(
        inline_result["errors"][0]["code"], "limit_exceeded",
        "{label}"
    );
    assert_eq!(inline_result["errors"][0]["limit"], "read_bytes", "{label}");
    assert_eq!(inline_result["coverage"]["state"], "none", "{label}");
    assert_eq!(inline_result["semantic"]["verdict"], "unknown", "{label}");
    assert_eq!(inline_result["changes"], json!([]), "{label}");

    let limited_replies = run_session_ok(
        &[
            job_create("cmd-create-limit", &inline_limited),
            next_page("cmd-page-limit", "job-1", None, None),
            job_status("cmd-status-limit", "job-1"),
        ],
        3,
    );
    let limited_page = &limited_replies[1]["data"];
    assert_eq!(limited_page["status"], "failed", "{label}");
    assert_eq!(limited_page["coverage_state"], "none", "{label}");
    assert_eq!(limited_page["total_changes"], 0, "{label}");
    assert_eq!(limited_page["page"]["items"], json!([]), "{label}");

    // 4. Zero time_ms budget on compare and session -> timed_out + refused page.
    let mut timed_req = multi_change_inline.clone();
    timed_req["request"]["limits"]["time_ms"] = json!(0u64);
    let timed_out = run_cli(&["compare"], compare_request(&timed_req).as_bytes());
    assert_eq!(exit_code(&timed_out), 0, "{label}");
    let timed_resp = assert_single_document_protocol(&timed_out);
    assert_eq!(timed_resp, sdk_compare(&timed_req));
    assert_eq!(timed_resp["status"], "failed", "{label}");
    let timed_result = &timed_resp["outcome"]["result"];
    assert_eq!(
        timed_result["errors"][0]["code"], "limit_exceeded",
        "{label}"
    );
    assert_eq!(timed_result["errors"][0]["limit"], "time", "{label}");
    assert_eq!(timed_result["coverage"]["state"], "none", "{label}");
    assert_eq!(timed_result["semantic"]["verdict"], "unknown", "{label}");

    let timed_cmds = vec![
        job_create("cmd-create-timed", &timed_req),
        next_page("cmd-page-timed", "job-1", None, None),
        job_status("cmd-status-timed", "job-1"),
    ];
    let mut input = String::new();
    for cmd in &timed_cmds {
        input.push_str(&serde_json::to_string(cmd).expect("serialize cmd"));
        input.push('\n');
    }
    let out = run_cli(&["session"], input.as_bytes());
    assert_eq!(exit_code(&out), 0, "{label}: {}", stderr_text(&out));
    let timed_replies = session_replies(&out);
    assert_eq!(timed_replies.len(), 3, "{label}: {timed_replies:#?}");
    assert_eq!(timed_replies[1]["ok"], false, "{label}");
    assert_eq!(
        timed_replies[1]["error"]["code"], "job_cancelled",
        "{label}"
    );
    assert!(timed_replies[1].get("data").is_none(), "{label}");
    assert_eq!(timed_replies[2]["data"]["state"], "timed_out", "{label}");
    assert_eq!(
        timed_replies[2]["data"]["terminal"]["kind"], "time_budget_exhausted",
        "{label}"
    );

    // 5. Cooperative cancel in session: honest cancelled or already_terminal.
    let cancel_cmds = vec![
        job_create("cmd-create-cancel", multi_change_inline),
        cancel_cmd("cmd-cancel", "job-1", 30_000u64),
        job_status("cmd-status-cancel", "job-1"),
        next_page("cmd-page-cancel", "job-1", None, None),
    ];
    let mut cancel_input = String::new();
    for cmd in &cancel_cmds {
        cancel_input.push_str(&serde_json::to_string(cmd).expect("serialize cmd"));
        cancel_input.push('\n');
    }
    let cancel_out = run_cli(&["session"], cancel_input.as_bytes());
    assert_eq!(exit_code(&cancel_out), 0, "{label}");
    let replies = session_replies(&cancel_out);
    assert_eq!(replies.len(), 4, "{label}: {replies:#?}");
    for reply in &replies {
        assert_eq!(reply["framing_ok"], true, "{label}: {reply}");
    }
    let state = replies[2]["data"]["state"]
        .as_str()
        .expect("job status state");
    match state {
        "cancelled" => {
            assert_eq!(
                replies[2]["data"]["terminal"]["kind"], "user_cancelled",
                "{label}"
            );
            assert_eq!(replies[2]["data"]["result_available"], false, "{label}");
            assert_eq!(replies[3]["ok"], false, "{label}");
            assert_eq!(replies[3]["error"]["code"], "job_cancelled", "{label}");
            assert!(replies[3].get("data").is_none(), "{label}");
        }
        "completed" => {
            assert_eq!(
                replies[1]["data"]["outcome"]["already_terminal"]["state"], "completed",
                "{label}"
            );
            let summary = &replies[2]["data"]["result"]["outcome"]["result"];
            assert_eq!(summary["coverage"]["state"], "complete", "{label}");
            assert_ne!(summary["semantic"]["verdict"], "equivalent", "{label}");
        }
        other => panic!("{label}: unexpected state after cancel: {other}"),
    }
}

// ===========================================================================
// Workbook + HTML table tests
// ===========================================================================

#[test]
fn cli_matches_sdk_for_workbook_and_html_table() {
    let (xlsx_left, xlsx_right) = xlsx_pair_cells_and_formula();
    let xlsx_req = inline_hex_request("parity-xlsx", "xlsx", "book.xlsx", &xlsx_left, &xlsx_right);
    let html_req = inline_utf8_request(
        "parity-html",
        "html_table",
        "report.html",
        HTML_LEFT,
        HTML_RIGHT,
    );

    for (label, request) in [("xlsx", &xlsx_req), ("html_table", &html_req)] {
        let cli_out = run_cli(&["compare"], compare_request(request).as_bytes());
        assert_eq!(
            exit_code(&cli_out),
            0,
            "{label} compare exit; stderr: {}",
            stderr_text(&cli_out)
        );
        let cli_value = assert_single_document_protocol(&cli_out);
        let sdk_value = sdk_compare(request);
        assert_eq!(
            cli_value, sdk_value,
            "CLI and SDK responses must match for {label}"
        );

        let result = pair_result(&cli_value, label);
        assert_eq!(result["mode"], "semantic", "{label}");
        assert_eq!(result["semantic"]["verdict"], "different", "{label}");
        assert_eq!(result["semantic"]["basis"], "structured", "{label}");
    }

    let caps_out = run_cli(&["capabilities"], b"");
    assert_eq!(
        exit_code(&caps_out),
        0,
        "stderr: {}",
        stderr_text(&caps_out)
    );
    let caps = assert_single_document_protocol(&caps_out);
    assert_eq!(
        caps,
        serde_json::to_value(diff_sdk::capabilities()).expect("sdk capabilities")
    );
    let formats = caps["formats"].as_array().expect("formats array");
    for (id, adapter) in [("xlsx", "xlsx-workbook/1"), ("html_table", "html-table/1")] {
        let entry = formats
            .iter()
            .find(|f| f["id"] == id)
            .unwrap_or_else(|| panic!("capabilities must advertise {id}"));
        assert_eq!(entry["available"], true, "{id}: {entry}");
        assert!(
            entry["adapters"]
                .as_array()
                .expect("adapters")
                .iter()
                .any(|a| a == adapter),
            "{id} must advertise {adapter}: {entry}"
        );
        let input_kinds = entry["input_kinds"].as_array().expect("input_kinds");
        assert!(input_kinds.iter().any(|k| k == "inline"), "{entry}");
        assert!(input_kinds.iter().any(|k| k == "files"), "{entry}");
    }

    let mut unknown = html_req;
    unknown["format"] = json!("yaml");
    let out = run_cli(&["compare"], compare_request(&unknown).as_bytes());
    let err_resp = assert_single_document_protocol(&out);
    assert_eq!(err_resp["status"], "failed", "{err_resp}");
    assert_eq!(err_resp["outcome"]["kind"], "error", "{err_resp}");
    assert_eq!(
        err_resp["outcome"]["error"]["code"], "unsupported_format",
        "{err_resp}"
    );
    assert!(
        !err_resp["outcome"]
            .get("result")
            .is_some_and(Value::is_object),
        "unsupported format must never emit a pair result: {err_resp}"
    );
}

#[test]
fn xlsx_sheet_cell_and_formula_spans_survive_transport() {
    let (xlsx_left, xlsx_right) = xlsx_pair_cells_and_formula();
    let req = inline_hex_request(
        "xlsx-wire",
        "xlsx",
        "workbook.xlsx",
        &xlsx_left,
        &xlsx_right,
    );
    let out = run_cli(&["compare"], compare_request(&req).as_bytes());
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let response = assert_single_document_protocol(&out);
    assert_eq!(response["request_id"], "xlsx-wire");
    assert_eq!(response["format"], "xlsx");
    let result = pair_result(&response, "xlsx-wire");

    assert_eq!(result["adapter_version"], "xlsx-workbook/1", "{result}");
    assert_eq!(result["semantic_adapter_invoked"], true, "{result}");
    assert_eq!(result["semantic"]["verdict"], "different", "{result}");
    assert_eq!(result["semantic"]["basis"], "structured", "{result}");
    assert_eq!(result["semantic"]["coverage"], "complete", "{result}");
    assert_eq!(result["bytes"]["verdict"], "different", "{result}");
    assert_eq!(result["coverage"]["state"], "complete", "{result}");
    assert_eq!(result["fallback_reason"], Value::Null, "{result}");
    assert_eq!(result["errors"], json!([]), "{result}");
    assert_eq!(result["total_changes"], 3, "{result}");

    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(changes.len(), 3, "{result}");

    let formula_only = changes
        .iter()
        .find(|c| c["pointer"] == "Sheet1!A1")
        .expect("Sheet1!A1 formula-only change");
    assert_eq!(formula_only["kind"], "changed", "{formula_only}");
    assert_eq!(formula_only["importance"], "minor", "{formula_only}");
    assert_eq!(formula_only["column"], "A1", "{formula_only}");
    assert_eq!(formula_only["left_value"], "42", "{formula_only}");
    assert_eq!(formula_only["right_value"], "42", "{formula_only}");
    assert_eq!(formula_only["left_type"], "SUM(B1:B2)", "{formula_only}");
    assert_eq!(formula_only["right_type"], "SUM(B1:B3)", "{formula_only}");

    let value_changed = changes
        .iter()
        .find(|c| c["pointer"] == "Sheet1!B3")
        .expect("Sheet1!B3 value change");
    assert_eq!(value_changed["kind"], "changed", "{value_changed}");
    assert_eq!(value_changed["importance"], "major", "{value_changed}");
    assert_eq!(value_changed["column"], "B3", "{value_changed}");
    assert_eq!(value_changed["left_value"], "42", "{value_changed}");
    assert_eq!(value_changed["right_value"], "43", "{value_changed}");

    let sheet2_changed = changes
        .iter()
        .find(|c| c["pointer"] == "Sheet2!A1")
        .expect("Sheet2!A1 inline string change");
    assert_eq!(sheet2_changed["importance"], "major", "{sheet2_changed}");
    assert_eq!(sheet2_changed["left_value"], "hello", "{sheet2_changed}");
    assert_eq!(sheet2_changed["right_value"], "world", "{sheet2_changed}");

    // Reordered sheet tabs remain semantically equivalent while preserving bytes.verdict == different.
    let (eq_left, eq_right) = xlsx_pair_swapped_equivalent();
    let eq_req = inline_hex_request("xlsx-swapped", "xlsx", "swapped.xlsx", &eq_left, &eq_right);
    let eq_out = run_cli(&["compare"], compare_request(&eq_req).as_bytes());
    assert_eq!(exit_code(&eq_out), 0, "stderr: {}", stderr_text(&eq_out));
    let eq_resp = assert_single_document_protocol(&eq_out);
    let eq_result = pair_result(&eq_resp, "xlsx-swapped");
    assert_eq!(eq_result["bytes"]["verdict"], "different", "{eq_result}");
    assert_eq!(
        eq_result["semantic"]["verdict"], "equivalent",
        "{eq_result}"
    );
    assert_eq!(eq_result["semantic"]["basis"], "structured", "{eq_result}");
    assert_eq!(eq_result["changes"], json!([]), "{eq_result}");
    assert_eq!(eq_result["total_changes"], 0, "{eq_result}");
}

#[test]
fn html_table_row_and_cell_spans_survive_transport() {
    let req = inline_utf8_request(
        "html-wire",
        "html_table",
        "tables.html",
        HTML_LEFT,
        HTML_RIGHT,
    );
    let out = run_cli(&["compare"], compare_request(&req).as_bytes());
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let response = assert_single_document_protocol(&out);
    assert_eq!(response["request_id"], "html-wire");
    assert_eq!(response["format"], "html_table");
    let result = pair_result(&response, "html-wire");

    assert_eq!(result["adapter_version"], "html-table/1", "{result}");
    assert_eq!(result["semantic_adapter_invoked"], true, "{result}");
    assert_eq!(result["semantic"]["verdict"], "different", "{result}");
    assert_eq!(result["semantic"]["basis"], "structured", "{result}");
    assert_eq!(result["coverage"]["state"], "complete", "{result}");
    assert_eq!(result["fallback_reason"], Value::Null, "{result}");
    assert_eq!(result["errors"], json!([]), "{result}");
    assert_eq!(result["total_changes"], 2, "{result}");

    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(changes.len(), 2, "{result}");

    let cell_text_change = &changes[0];
    assert_eq!(cell_text_change["kind"], "changed", "{cell_text_change}");
    assert_eq!(
        cell_text_change["importance"], "major",
        "{cell_text_change}"
    );
    assert_eq!(
        cell_text_change["pointer"], "id:t1[r1,c1]",
        "{cell_text_change}"
    );
    assert_eq!(cell_text_change["row_key"], "id:t1", "{cell_text_change}");
    assert_eq!(cell_text_change["column"], "r1,c1", "{cell_text_change}");
    assert_eq!(cell_text_change["left_value"], "10", "{cell_text_change}");
    assert_eq!(cell_text_change["right_value"], "99", "{cell_text_change}");
    let l_start = cell_text_change["left"]["span"]["start"]
        .as_u64()
        .expect("left span start") as usize;
    let l_end = cell_text_change["left"]["span"]["end"]
        .as_u64()
        .expect("left span end") as usize;
    assert_eq!(&HTML_LEFT[l_start..l_end], "<td>10</td>");
    assert_eq!(cell_text_change["left"]["line"], 2, "{cell_text_change}");
    let r_start = cell_text_change["right"]["span"]["start"]
        .as_u64()
        .expect("right span start") as usize;
    let r_end = cell_text_change["right"]["span"]["end"]
        .as_u64()
        .expect("right span end") as usize;
    assert_eq!(&HTML_RIGHT[r_start..r_end], "<td>99</td>");
    assert_eq!(cell_text_change["right"]["line"], 2, "{cell_text_change}");

    let span_attr_change = &changes[1];
    assert_eq!(
        span_attr_change["pointer"], "id:t2[r0,c1]",
        "{span_attr_change}"
    );
    assert_eq!(span_attr_change["row_key"], "id:t2", "{span_attr_change}");
    assert_eq!(span_attr_change["column"], "r0,c1", "{span_attr_change}");
    let l2_start = span_attr_change["left"]["span"]["start"]
        .as_u64()
        .expect("left2 span start") as usize;
    let l2_end = span_attr_change["left"]["span"]["end"]
        .as_u64()
        .expect("left2 span end") as usize;
    assert_eq!(&HTML_LEFT[l2_start..l2_end], "<td>20</td>");
    assert_eq!(span_attr_change["left"]["line"], 3, "{span_attr_change}");
    let r2_start = span_attr_change["right"]["span"]["start"]
        .as_u64()
        .expect("right2 span start") as usize;
    let r2_end = span_attr_change["right"]["span"]["end"]
        .as_u64()
        .expect("right2 span end") as usize;
    assert_eq!(&HTML_RIGHT[r2_start..r2_end], "<td colspan=\"2\">20</td>");
    assert_eq!(span_attr_change["right"]["line"], 3, "{span_attr_change}");

    // Outer HTML comment difference with identical table structure preserves bytes.verdict == different.
    let equiv_left = "<html><body><table id=\"k\"><tr><td>ok</td></tr></table></body></html>";
    let equiv_right =
        "<html><body><!-- note --><table id=\"k\"><tr><td>ok</td></tr></table></body></html>";
    let eq_req = inline_utf8_request(
        "html-equiv",
        "html_table",
        "equiv.html",
        equiv_left,
        equiv_right,
    );
    let eq_out = run_cli(&["compare"], compare_request(&eq_req).as_bytes());
    assert_eq!(exit_code(&eq_out), 0);
    let eq_resp = assert_single_document_protocol(&eq_out);
    let eq_result = pair_result(&eq_resp, "html-equiv");
    assert_eq!(eq_result["bytes"]["verdict"], "different", "{eq_result}");
    assert_eq!(
        eq_result["semantic"]["verdict"], "equivalent",
        "{eq_result}"
    );
    assert_eq!(eq_result["changes"], json!([]), "{eq_result}");
}

#[test]
fn workbook_html_paging_reassembles_all_changes() {
    let (xlsx_left, xlsx_right) = xlsx_pair_cells_and_formula();
    let xlsx_req = inline_hex_request("page-xlsx", "xlsx", "paged.xlsx", &xlsx_left, &xlsx_right);
    assert_session_paging_matches_compare(&xlsx_req, 3);

    let html_req = inline_utf8_request(
        "page-html",
        "html_table",
        "paged.html",
        HTML_PAGED_LEFT,
        HTML_PAGED_RIGHT,
    );
    assert_session_paging_matches_compare(&html_req, 3);
}

#[test]
fn workbook_html_limit_or_cancel_keeps_coverage_gap() {
    let (xlsx_left, xlsx_right) = xlsx_pair_cells_and_formula();
    let xlsx_req = inline_hex_request("limit-xlsx", "xlsx", "limit.xlsx", &xlsx_left, &xlsx_right);
    assert_limit_and_cancel_coverage_gaps(
        "xlsx",
        &xlsx_req,
        "left.xlsx",
        "right.xlsx",
        &xlsx_left,
        &xlsx_right,
    );

    let html_req = inline_utf8_request(
        "limit-html",
        "html_table",
        "limit.html",
        HTML_PAGED_LEFT,
        HTML_PAGED_RIGHT,
    );
    assert_limit_and_cancel_coverage_gaps(
        "html",
        &html_req,
        "left.html",
        "right.html",
        HTML_PAGED_LEFT.as_bytes(),
        HTML_PAGED_RIGHT.as_bytes(),
    );

    // Partial non-fatal uncovered formula in XLSX never claims Equivalent.
    let (uf_left, uf_right) = xlsx_pair_uncovered_formula();
    let uf_req = inline_hex_request(
        "uncovered-formula",
        "xlsx",
        "uncovered.xlsx",
        &uf_left,
        &uf_right,
    );
    let uf_out = run_cli(&["compare"], compare_request(&uf_req).as_bytes());
    assert_eq!(exit_code(&uf_out), 0);
    let uf_resp = assert_single_document_protocol(&uf_out);
    let uf_result = &uf_resp["outcome"]["result"];
    assert_ne!(
        uf_result["semantic"]["verdict"], "equivalent",
        "uncovered formula must never claim equivalence: {uf_result}"
    );
    assert_eq!(uf_result["coverage"]["state"], "partial", "{uf_result}");
    assert_eq!(uf_result["semantic"]["coverage"], "partial", "{uf_result}");

    // Ambiguous unkeyed HTML tables never claim Equivalent or complete coverage.
    let unkeyed = "<table><tr><td>a</td></tr></table>";
    let ambig_req = inline_utf8_request("ambig-html", "html_table", "ambig.html", unkeyed, unkeyed);
    let ambig_out = run_cli(&["compare"], compare_request(&ambig_req).as_bytes());
    assert_eq!(exit_code(&ambig_out), 0);
    let ambig_resp = assert_single_document_protocol(&ambig_out);
    let ambig_result = &ambig_resp["outcome"]["result"];
    assert_ne!(
        ambig_result["semantic"]["verdict"], "equivalent",
        "unkeyed tables must never claim equivalence: {ambig_result}"
    );
    assert_ne!(
        ambig_result["coverage"]["state"], "complete",
        "ambiguous tables must leave a coverage gap: {ambig_result}"
    );
}

// ===========================================================================
// Image + structured records tests
// ===========================================================================

#[test]
fn cli_matches_sdk_for_image_and_records() {
    let (img_left, img_right) = bmp_pair_three_pixels();
    let img_req = inline_hex_request("parity-img", "image", "sprite.bmp", &img_left, &img_right);
    let reg_req = inline_utf8_request("parity-reg", "records", "export.reg", REG_LEFT, REG_RIGHT);

    for (label, request) in [("image", &img_req), ("records", &reg_req)] {
        let cli_out = run_cli(&["compare"], compare_request(request).as_bytes());
        assert_eq!(
            exit_code(&cli_out),
            0,
            "{label} compare exit; stderr: {}",
            stderr_text(&cli_out)
        );
        let cli_value = assert_single_document_protocol(&cli_out);
        let sdk_value = sdk_compare(request);
        assert_eq!(
            cli_value, sdk_value,
            "CLI and SDK responses must match for {label}"
        );

        let result = pair_result(&cli_value, label);
        assert_eq!(result["mode"], "semantic", "{label}");
        assert_eq!(result["semantic"]["verdict"], "different", "{label}");
        assert_eq!(result["semantic"]["basis"], "structured", "{label}");
    }

    let caps_out = run_cli(&["capabilities"], b"");
    assert_eq!(
        exit_code(&caps_out),
        0,
        "stderr: {}",
        stderr_text(&caps_out)
    );
    let caps = assert_single_document_protocol(&caps_out);
    assert_eq!(
        caps,
        serde_json::to_value(diff_sdk::capabilities()).expect("sdk capabilities")
    );
    let formats = caps["formats"].as_array().expect("formats array");
    for (id, adapter) in [
        ("image", "image-raster/1"),
        ("records", "structured-records/1"),
    ] {
        let entry = formats
            .iter()
            .find(|f| f["id"] == id)
            .unwrap_or_else(|| panic!("capabilities must advertise {id}"));
        assert_eq!(entry["available"], true, "{id}: {entry}");
        assert!(
            entry["adapters"]
                .as_array()
                .expect("adapters")
                .iter()
                .any(|a| a == adapter),
            "{id} must advertise {adapter}: {entry}"
        );
        let input_kinds = entry["input_kinds"].as_array().expect("input_kinds");
        assert!(input_kinds.iter().any(|k| k == "inline"), "{entry}");
        assert!(input_kinds.iter().any(|k| k == "files"), "{entry}");
    }

    let mut unknown = reg_req;
    unknown["format"] = json!("toml");
    let out = run_cli(&["compare"], compare_request(&unknown).as_bytes());
    let err_resp = assert_single_document_protocol(&out);
    assert_eq!(err_resp["status"], "failed", "{err_resp}");
    assert_eq!(err_resp["outcome"]["kind"], "error", "{err_resp}");
    assert_eq!(
        err_resp["outcome"]["error"]["code"], "unsupported_format",
        "{err_resp}"
    );
    assert!(
        !err_resp["outcome"]
            .get("result")
            .is_some_and(Value::is_object),
        "unsupported format must never emit a pair result: {err_resp}"
    );
}

#[test]
fn image_dimension_and_pixel_metrics_survive_transport() {
    let (img_left, img_right) = bmp_pair_three_pixels();
    let req = inline_hex_request("img-wire", "image", "panel.bmp", &img_left, &img_right);
    let out = run_cli(&["compare"], compare_request(&req).as_bytes());
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let response = assert_single_document_protocol(&out);
    assert_eq!(response["request_id"], "img-wire");
    assert_eq!(response["format"], "image");
    let result = pair_result(&response, "img-wire");

    assert_eq!(result["adapter_version"], "image-raster/1", "{result}");
    assert_eq!(result["semantic_adapter_invoked"], true, "{result}");
    assert_eq!(result["semantic"]["verdict"], "different", "{result}");
    assert_eq!(result["semantic"]["basis"], "structured", "{result}");
    assert_eq!(result["coverage"]["state"], "complete", "{result}");
    assert_eq!(result["bytes"]["verdict"], "different", "{result}");
    assert_eq!(result["total_changes"], 3, "{result}");

    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(changes.len(), 3, "{result}");

    let px0 = changes
        .iter()
        .find(|c| c["pointer"] == "pixel(0,0)")
        .expect("pixel(0,0) diff");
    assert_eq!(px0["kind"], "changed", "{px0}");
    assert_eq!(px0["importance"], "major", "{px0}");
    assert_eq!(px0["left_value"], "[10, 20, 30, 255]", "{px0}");
    assert_eq!(px0["right_value"], "[15, 20, 30, 255]", "{px0}");

    let px_last = changes
        .iter()
        .find(|c| c["pointer"] == "pixel(1,1)")
        .expect("pixel(1,1) diff");
    assert_eq!(px_last["importance"], "major", "{px_last}");
    assert_eq!(px_last["left_value"], "[0, 0, 0, 255]", "{px_last}");
    assert_eq!(px_last["right_value"], "[0, 200, 0, 255]", "{px_last}");

    // Bottom-up vs top-down BMP encoding of identical pixels: bytes differ, pixels are equivalent.
    let pixels = [
        [10, 20, 30, 255],
        [40, 50, 60, 255],
        [70, 80, 90, 255],
        [1, 2, 3, 255],
    ];
    let bottom_up = build_bmp24(2, 2, false, &pixels);
    let top_down = build_bmp24(2, 2, true, &pixels);
    let eq_req = inline_hex_request("img-equiv", "image", "layout.bmp", &bottom_up, &top_down);
    let eq_out = run_cli(&["compare"], compare_request(&eq_req).as_bytes());
    assert_eq!(exit_code(&eq_out), 0);
    let eq_resp = assert_single_document_protocol(&eq_out);
    let eq_result = pair_result(&eq_resp, "img-equiv");
    assert_eq!(eq_result["bytes"]["verdict"], "different", "{eq_result}");
    assert_eq!(
        eq_result["semantic"]["verdict"], "equivalent",
        "{eq_result}"
    );
    assert_eq!(eq_result["changes"], json!([]), "{eq_result}");
    assert_eq!(eq_result["coverage"]["state"], "complete", "{eq_result}");
}

#[test]
fn records_section_and_key_spans_survive_transport() {
    let req = inline_utf8_request("reg-wire", "records", "settings.reg", REG_LEFT, REG_RIGHT);
    let out = run_cli(&["compare"], compare_request(&req).as_bytes());
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let response = assert_single_document_protocol(&out);
    assert_eq!(response["request_id"], "reg-wire");
    assert_eq!(response["format"], "records");
    let result = pair_result(&response, "reg-wire");

    assert_eq!(
        result["adapter_version"], "structured-records/1",
        "{result}"
    );
    assert_eq!(result["semantic_adapter_invoked"], true, "{result}");
    assert_eq!(result["semantic"]["verdict"], "different", "{result}");
    assert_eq!(result["semantic"]["basis"], "structured", "{result}");
    assert_eq!(result["coverage"]["state"], "complete", "{result}");
    assert_eq!(result["bytes"]["verdict"], "different", "{result}");
    assert_eq!(result["total_changes"], 3, "{result}");

    let changes = result["changes"].as_array().expect("changes array");
    assert_eq!(changes.len(), 3, "{result}");

    let ver = changes
        .iter()
        .find(|c| c["pointer"] == "HKEY_LOCAL_MACHINE\\Software\\Demo\\App\\Version")
        .expect("Version record change");
    assert_eq!(ver["kind"], "changed", "{ver}");
    assert_eq!(ver["importance"], "major", "{ver}");
    assert_eq!(
        ver["row_key"], "HKEY_LOCAL_MACHINE\\Software\\Demo\\App\\Version",
        "{ver}"
    );
    assert_eq!(ver["left_type"], "dword", "{ver}");
    assert_eq!(ver["right_type"], "dword", "{ver}");
    assert_eq!(ver["left_value"], "dword:00000001", "{ver}");
    assert_eq!(ver["right_value"], "dword:00000002", "{ver}");

    let extra = changes
        .iter()
        .find(|c| c["pointer"] == "HKEY_LOCAL_MACHINE\\Software\\Demo\\App\\Extra")
        .expect("Extra record addition");
    assert_eq!(extra["kind"], "right_only", "{extra}");
    assert_eq!(extra["right_type"], "string", "{extra}");
    assert_eq!(extra["right_value"], "string:added", "{extra}");

    // If byte locations are attached, verify they stay strictly within source bounds.
    for change in changes {
        if let Some(span) = change["left"].get("span") {
            let s = span["start"].as_u64().expect("left start") as usize;
            let e = span["end"].as_u64().expect("left end") as usize;
            assert!(s <= e && e <= REG_LEFT.len(), "{change}");
        }
        if let Some(span) = change["right"].get("span") {
            let s = span["start"].as_u64().expect("right start") as usize;
            let e = span["end"].as_u64().expect("right end") as usize;
            assert!(s <= e && e <= REG_RIGHT.len(), "{change}");
        }
    }

    // Reordered keys with comment-only difference remain semantically equivalent.
    let eq_req = inline_utf8_request("reg-equiv", "records", "equiv.reg", REG_LEFT, REG_REORDERED);
    let eq_out = run_cli(&["compare"], compare_request(&eq_req).as_bytes());
    assert_eq!(exit_code(&eq_out), 0);
    let eq_resp = assert_single_document_protocol(&eq_out);
    let eq_result = pair_result(&eq_resp, "reg-equiv");
    assert_eq!(eq_result["bytes"]["verdict"], "different", "{eq_result}");
    assert_eq!(
        eq_result["semantic"]["verdict"], "equivalent",
        "{eq_result}"
    );
    assert_eq!(eq_result["changes"], json!([]), "{eq_result}");
}

#[test]
fn image_records_paging_reassembles_all_changes() {
    let (img_left, img_right) = bmp_pair_three_pixels();
    let img_req = inline_hex_request("page-img", "image", "paged.bmp", &img_left, &img_right);
    assert_session_paging_matches_compare(&img_req, 3);

    let reg_req = inline_utf8_request("page-reg", "records", "paged.reg", REG_LEFT, REG_RIGHT);
    assert_session_paging_matches_compare(&reg_req, 3);
}

#[test]
fn image_records_limit_or_cancel_keeps_coverage_gap() {
    let (img_left, img_right) = bmp_pair_three_pixels();
    let img_req = inline_hex_request("limit-img", "image", "limit.bmp", &img_left, &img_right);
    assert_limit_and_cancel_coverage_gaps(
        "image",
        &img_req,
        "left.bmp",
        "right.bmp",
        &img_left,
        &img_right,
    );

    let reg_req = inline_utf8_request("limit-reg", "records", "limit.reg", REG_LEFT, REG_RIGHT);
    assert_limit_and_cancel_coverage_gaps(
        "records",
        &reg_req,
        "left.reg",
        "right.reg",
        REG_LEFT.as_bytes(),
        REG_RIGHT.as_bytes(),
    );

    // Dimension mismatch in images leaves uncovered pixels and partial coverage (never Equivalent).
    let small = build_bmp24(2, 2, false, &[[1, 2, 3, 255]; 4]);
    let tall = build_bmp24(2, 3, false, &[[1, 2, 3, 255]; 6]);
    let mismatch_req = inline_hex_request("img-mismatch", "image", "mismatch.bmp", &small, &tall);
    let mismatch_out = run_cli(&["compare"], compare_request(&mismatch_req).as_bytes());
    assert_eq!(exit_code(&mismatch_out), 0);
    let mismatch_resp = assert_single_document_protocol(&mismatch_out);
    let mismatch_result = &mismatch_resp["outcome"]["result"];
    assert_ne!(
        mismatch_result["semantic"]["verdict"], "equivalent",
        "size-mismatched images must never claim equivalence: {mismatch_result}"
    );
    assert_eq!(
        mismatch_result["coverage"]["state"], "partial",
        "{mismatch_result}"
    );
    assert_eq!(
        mismatch_result["semantic"]["coverage"], "partial",
        "{mismatch_result}"
    );
}
