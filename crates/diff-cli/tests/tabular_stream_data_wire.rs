//! Wire and session integration tests for `diff-cli` covering structured,
//! tabular, and binary data formats (`json`, `jsonl`, `xlsx`, `csv`,
//! `parquet`, `sqlite`).
//!
//! Every test invokes the compiled `diff-cli` binary (`CARGO_BIN_EXE_diff-cli`)
//! over real stdin/stdout pipes, checks protocol payload invariants (never
//! treating exit code 0 alone as success), and verifies CLI vs in-process
//! `diff_sdk::compare` parity, session pagination reassembly, and zero-budget /
//! cancellation coverage gaps.

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Process & protocol helpers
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
    String::from_utf8(output.stdout.clone()).expect("stdout must be UTF-8")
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
    serde_json::from_str::<Value>(trimmed)
        .unwrap_or_else(|err| panic!("stdout must parse as JSON: {err}; text={text:?}"))
}

fn assert_single_document_protocol(output: &Output) -> Value {
    let text = stdout_text(output);
    assert!(
        text.ends_with("}\n") && !text.ends_with("}\n\n"),
        "stdout must be one JSON line plus one trailing newline: {text:?}"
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
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("session line must parse: {err}; line={line:?}"));
        replies.push(value);
    }
    replies
}

fn run_compare_cli(request: &Value) -> Value {
    let payload = serde_json::to_vec(request).expect("serialize request");
    let out = run_cli(&["compare"], &payload);
    assert_eq!(
        exit_code(&out),
        0,
        "compare must exit 0 for valid framing; stderr: {}",
        stderr_text(&out)
    );
    assert_single_document_protocol(&out)
}

fn sdk_compare_value(request: &Value) -> Value {
    let sdk_req: diff_sdk::SdkRequest =
        serde_json::from_value(request.clone()).expect("deserialize SdkRequest");
    serde_json::to_value(diff_sdk::compare(&sdk_req)).expect("serialize CompareResponse")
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
    assert!(result.is_object(), "{context}: expected result object");
    result.clone()
}

fn assert_wire_fail_closed(response: &Value, expected_code: &str, context: &str) {
    assert_eq!(response["outcome"]["kind"], "pair", "{context}: {response}");
    let result = &response["outcome"]["result"];
    assert_eq!(result["state"], "failed", "{context}: {result}");
    assert_eq!(
        result["semantic"]["verdict"], "unknown",
        "{context}: {result}"
    );
    assert_ne!(
        result["semantic"]["verdict"], "equivalent",
        "{context}: failed decode must never be equivalent"
    );
    assert_eq!(
        result["semantic"]["coverage"], "none",
        "{context}: {result}"
    );
    assert_eq!(
        result["coverage"]["state"], "partial",
        "{context}: {result}"
    );
    assert_eq!(result["changes"], json!([]), "{context}: {result}");
    let errors = result["errors"].as_array().expect("errors array");
    assert!(
        errors.iter().any(|err| err["code"] == expected_code),
        "{context}: expected `{expected_code}` in {errors:?}"
    );
}

// ---------------------------------------------------------------------------
// Request builders
// ---------------------------------------------------------------------------

fn limits_json() -> Value {
    json!({
        "read_bytes": 67_108_864u64,
        "decode_item_bytes": 4_194_304u64,
        "return_bytes": 4_194_304u64,
        "max_changes": 10_000u64,
        "time_ms": 60_000u64
    })
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn utf8_request(
    id: &str,
    format: Option<&str>,
    scope: &str,
    rules: Value,
    left: &str,
    right: &str,
) -> Value {
    let mut req = json!({
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": id,
            "scope": scope,
            "left": {"locator": format!("left/{scope}")},
            "right": {"locator": format!("right/{scope}")},
            "mode": "semantic",
            "profile": {"id": "wire/default", "rule_revision": "1"},
            "rules": rules,
            "options": {"include_changes": true},
            "limits": limits_json(),
            "fallbacks": {"allow_byte_fallback_on_decode_error": true}
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": left},
            "right": {"encoding": "utf8", "data": right}
        }
    });
    if let Some(fmt) = format {
        req["format"] = json!(fmt);
    }
    req
}

fn hex_request(
    id: &str,
    format: Option<&str>,
    scope: &str,
    rules: Value,
    left: &[u8],
    right: &[u8],
) -> Value {
    let mut req = json!({
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": id,
            "scope": scope,
            "left": {"locator": format!("left/{scope}")},
            "right": {"locator": format!("right/{scope}")},
            "mode": "semantic",
            "profile": {"id": "wire/default", "rule_revision": "1"},
            "rules": rules,
            "options": {"include_changes": true},
            "limits": limits_json(),
            "fallbacks": {"allow_byte_fallback_on_decode_error": true}
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "hex", "data": to_hex(left)},
            "right": {"encoding": "hex", "data": to_hex(right)}
        }
    });
    if let Some(fmt) = format {
        req["format"] = json!(fmt);
    }
    req
}

fn decimal_csv_rules(key: &str, column: &str, tolerance: &str) -> Value {
    json!({
        "csv": {
            "key": key,
            "key_type": "text",
            "order": "unordered",
            "column": column,
            "type": "decimal",
            "absolute_tolerance": tolerance,
            "duplicate_keys": "ambiguous"
        }
    })
}

// ---------------------------------------------------------------------------
// Session helpers (diff-sdk/2)
// ---------------------------------------------------------------------------

fn envelope(op: &str, command_id: &str, rest: Value) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("protocol_version".to_string(), json!("diff-sdk/2"));
    object.insert("schema_version".to_string(), json!("diff-engine/1"));
    object.insert("op".to_string(), json!(op));
    object.insert("command_id".to_string(), json!(command_id));
    if let Value::Object(entries) = rest {
        for (key, value) in entries {
            object.insert(key, value);
        }
    }
    Value::Object(object)
}

fn job_create(command_id: &str, request: &Value) -> Value {
    envelope("job.create", command_id, json!({"request": request}))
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
    envelope("next_page", command_id, payload)
}

fn job_status(command_id: &str, job_id: &str) -> Value {
    envelope("job.status", command_id, json!({"job_id": job_id}))
}

fn cancel_cmd(command_id: &str, job_id: &str, wait_ms: u64) -> Value {
    envelope(
        "cancel",
        command_id,
        json!({"job_id": job_id, "wait_ms": wait_ms}),
    )
}

fn verify_paging_session(request: &Value, expected_adapter: &str) {
    let compare_response = run_compare_cli(request);
    let compare_result = pair_result(&compare_response, "paging baseline");
    assert_eq!(compare_result["adapter_version"], expected_adapter);
    let expected_changes = compare_result["changes"]
        .as_array()
        .expect("baseline changes")
        .clone();
    assert!(
        expected_changes.len() >= 2,
        "paging fixture must produce at least 2 changes, got {}",
        expected_changes.len()
    );
    let scope = request["request"]["scope"].as_str().expect("scope");

    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-cli"))
        .args(["session"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diff-cli session");
    let mut child_stdin = child.stdin.take().expect("session stdin");
    let mut child_stdout = BufReader::new(child.stdout.take().expect("session stdout"));
    let mut send_cmd = |cmd: &Value| -> Value {
        let mut line = serde_json::to_string(cmd).expect("serialize cmd");
        line.push('\n');
        child_stdin.write_all(line.as_bytes()).expect("write cmd");
        child_stdin.flush().expect("flush cmd");
        let mut reply_line = String::new();
        let n = child_stdout.read_line(&mut reply_line).expect("read reply");
        assert!(n > 0, "unexpected EOF reading session reply");
        let reply: Value = serde_json::from_str(reply_line.trim()).expect("parse reply JSON");
        assert_eq!(reply["framing_ok"], true, "reply: {reply}");
        assert_eq!(reply["ok"], true, "reply: {reply}");
        reply
    };

    let page_limit = json!({"max_items": 1u32, "max_bytes": 1_048_576u64});
    let _created = send_cmd(&job_create("cmd-create", request));

    let mut reassembled: Vec<Value> = Vec::new();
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
        assert_eq!(data["status"], "completed");
        assert_eq!(data["read_only"], true);
        assert_eq!(data["applicable"], false);
        assert_eq!(data["coverage_state"], "complete");
        assert_eq!(data["total_changes"], expected_changes.len() as u64);
        let items = data["page"]["items"].as_array().expect("items");
        assert_eq!(items.len(), 1);
        let item = &items[0];
        let ordinal = reassembled.len() as u64;
        assert_eq!(item["ordinal"], ordinal);
        assert_eq!(item["change_index"], ordinal);
        assert_eq!(item["path"], scope);
        reassembled.push(item["change"].clone());
        pages_served += 1;
        assert_eq!(data["progress"]["pages_served"], pages_served);
        match data["page"]["next_cursor"].as_str() {
            Some(next) if data["page"]["has_more"] == true => cursor = Some(next.to_string()),
            _ => {
                assert_eq!(data["page"]["has_more"], false);
                break;
            }
        }
    }

    let status_reply = send_cmd(&job_status("cmd-status", "job-1"));
    let summary_result = &status_reply["data"]["result"]["outcome"]["result"];
    assert_eq!(summary_result["semantic"], compare_result["semantic"]);
    assert_eq!(summary_result["bytes"], compare_result["bytes"]);
    assert_eq!(summary_result["coverage"], compare_result["coverage"]);
    assert_eq!(summary_result["changes"], json!([]));

    drop(child_stdin);
    let exit = child.wait_with_output().expect("wait session");
    assert_eq!(exit_code(&exit), 0, "stderr: {}", stderr_text(&exit));
    assert_eq!(pages_served, expected_changes.len() as u64);
    assert_eq!(reassembled, expected_changes);
}

fn verify_zero_budget_and_cancel_session(mut limited_req: Value, normal_req: Value) {
    limited_req["request"]["limits"]["read_bytes"] = json!(0u64);
    let limited_compare = run_compare_cli(&limited_req);
    assert_eq!(limited_compare, sdk_compare_value(&limited_req));
    assert_eq!(limited_compare["status"], "failed");
    assert_eq!(limited_compare["outcome"]["kind"], "pair");
    let limited_result = &limited_compare["outcome"]["result"];
    assert_eq!(limited_result["state"], "failed");
    assert_eq!(limited_result["coverage"]["state"], "none");
    assert_eq!(limited_result["coverage"]["reason"], "limit_exceeded");
    assert_eq!(limited_result["bytes"]["verdict"], "unknown");
    assert_eq!(limited_result["semantic"]["verdict"], "unknown");
    assert_eq!(limited_result["changes"], json!([]));

    let cmds = vec![
        job_create("cmd-create-limit", &limited_req),
        next_page("cmd-page-limit", "job-1", None, None),
        job_status("cmd-status-limit", "job-1"),
    ];
    let mut input = String::new();
    for cmd in &cmds {
        input.push_str(&serde_json::to_string(cmd).expect("serialize"));
        input.push('\n');
    }
    let out = run_cli(&["session"], input.as_bytes());
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let replies = session_replies(&out);
    assert_eq!(replies.len(), 3);
    for reply in &replies {
        assert_eq!(reply["framing_ok"], true);
        assert_eq!(reply["ok"], true);
    }
    assert_eq!(replies[1]["data"]["status"], "failed");
    assert_eq!(replies[1]["data"]["coverage_state"], "none");
    assert_eq!(replies[1]["data"]["page"]["items"], json!([]));

    let cancel_cmds = vec![
        job_create("cmd-create-cancel", &normal_req),
        cancel_cmd("cmd-cancel", "job-1", 30_000u64),
        job_status("cmd-status-cancel", "job-1"),
        next_page("cmd-page-cancel", "job-1", None, None),
    ];
    let mut cancel_in = String::new();
    for cmd in &cancel_cmds {
        cancel_in.push_str(&serde_json::to_string(cmd).expect("serialize"));
        cancel_in.push('\n');
    }
    let cancel_out = run_cli(&["session"], cancel_in.as_bytes());
    assert_eq!(exit_code(&cancel_out), 0);
    let cancel_replies = session_replies(&cancel_out);
    assert_eq!(cancel_replies.len(), 4);
    for reply in &cancel_replies {
        assert_eq!(reply["framing_ok"], true);
    }
    assert_eq!(cancel_replies[0]["ok"], true);
    assert_eq!(cancel_replies[1]["ok"], true);
    let outcome_kind = cancel_replies[1]["data"]["outcome"]
        .as_str()
        .or_else(|| {
            cancel_replies[1]["data"]["outcome"]
                .as_object()
                .and_then(|m| m.keys().next().map(String::as_str))
        })
        .expect("cancel outcome");
    assert!(matches!(
        outcome_kind,
        "cancelled" | "requested" | "already_terminal"
    ));
    let status_data = &cancel_replies[2]["data"];
    let state = status_data["state"].as_str().expect("job state");
    match state {
        "cancelled" => {
            assert_eq!(status_data["terminal"]["kind"], "user_cancelled");
            assert_eq!(status_data["result_available"], false);
            assert_eq!(status_data["progress"]["state"], "stopped");
            assert_eq!(status_data["available_changes"], 0);
            assert!(
                status_data
                    .get("result")
                    .map(|v| v.is_null())
                    .unwrap_or(true),
                "cancelled job must not publish a summary result: {status_data}"
            );
            let refused = &cancel_replies[3];
            assert_eq!(refused["framing_ok"], true, "refusal: {refused}");
            assert_eq!(refused["ok"], false, "refusal: {refused}");
            assert_eq!(refused["error"]["code"], "job_cancelled");
            assert_eq!(refused["error"]["field"], "job_id");
            assert!(
                refused.get("data").is_none(),
                "refused next_page must not carry data: {refused}"
            );
        }
        "completed" => {
            assert_eq!(outcome_kind, "already_terminal");
            assert_eq!(status_data["result_available"], true);
            let summary_result = &status_data["result"]["outcome"]["result"];
            assert_eq!(summary_result["coverage"]["state"], "complete");
        }
        other => panic!("unexpected job state after cancel: {other} ({status_data})"),
    }
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust binary fixture encoders (.xlsx, .parquet, .sqlite)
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
    struct Meta {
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
        let nb = name.as_bytes();
        out.extend_from_slice(&ZIP_LOCAL_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(content);
        metas.push(Meta {
            name: (*name).to_string(),
            size,
            crc,
            offset,
        });
    }
    let cd_start = out.len() as u32;
    for m in &metas {
        out.extend_from_slice(&ZIP_CENTRAL_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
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
        out.extend_from_slice(&m.offset.to_le_bytes());
        out.extend_from_slice(m.name.as_bytes());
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
const WB_ONE_SHEET: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
const RELS_ONE_SHEET: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;

fn build_one_sheet_xlsx(sheet1_xml: &str) -> Vec<u8> {
    build_stored_zip(&[
        ("xl/workbook.xml", WB_ONE_SHEET.as_bytes()),
        ("xl/_rels/workbook.xml.rels", RELS_ONE_SHEET.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1_xml.as_bytes()),
    ])
}

fn build_score_xlsx(id: &str, score: &str) -> Vec<u8> {
    let sheet = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c><c r="B1" t="inlineStr"><is><t>score</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>{id}</t></is></c><c r="B2"><v>{score}</v></c></row></sheetData></worksheet>"#
    );
    build_one_sheet_xlsx(&sheet)
}

type ParquetGroupSpec<'a> = (Option<&'a str>, &'a [(&'a str, i64)]);

fn pq_crc32(bytes: &[u8]) -> i32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    (!crc) as i32
}

struct PqThrift {
    buf: Vec<u8>,
    stack: Vec<i16>,
    last: i16,
}

impl PqThrift {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            stack: Vec::new(),
            last: 0,
        }
    }
    fn begin(&mut self) {
        self.stack.push(self.last);
        self.last = 0;
    }
    fn end(&mut self) {
        self.buf.push(0);
        self.last = self.stack.pop().unwrap_or(0);
    }
    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }
    fn hdr(&mut self, fid: i16, ty: u8) {
        let d = fid - self.last;
        if (1..=15).contains(&d) {
            self.buf.push(((d as u8) << 4) | ty);
        } else {
            self.buf.push(ty);
            let z = ((fid as i32) << 1) ^ ((fid as i32) >> 31);
            self.varint(z as u32 as u64);
        }
        self.last = fid;
    }
    fn list_hdr(&mut self, ety: u8, n: usize) {
        if n < 15 {
            self.buf.push(((n as u8) << 4) | ety);
        } else {
            self.buf.push(0xF0 | ety);
            self.varint(n as u64);
        }
    }
    fn i32f(&mut self, fid: i16, v: i32) {
        self.hdr(fid, 5);
        self.varint(((v << 1) ^ (v >> 31)) as u32 as u64);
    }
    fn i64f(&mut self, fid: i16, v: i64) {
        self.hdr(fid, 6);
        self.varint(((v << 1) ^ (v >> 63)) as u64);
    }
    fn strf(&mut self, fid: i16, s: &str) {
        self.hdr(fid, 8);
        self.varint(s.len() as u64);
        self.buf.extend_from_slice(s.as_bytes());
    }
}

fn pq_page_header(raw_len: usize, crc: i32, num_values: usize) -> Vec<u8> {
    let mut w = PqThrift::new();
    w.begin();
    w.i32f(1, 0); // DATA_PAGE
    w.i32f(2, raw_len as i32);
    w.i32f(3, raw_len as i32);
    w.i32f(4, crc);
    w.hdr(5, 12);
    w.begin();
    w.i32f(1, num_values as i32);
    w.i32f(2, 0); // PLAIN
    w.i32f(3, 3); // RLE
    w.i32f(4, 3);
    w.end();
    w.end();
    w.buf
}

fn encode_uncompressed_parquet(groups: &[ParquetGroupSpec<'_>]) -> Vec<u8> {
    let mut out = Vec::from(*b"PAR1");
    let mut rg_meta = Vec::new();
    let mut total_rows = 0i64;
    for (_, rows) in groups {
        let n = rows.len() as i64;
        total_rows += n;
        let mut id_raw = Vec::new();
        let mut val_raw = Vec::new();
        for (id, val) in *rows {
            id_raw.extend_from_slice(&(id.len() as u32).to_le_bytes());
            id_raw.extend_from_slice(id.as_bytes());
            val_raw.extend_from_slice(&val.to_le_bytes());
        }
        let mut chunk_infos = Vec::new();
        let mut group_bytes = 0i64;
        for (name, pty, raw) in [("id", 6i32, id_raw), ("val", 2i32, val_raw)] {
            let ph = pq_page_header(raw.len(), pq_crc32(&raw), rows.len());
            let off = out.len() as i64;
            let sz = (ph.len() + raw.len()) as i64;
            group_bytes += sz;
            out.extend_from_slice(&ph);
            out.extend_from_slice(&raw);
            chunk_infos.push((name, pty, sz, off));
        }
        rg_meta.push((chunk_infos, group_bytes, n));
    }
    let mut fw = PqThrift::new();
    fw.begin();
    fw.i32f(1, 1);
    fw.hdr(2, 9);
    fw.list_hdr(12, 3);
    fw.begin();
    fw.strf(4, "schema");
    fw.i32f(5, 2);
    fw.end();
    fw.begin();
    fw.i32f(1, 6);
    fw.i32f(3, 0);
    fw.strf(4, "id");
    fw.i32f(6, 0);
    fw.end(); // BYTE_ARRAY REQUIRED UTF8
    fw.begin();
    fw.i32f(1, 2);
    fw.i32f(3, 0);
    fw.strf(4, "val");
    fw.end(); // INT64 REQUIRED
    fw.i64f(3, total_rows);
    fw.hdr(4, 9);
    fw.list_hdr(12, rg_meta.len());
    for (chunks, gbytes, nrows) in &rg_meta {
        fw.begin();
        fw.hdr(1, 9);
        fw.list_hdr(12, chunks.len());
        for (name, pty, sz, off) in chunks {
            fw.begin();
            fw.i64f(2, *off);
            fw.hdr(3, 12);
            fw.begin();
            fw.i32f(1, *pty);
            fw.hdr(2, 9);
            fw.list_hdr(5, 1);
            fw.varint(0); // ENC_PLAIN = 0
            fw.hdr(3, 9);
            fw.list_hdr(8, 1);
            fw.varint(name.len() as u64);
            fw.buf.extend_from_slice(name.as_bytes());
            fw.i32f(4, 0); // UNCOMPRESSED
            fw.i64f(5, *nrows);
            fw.i64f(6, *sz);
            fw.i64f(7, *sz);
            fw.i64f(9, *off);
            fw.end();
            fw.end();
        }
        fw.i64f(2, *gbytes);
        fw.i64f(3, *nrows);
        fw.end();
    }
    let parts: Vec<Option<&str>> = groups.iter().map(|(p, _)| *p).collect();
    if parts.iter().any(Option::is_some) {
        let pjson = serde_json::to_string(&parts).expect("serialize partitions");
        fw.hdr(5, 9);
        fw.list_hdr(12, 1);
        fw.begin();
        fw.strf(1, "diffspan.partition_paths");
        fw.strf(2, &pjson);
        fw.end();
    }
    fw.end();
    let flen = fw.buf.len() as u32;
    out.extend_from_slice(&fw.buf);
    out.extend_from_slice(&flen.to_le_bytes());
    out.extend_from_slice(b"PAR1");
    out
}

fn sqlite_varint_width(mut v: u64) -> usize {
    let mut w = 1;
    while v >= 0x80 && w < 9 {
        v >>= 7;
        w += 1;
    }
    w
}

fn sqlite_write_varint(out: &mut Vec<u8>, mut v: u64) {
    if v < 0x80 {
        out.push(v as u8);
        return;
    }
    let mut groups = [0u8; 9];
    let mut n = 0;
    while v != 0 {
        groups[n] = (v & 0x7f) as u8;
        v >>= 7;
        n += 1;
    }
    for i in (0..n).rev() {
        out.push(if i == 0 { groups[i] } else { groups[i] | 0x80 });
    }
}

fn sqlite_text_serial(s: &str) -> u64 {
    (13 + 2 * s.len()) as u64
}

fn sqlite_encode_typed_record(fields: &[(u64, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (serial, _) in fields {
        sqlite_write_varint(&mut body, *serial);
    }
    let mut width = 1usize;
    let mut hdr_size = body.len() + width;
    while sqlite_varint_width(hdr_size as u64) > width {
        width += 1;
        hdr_size = body.len() + width;
    }
    let mut out = Vec::new();
    sqlite_write_varint(&mut out, hdr_size as u64);
    out.extend_from_slice(&body);
    for (_, bytes) in fields {
        out.extend_from_slice(bytes);
    }
    out
}

fn sqlite_int_field(n: i64) -> (u64, Vec<u8>) {
    match n {
        0 => (8, Vec::new()),
        1 => (9, Vec::new()),
        2..=127 => (1, vec![n as u8]),
        _ => (2, (n as i16).to_be_bytes().to_vec()),
    }
}

fn sqlite_table_leaf_cell(rowid: i64, payload: &[u8]) -> Vec<u8> {
    let mut cell = Vec::new();
    sqlite_write_varint(&mut cell, payload.len() as u64);
    sqlite_write_varint(&mut cell, rowid as u64);
    cell.extend_from_slice(payload);
    cell
}

fn build_sqlite_snapshot(
    page_size: u16,
    table_name: &str,
    columns: &[&str],
    pk_columns: &[&str],
    rows: &[Vec<&str>],
) -> Vec<u8> {
    let ps = page_size as usize;
    let defs = columns
        .iter()
        .map(|c| format!("\"{c}\" TEXT"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut sql = format!("CREATE TABLE \"{table_name}\" ({defs}");
    if !pk_columns.is_empty() {
        let list = pk_columns
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        sql.push_str(&format!(", PRIMARY KEY ({list})"));
    }
    sql.push(')');

    let null_bytes: &[u8] = &[];
    let table_name_field = (sqlite_text_serial(table_name), table_name.as_bytes());
    let table_root = sqlite_int_field(2);
    let schema_table_fields = [
        (sqlite_text_serial("table"), "table".as_bytes()),
        table_name_field,
        table_name_field,
        (table_root.0, table_root.1.as_slice()),
        (sqlite_text_serial(&sql), sql.as_bytes()),
    ];
    let schema_table_rec = sqlite_encode_typed_record(&schema_table_fields);
    let mut schema_cells = vec![sqlite_table_leaf_cell(1, &schema_table_rec)];

    if !pk_columns.is_empty() {
        let idx_name = format!("sqlite_autoindex_{table_name}_1");
        let index_root = sqlite_int_field(3);
        let schema_index_fields = [
            (sqlite_text_serial("index"), "index".as_bytes()),
            (sqlite_text_serial(&idx_name), idx_name.as_bytes()),
            table_name_field,
            (index_root.0, index_root.1.as_slice()),
            (0u64, null_bytes),
        ];
        let schema_index_rec = sqlite_encode_typed_record(&schema_index_fields);
        schema_cells.push(sqlite_table_leaf_cell(2, &schema_index_rec));
    }

    let mut data_cells = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let fields: Vec<(u64, &[u8])> = row
            .iter()
            .map(|v| (sqlite_text_serial(v), v.as_bytes()))
            .collect();
        let payload = sqlite_encode_typed_record(&fields);
        data_cells.push(sqlite_table_leaf_cell((i + 1) as i64, &payload));
    }

    let mut index_cells = Vec::new();
    let page_count = if pk_columns.is_empty() {
        2u32
    } else {
        let pk_indices: Vec<usize> = pk_columns
            .iter()
            .map(|pk| {
                columns
                    .iter()
                    .position(|c| *c == *pk)
                    .unwrap_or_else(|| panic!("primary key column `{pk}` not in columns"))
            })
            .collect();
        let mut entries: Vec<(Vec<&str>, i64, Vec<u8>)> = Vec::new();
        for (idx, row) in rows.iter().enumerate() {
            let rowid = (idx + 1) as i64;
            let pk_values: Vec<&str> = pk_indices.iter().map(|&i| row[i]).collect();
            let rowid_field = sqlite_int_field(rowid);
            let mut fields: Vec<(u64, &[u8])> = pk_values
                .iter()
                .map(|v| (sqlite_text_serial(v), v.as_bytes()))
                .collect();
            fields.push((rowid_field.0, rowid_field.1.as_slice()));
            let payload = sqlite_encode_typed_record(&fields);
            let mut cell = Vec::new();
            sqlite_write_varint(&mut cell, payload.len() as u64);
            cell.extend_from_slice(&payload);
            entries.push((pk_values, rowid, cell));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        index_cells.extend(entries.into_iter().map(|(_, _, cell)| cell));
        3u32
    };

    let make_leaf = |page_type: u8, btree_off: usize, cells: &[Vec<u8>]| -> Vec<u8> {
        let mut page = vec![0u8; ps];
        page[btree_off] = page_type;
        page[btree_off + 3..btree_off + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
        let mut off = ps;
        for (i, cell) in cells.iter().enumerate() {
            off = off
                .checked_sub(cell.len())
                .expect("sqlite leaf page overflow");
            assert!(
                off >= btree_off + 8 + 2 * cells.len(),
                "sqlite leaf cells overlap header or pointer array"
            );
            let po = btree_off + 8 + 2 * i;
            page[po..po + 2].copy_from_slice(&(off as u16).to_be_bytes());
            page[off..off + cell.len()].copy_from_slice(cell);
        }
        page[btree_off + 5..btree_off + 7].copy_from_slice(&(off as u16).to_be_bytes());
        page
    };

    let mut hdr = vec![0u8; 100];
    hdr[0..16].copy_from_slice(b"SQLite format 3\0");
    hdr[16..18].copy_from_slice(&page_size.to_be_bytes());
    hdr[18] = 1;
    hdr[19] = 1;
    hdr[21] = 64;
    hdr[22] = 32;
    hdr[23] = 32;
    hdr[24..28].copy_from_slice(&1u32.to_be_bytes());
    hdr[28..32].copy_from_slice(&page_count.to_be_bytes());
    hdr[40..44].copy_from_slice(&1u32.to_be_bytes());
    hdr[44..48].copy_from_slice(&4u32.to_be_bytes());
    hdr[56..60].copy_from_slice(&1u32.to_be_bytes());
    hdr[92..96].copy_from_slice(&1u32.to_be_bytes());

    let mut out = make_leaf(0x0D, 100, &schema_cells);
    out[..100].copy_from_slice(&hdr);
    out.extend_from_slice(&make_leaf(0x0D, 0, &data_cells));
    if !pk_columns.is_empty() {
        out.extend_from_slice(&make_leaf(0x0A, 0, &index_cells));
    }
    out
}

// ===========================================================================
// Group 1: JSON + JSONL wire tests
// ===========================================================================

#[test]
fn cli_matches_sdk_for_json_and_jsonl() {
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
        serde_json::to_value(diff_sdk::capabilities()).expect("serialize capabilities")
    );
    let formats = caps["formats"].as_array().expect("formats");
    for (fmt, adapter) in [("json", "json-tree/1"), ("jsonl", "jsonl-records/1")] {
        let entry = formats
            .iter()
            .find(|item| item["id"] == fmt)
            .unwrap_or_else(|| panic!("missing format `{fmt}`"));
        assert_eq!(entry["available"], true);
        assert!(entry["adapters"]
            .as_array()
            .expect("adapters")
            .iter()
            .any(|a| a == adapter));
    }

    let json_req = utf8_request(
        "parity-json",
        Some("json"),
        "doc.json",
        json!({}),
        r#"{"k":"v","n":1}"#,
        r#"{"n":"1","k":"v"}"#,
    );
    let jsonl_req = utf8_request(
        "parity-jsonl",
        Some("jsonl"),
        "stream.jsonl",
        json!({}),
        "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":10}\n",
        "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":99}\n",
    );
    for (label, req) in [("json", json_req), ("jsonl", jsonl_req)] {
        let cli = run_compare_cli(&req);
        assert_eq!(cli, sdk_compare_value(&req), "CLI/SDK parity for {label}");
        let res = pair_result(&cli, label);
        assert_eq!(res["semantic"]["verdict"], "different");
        assert_eq!(res["semantic"]["basis"], "structured");
    }

    let bad_req = utf8_request(
        "parity-bad-fmt",
        Some("yaml"),
        "doc.yaml",
        json!({}),
        "a: 1\n",
        "a: 2\n",
    );
    let bad_resp = run_compare_cli(&bad_req);
    assert_eq!(bad_resp["status"], "failed");
    assert_eq!(bad_resp["outcome"]["kind"], "error");
    assert_eq!(bad_resp["outcome"]["error"]["code"], "unsupported_format");
}

#[test]
fn json_pointer_and_order_semantics_survive_transport() {
    let eq_req = utf8_request(
        "json-order-eq",
        Some("json"),
        "order.json",
        json!({}),
        r#"{"a":1,"b":2}"#,
        r#"{"b":2,"a":1}"#,
    );
    let eq_resp = run_compare_cli(&eq_req);
    let eq_res = pair_result(&eq_resp, "json-order-eq");
    assert_eq!(eq_res["adapter_version"], "json-tree/1");
    assert_eq!(eq_res["bytes"]["verdict"], "different");
    assert_eq!(eq_res["semantic"]["verdict"], "equivalent");
    assert_eq!(eq_res["semantic"]["basis"], "structured");

    let left = r#"{"obj":{"a/b~c":1},"keep":"x"}"#;
    let right = r#"{"keep":"x","obj":{"a/b~c":"1"}}"#;
    let diff_req = utf8_request(
        "json-escaped-diff",
        Some("json"),
        "escaped.json",
        json!({}),
        left,
        right,
    );
    let diff_resp = run_compare_cli(&diff_req);
    let diff_res = pair_result(&diff_resp, "json-escaped-diff");
    assert_eq!(diff_res["semantic"]["verdict"], "different");
    let ch = &diff_res["changes"][0];
    assert_eq!(ch["pointer"], "/obj/a~1b~0c");
    assert_eq!(ch["left_type"], "number");
    assert_eq!(ch["right_type"], "string");
    let ls = ch["left"]["span"]["start"].as_u64().expect("lstart") as usize;
    let le = ch["left"]["span"]["end"].as_u64().expect("lend") as usize;
    let rs = ch["right"]["span"]["start"].as_u64().expect("rstart") as usize;
    let re = ch["right"]["span"]["end"].as_u64().expect("rend") as usize;
    assert_eq!(&left[ls..le], "1");
    assert_eq!(&right[rs..re], "\"1\"");
}

#[test]
fn jsonl_record_locations_and_gaps_survive_transport() {
    let eq_req = utf8_request(
        "jsonl-eq",
        Some("jsonl"),
        "eq.jsonl",
        json!({}),
        "{\"id\":\"1\",\"a\":1,\"b\":2}\n",
        "{\"b\":2,\"a\":1,\"id\":\"1\"}",
    );
    let eq_res = pair_result(&run_compare_cli(&eq_req), "jsonl-eq");
    assert_eq!(eq_res["adapter_version"], "jsonl-records/1");
    assert_eq!(eq_res["bytes"]["verdict"], "different");
    assert_eq!(eq_res["semantic"]["verdict"], "equivalent");
    assert_eq!(eq_res["semantic"]["basis"], "structured");

    let left = "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":10}\n";
    let right = "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":99}\n";
    let diff_req = utf8_request(
        "jsonl-diff",
        Some("jsonl"),
        "diff.jsonl",
        json!({}),
        left,
        right,
    );
    let diff_res = pair_result(&run_compare_cli(&diff_req), "jsonl-diff");
    assert_eq!(diff_res["adapter_version"], "jsonl-records/1");
    assert_eq!(diff_res["semantic"]["verdict"], "different");
    let ch = &diff_res["changes"][0];
    assert_eq!(ch["pointer"], "record/2");
    assert_eq!(ch["row_key"], "2");
    assert_eq!(ch["left"]["line"], 2);
    assert_eq!(ch["right"]["line"], 2);
    let ls = ch["left"]["span"]["start"].as_u64().expect("lstart") as usize;
    let le = ch["left"]["span"]["end"].as_u64().expect("lend") as usize;
    let rs = ch["right"]["span"]["start"].as_u64().expect("rstart") as usize;
    let re = ch["right"]["span"]["end"].as_u64().expect("rend") as usize;
    assert_eq!(&left[ls..le], "{\"id\":\"2\",\"v\":10}");
    assert_eq!(&right[rs..re], "{\"id\":\"2\",\"v\":99}");

    let bad_req = utf8_request(
        "jsonl-corrupt",
        Some("jsonl"),
        "bad.jsonl",
        json!({}),
        "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",broken\n{\"id\":\"3\",\"v\":3}\n",
        "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":2}\n{\"id\":\"3\",\"v\":3}\n",
    );
    let bad_resp = run_compare_cli(&bad_req);
    assert_wire_fail_closed(&bad_resp, "decode_error", "jsonl corrupt line");
}

#[test]
fn json_jsonl_paging_reassembles_all_changes() {
    let req = utf8_request(
        "jsonl-paging",
        Some("jsonl"),
        "paged.jsonl",
        json!({}),
        "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":2}\n{\"id\":\"3\",\"v\":3}\n",
        "{\"id\":\"1\",\"v\":10}\n{\"id\":\"2\",\"v\":20}\n{\"id\":\"3\",\"v\":30}\n",
    );
    verify_paging_session(&req, "jsonl-records/1");
}

#[test]
fn json_jsonl_limit_or_cancel_keeps_coverage_gap() {
    let left = "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":2}\n";
    let right = "{\"id\":\"1\",\"v\":1}\n{\"id\":\"2\",\"v\":9}\n";
    let limited = utf8_request(
        "jsonl-limit",
        Some("jsonl"),
        "limit.jsonl",
        json!({}),
        left,
        right,
    );
    let normal = utf8_request(
        "jsonl-cancel",
        Some("jsonl"),
        "cancel.jsonl",
        json!({}),
        left,
        right,
    );
    verify_zero_budget_and_cancel_session(limited, normal);
}

// ---------------------------------------------------------------------------
// Group 2: XLSX + CSV shared numeric tolerance / column rules wire tests
// ---------------------------------------------------------------------------

#[test]
fn cli_matches_sdk_for_xlsx_and_csv_rules() {
    let caps = parse_single_json(&run_cli(&["capabilities"], b""));
    let formats = caps["formats"].as_array().expect("formats");
    let xlsx = formats
        .iter()
        .find(|f| f["id"] == "xlsx")
        .expect("xlsx format");
    assert_eq!(xlsx["available"], true);
    assert!(xlsx["adapters"]
        .as_array()
        .expect("adapters")
        .iter()
        .any(|a| a == "xlsx-workbook/1"));
    assert!(xlsx["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .any(|r| r == "csv"));

    let rules = decimal_csv_rules("id", "score", "0.05");
    let wb_l = build_score_xlsx("1", "10.00");
    let wb_r = build_score_xlsx("1", "10.06");
    let xlsx_req = hex_request(
        "parity-xlsx-rules",
        Some("xlsx"),
        "scores.xlsx",
        rules.clone(),
        &wb_l,
        &wb_r,
    );
    let csv_req = utf8_request(
        "parity-csv-rules",
        Some("csv"),
        "scores.csv",
        rules,
        "id,score\n1,10.00\n",
        "id,score\n1,10.06\n",
    );
    for (label, req) in [("xlsx", xlsx_req), ("csv", csv_req)] {
        let cli = run_compare_cli(&req);
        assert_eq!(cli, sdk_compare_value(&req), "CLI/SDK parity for {label}");
        let res = pair_result(&cli, label);
        assert_eq!(res["semantic"]["verdict"], "different");
        assert_eq!(res["semantic"]["basis"], "csv_cells");
    }
}

#[test]
fn xlsx_tolerance_and_formula_evidence_survive_transport() {
    // 1. Standalone XLSX cell diff at Sheet1!B3.
    let s_l = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><v>1</v></c></row><row r="3"><c r="B3"><v>42</v></c></row></sheetData></worksheet>"#
    );
    let s_r = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><v>1</v></c></row><row r="3"><c r="B3"><v>43</v></c></row></sheetData></worksheet>"#
    );
    let cell_req = hex_request(
        "xlsx-cell",
        Some("xlsx"),
        "cell.xlsx",
        json!({}),
        &build_one_sheet_xlsx(&s_l),
        &build_one_sheet_xlsx(&s_r),
    );
    let cell_res = pair_result(&run_compare_cli(&cell_req), "xlsx-cell");
    assert_eq!(cell_res["adapter_version"], "xlsx-workbook/1");
    assert_eq!(cell_res["semantic"]["basis"], "structured");
    assert_eq!(cell_res["semantic"]["verdict"], "different");
    assert_eq!(cell_res["changes"][0]["pointer"], "Sheet1!B3");
    assert_eq!(cell_res["changes"][0]["column"], "B3");
    assert_eq!(cell_res["changes"][0]["left_value"], "42");
    assert_eq!(cell_res["changes"][0]["right_value"], "43");

    // 2. Formula-only change with identical cached value -> Minor.
    let f_l = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><f>SUM(B1:B2)</f><v>42</v></c></row></sheetData></worksheet>"#
    );
    let f_r = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><f>SUM(B1:B3)</f><v>42</v></c></row></sheetData></worksheet>"#
    );
    let f_req = hex_request(
        "xlsx-formula-only",
        Some("xlsx"),
        "formula.xlsx",
        json!({}),
        &build_one_sheet_xlsx(&f_l),
        &build_one_sheet_xlsx(&f_r),
    );
    let f_res = pair_result(&run_compare_cli(&f_req), "xlsx-formula-only");
    assert_eq!(f_res["changes"][0]["importance"], "minor");

    // 3. XLSX + rules.csv tolerance pass vs fail.
    let rules = decimal_csv_rules("id", "score", "0.05");
    let pass_req = hex_request(
        "xlsx-tol-pass",
        Some("xlsx"),
        "tol.xlsx",
        rules.clone(),
        &build_score_xlsx("1", "10.00"),
        &build_score_xlsx("1", "10.04"),
    );
    let pass_res = pair_result(&run_compare_cli(&pass_req), "xlsx-tol-pass");
    assert_eq!(pass_res["bytes"]["verdict"], "different");
    assert_eq!(pass_res["semantic"]["verdict"], "equivalent");
    assert_eq!(pass_res["semantic"]["basis"], "csv_cells");

    let fail_req = hex_request(
        "xlsx-tol-fail",
        Some("xlsx"),
        "tol.xlsx",
        rules,
        &build_score_xlsx("1", "10.00"),
        &build_score_xlsx("1", "10.06"),
    );
    let fail_res = pair_result(&run_compare_cli(&fail_req), "xlsx-tol-fail");
    assert_eq!(fail_res["semantic"]["verdict"], "different");
    assert_eq!(fail_res["semantic"]["basis"], "csv_cells");
    let ch = &fail_res["changes"][0];
    assert_eq!(ch["importance"], "major");
    assert_eq!(ch["row_key"], "1");
    assert_eq!(ch["column"], "score");
    assert_eq!(ch["pointer"], "score[1]");
}

#[test]
fn csv_shared_tolerance_and_cell_locations_survive_transport() {
    let rules = decimal_csv_rules("id", "score", "0.05");

    let pass_req = utf8_request(
        "csv-tol-pass",
        Some("csv"),
        "scores.csv",
        rules.clone(),
        "id,score\n1,10.00\n2,3.00\n",
        "id,score\n2,3.00\n1,10.05\n",
    );
    let pass_res = pair_result(&run_compare_cli(&pass_req), "csv-tol-pass");
    assert_eq!(pass_res["adapter_version"], "csv-table/1");
    assert_eq!(pass_res["bytes"]["verdict"], "different");
    assert_eq!(pass_res["semantic"]["verdict"], "equivalent");
    assert_eq!(pass_res["semantic"]["basis"], "csv_cells");
    let ch = &pass_res["changes"][0];
    assert_eq!(ch["importance"], "minor");
    assert_eq!(ch["row_key"], "1");
    assert_eq!(ch["column"], "score");
    assert_eq!(ch["left_record"], 1);
    assert_eq!(ch["right_record"], 2);

    let fail_req = utf8_request(
        "csv-tol-fail",
        Some("csv"),
        "scores.csv",
        rules.clone(),
        "id,score\n1,10.00\n",
        "id,score\n1,10.06\n",
    );
    let fail_res = pair_result(&run_compare_cli(&fail_req), "csv-tol-fail");
    assert_eq!(fail_res["semantic"]["verdict"], "different");
    assert_eq!(fail_res["changes"][0]["importance"], "major");
    assert_eq!(fail_res["changes"][0]["left_value"], "10.00");
    assert_eq!(fail_res["changes"][0]["right_value"], "10.06");

    let dup_req = utf8_request(
        "csv-dup",
        Some("csv"),
        "dup.csv",
        rules,
        "id,score\n1,10.00\n1,10.02\n",
        "id,score\n1,10.00\n",
    );
    let dup_resp = run_compare_cli(&dup_req);
    assert_eq!(dup_resp["status"], "failed");
    assert_eq!(dup_resp["outcome"]["result"]["state"], "failed");
    assert_eq!(
        dup_resp["outcome"]["result"]["errors"][0]["code"],
        "ambiguous_key"
    );
}

#[test]
fn xlsx_csv_paging_reassembles_all_changes() {
    let s_l = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><v>1</v></c><c r="B1"><v>2</v></c><c r="C1"><v>3</v></c></row></sheetData></worksheet>"#
    );
    let s_r = format!(
        r#"<worksheet {WB_NS}><sheetData><row r="1"><c r="A1"><v>10</v></c><c r="B1"><v>20</v></c><c r="C1"><v>30</v></c></row></sheetData></worksheet>"#
    );
    let req = hex_request(
        "xlsx-paging",
        Some("xlsx"),
        "paged.xlsx",
        json!({}),
        &build_one_sheet_xlsx(&s_l),
        &build_one_sheet_xlsx(&s_r),
    );
    verify_paging_session(&req, "xlsx-workbook/1");
}

#[test]
fn xlsx_csv_limit_or_cancel_keeps_coverage_gap() {
    let wb_l = build_score_xlsx("1", "10.00");
    let wb_r = build_score_xlsx("1", "10.06");
    let limited = hex_request(
        "xlsx-limit",
        Some("xlsx"),
        "limit.xlsx",
        json!({}),
        &wb_l,
        &wb_r,
    );
    let normal = hex_request(
        "xlsx-cancel",
        Some("xlsx"),
        "cancel.xlsx",
        json!({}),
        &wb_l,
        &wb_r,
    );
    verify_zero_budget_and_cancel_session(limited, normal);
}

// ---------------------------------------------------------------------------
// Group 3: Parquet + SQLite wire tests
// ---------------------------------------------------------------------------

#[test]
fn cli_matches_sdk_for_parquet_and_sqlite() {
    let caps = parse_single_json(&run_cli(&["capabilities"], b""));
    let formats = caps["formats"].as_array().expect("formats");
    for (fmt, adapter) in [
        ("parquet", "parquet-scan/1"),
        ("sqlite", "sqlite-snapshot/1"),
    ] {
        let entry = formats
            .iter()
            .find(|item| item["id"] == fmt)
            .unwrap_or_else(|| panic!("missing format `{fmt}`"));
        assert_eq!(entry["available"], true);
        assert!(entry["adapters"]
            .as_array()
            .expect("adapters")
            .iter()
            .any(|a| a == adapter));
    }

    let pq_l = encode_uncompressed_parquet(&[(Some("p1"), &[("a", 1)])]);
    let pq_r = encode_uncompressed_parquet(&[(Some("p1"), &[("a", 9)])]);
    let pq_req = hex_request(
        "parity-parquet",
        Some("parquet"),
        "data.parquet",
        json!({}),
        &pq_l,
        &pq_r,
    );

    let db_l = build_sqlite_snapshot(4096, "users", &["id", "score"], &["id"], &[vec!["1", "10"]]);
    let db_r = build_sqlite_snapshot(4096, "users", &["id", "score"], &["id"], &[vec!["1", "99"]]);
    let db_req = hex_request(
        "parity-sqlite",
        Some("sqlite"),
        "snap.sqlite",
        json!({}),
        &db_l,
        &db_r,
    );

    for (label, req) in [("parquet", pq_req), ("sqlite", db_req)] {
        let cli = run_compare_cli(&req);
        assert_eq!(cli, sdk_compare_value(&req), "CLI/SDK parity for {label}");
        let res = pair_result(&cli, label);
        assert_eq!(res["semantic"]["verdict"], "different");
        assert_eq!(res["semantic"]["basis"], "structured");
    }
}

#[test]
fn parquet_partition_and_row_diffs_survive_transport() {
    let eq_l = encode_uncompressed_parquet(&[(Some("p1"), &[("a", 1)]), (Some("p2"), &[("b", 2)])]);
    let eq_r = encode_uncompressed_parquet(&[(Some("p2"), &[("b", 2)]), (Some("p1"), &[("a", 1)])]);
    let eq_res = pair_result(
        &run_compare_cli(&hex_request(
            "pq-eq",
            Some("parquet"),
            "eq.parquet",
            json!({}),
            &eq_l,
            &eq_r,
        )),
        "pq-eq",
    );
    assert_eq!(eq_res["adapter_version"], "parquet-scan/1");
    assert_eq!(eq_res["bytes"]["verdict"], "different");
    assert_eq!(eq_res["semantic"]["verdict"], "equivalent");

    let diff_l = encode_uncompressed_parquet(&[(Some("p1"), &[("a", 1)])]);
    let diff_r = encode_uncompressed_parquet(&[(Some("p1"), &[("a", 9)])]);
    let diff_res = pair_result(
        &run_compare_cli(&hex_request(
            "pq-diff",
            Some("parquet"),
            "diff.parquet",
            json!({}),
            &diff_l,
            &diff_r,
        )),
        "pq-diff",
    );
    assert_eq!(diff_res["semantic"]["verdict"], "different");
    let changes = diff_res["changes"].as_array().expect("changes");
    assert!(!changes.is_empty());
    assert!(changes[0]["pointer"].is_string());
    assert!(changes[0]["row_key"].is_string());

    let bad_resp = run_compare_cli(&hex_request(
        "pq-corrupt",
        Some("parquet"),
        "bad.parquet",
        json!({}),
        b"NOPE_NOT_PAR1",
        &diff_l,
    ));
    assert_wire_fail_closed(&bad_resp, "decode_error", "corrupt parquet");
}

#[test]
fn sqlite_table_key_and_row_diffs_survive_transport() {
    let eq_l = build_sqlite_snapshot(
        4096,
        "users",
        &["id", "name", "score"],
        &["id"],
        &[vec!["1", "alice", "10"], vec!["2", "bob", "7"]],
    );
    let eq_r = build_sqlite_snapshot(
        4096,
        "users",
        &["id", "name", "score"],
        &["id"],
        &[vec!["2", "bob", "7"], vec!["1", "alice", "10"]],
    );
    let eq_res = pair_result(
        &run_compare_cli(&hex_request(
            "db-eq",
            Some("sqlite"),
            "eq.sqlite",
            json!({}),
            &eq_l,
            &eq_r,
        )),
        "db-eq",
    );
    assert_eq!(eq_res["adapter_version"], "sqlite-snapshot/1");
    assert_eq!(eq_res["bytes"]["verdict"], "different");
    assert_eq!(eq_res["semantic"]["verdict"], "equivalent");

    let diff_r = build_sqlite_snapshot(
        4096,
        "users",
        &["id", "name", "score"],
        &["id"],
        &[vec!["1", "alice", "99"], vec!["2", "bob", "7"]],
    );
    let diff_res = pair_result(
        &run_compare_cli(&hex_request(
            "db-diff",
            Some("sqlite"),
            "diff.sqlite",
            json!({}),
            &eq_l,
            &diff_r,
        )),
        "db-diff",
    );
    assert_eq!(diff_res["semantic"]["verdict"], "different");
    let ch = &diff_res["changes"][0];
    assert_eq!(ch["pointer"], "row/0");
    assert!(ch["left_value"]
        .as_str()
        .is_some_and(|line| line.contains("score")));

    let trunc_resp = run_compare_cli(&hex_request(
        "db-trunc",
        Some("sqlite"),
        "trunc.sqlite",
        json!({}),
        &eq_l[..eq_l.len() / 2],
        &eq_l,
    ));
    assert_wire_fail_closed(&trunc_resp, "decode_error", "truncated sqlite");
}

#[test]
fn parquet_sqlite_paging_reassembles_all_changes() {
    let pq_l = encode_uncompressed_parquet(&[(Some("p1"), &[("a", 1), ("b", 2), ("c", 3)])]);
    let pq_r = encode_uncompressed_parquet(&[(Some("p1"), &[("a", 10), ("b", 20), ("c", 30)])]);
    let req = hex_request(
        "pq-paging",
        Some("parquet"),
        "paged.parquet",
        json!({}),
        &pq_l,
        &pq_r,
    );
    verify_paging_session(&req, "parquet-scan/1");
}

#[test]
fn parquet_sqlite_limit_or_cancel_keeps_coverage_gap() {
    let db_l = build_sqlite_snapshot(4096, "users", &["id", "score"], &["id"], &[vec!["1", "10"]]);
    let db_r = build_sqlite_snapshot(4096, "users", &["id", "score"], &["id"], &[vec!["1", "99"]]);
    let limited = hex_request(
        "db-limit",
        Some("sqlite"),
        "limit.sqlite",
        json!({}),
        &db_l,
        &db_r,
    );
    let normal = hex_request(
        "db-cancel",
        Some("sqlite"),
        "cancel.sqlite",
        json!({}),
        &db_l,
        &db_r,
    );
    verify_zero_budget_and_cancel_session(limited, normal);
}
