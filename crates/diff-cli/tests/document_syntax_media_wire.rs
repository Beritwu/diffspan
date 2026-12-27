//! Wire and `diff-sdk/2` session integration tests for `diff-cli` covering
//! the `"document"`, `"archive"`, `"syntax"`, and `"media"` semantic formats.
//!
//! Every test spawns the real compiled `diff-cli` binary via
//! `CARGO_BIN_EXE_diff-cli` (and cross-checks against `diff_sdk::compare` /
//! `diff_sdk::capabilities` where parity is required). A zero process exit code
//! is never treated as protocol success on its own: every test inspects the
//! serialized verdicts, adapter versions, coverage, typed changes, and spans.

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Process and protocol helpers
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
    serde_json::from_str::<Value>(trimmed)
        .unwrap_or_else(|err| panic!("stdout must parse as JSON: {err}; text={text:?}"))
}

fn assert_single_document_protocol(output: &Output) -> Value {
    let text = stdout_text(output);
    assert!(
        text.ends_with("}\n") && !text.ends_with("}\n\n"),
        "stdout must be exactly one JSON line plus newline: {text:?}"
    );
    parse_single_json(output)
}

fn jsonl_replies(output: &Output) -> Vec<Value> {
    let text = stdout_text(output);
    let mut replies = Vec::new();
    for line in text.lines() {
        assert!(
            !line.trim().is_empty(),
            "session stdout must not contain blank lines: {text:?}"
        );
        let value: Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("session reply must parse: {err}; line={line:?}"));
        replies.push(value);
    }
    replies
}

// ---------------------------------------------------------------------------
// Temp directory helper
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
        let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "diff-cli-dsm-{}-{}-{label}-{nonce}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, name: &str, content: &[u8]) {
        std::fs::write(self.path.join(name), content).expect("write temp fixture");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Deterministic pure-Rust fixture builders
// ---------------------------------------------------------------------------

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

fn raw_deflate_stored_block(bytes: &[u8]) -> Vec<u8> {
    assert!(bytes.len() <= usize::from(u16::MAX));
    let len = bytes.len() as u16;
    let nlen = !len;
    let mut out = Vec::with_capacity(5 + bytes.len());
    out.push(0x01);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&nlen.to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

fn build_zip(members: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut local = Vec::new();
    let mut central = Vec::new();
    for (name, content, compressed) in members {
        let name_bytes = name.as_bytes();
        let crc = crc32(content);
        let (method, payload): (u16, Vec<u8>) = if *compressed {
            (8, raw_deflate_stored_block(content))
        } else {
            (0, content.to_vec())
        };
        let offset = local.len() as u32;
        local.extend_from_slice(b"PK\x03\x04");
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&method.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        local.extend_from_slice(&(content.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name_bytes);
        local.extend_from_slice(&payload);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(content.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let mut zip = local;
    let cd_offset = zip.len() as u32;
    zip.extend_from_slice(&central);
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&(members.len() as u16).to_le_bytes());
    zip.extend_from_slice(&(members.len() as u16).to_le_bytes());
    zip.extend_from_slice(&(central.len() as u32).to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

fn docx_three_parts(
    doc_text: &str,
    header_text: &str,
    footer_text: &str,
    compressed: bool,
) -> Vec<u8> {
    let doc = format!(
        "<w:document><w:body><w:p><w:r><w:t>{doc_text}</w:t></w:r></w:p></w:body></w:document>"
    );
    let hdr = format!("<w:hdr><w:p><w:r><w:t>{header_text}</w:t></w:r></w:p></w:hdr>");
    let ftr = format!("<w:ftr><w:p><w:r><w:t>{footer_text}</w:t></w:r></w:p></w:ftr>");
    build_zip(&[
        ("word/document.xml", doc.as_bytes(), compressed),
        ("word/header1.xml", hdr.as_bytes(), compressed),
        ("word/footer1.xml", ftr.as_bytes(), compressed),
    ])
}

/// Builds a spec-valid PDF 1.5 document with one uncompressed content stream
/// per page.
fn simple_pdf(pages: &[&[u8]]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets: Vec<(u32, usize)> = Vec::new();
    let write_obj = |pdf: &mut Vec<u8>, offsets: &mut Vec<(u32, usize)>, id: u32, body: &[u8]| {
        offsets.push((id, pdf.len()));
        pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    };

    write_obj(
        &mut pdf,
        &mut offsets,
        1,
        b"<< /Type /Catalog /Pages 2 0 R >>",
    );
    let kids = (0..pages.len())
        .map(|i| format!("{} 0 R", 3 + 2 * i))
        .collect::<Vec<_>>()
        .join(" ");
    write_obj(
        &mut pdf,
        &mut offsets,
        2,
        format!(
            "<< /Type /Pages /Kids [{kids}] /Count {} /MediaBox [0 0 612 792] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >> >> >> >>",
            pages.len()
        )
        .as_bytes(),
    );
    for (i, page) in pages.iter().enumerate() {
        let page_id = (3 + 2 * i) as u32;
        let stream_id = (4 + 2 * i) as u32;
        write_obj(
            &mut pdf,
            &mut offsets,
            page_id,
            format!("<< /Type /Page /Parent 2 0 R /Contents {stream_id} 0 R >>").as_bytes(),
        );
        let mut stream_body = format!("<< /Length {} >>\nstream\n", page.len()).into_bytes();
        stream_body.extend_from_slice(page);
        stream_body.extend_from_slice(b"\nendstream");
        write_obj(&mut pdf, &mut offsets, stream_id, &stream_body);
    }

    let max_id = offsets.iter().map(|(id, _)| *id).max().unwrap_or(0);
    let xref_pos = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", max_id + 1).as_bytes());
    for id in 1..=max_id {
        let off = offsets
            .iter()
            .find(|(oid, _)| *oid == id)
            .map(|(_, off)| *off)
            .unwrap_or(0);
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            max_id + 1
        )
        .as_bytes(),
    );
    pdf
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn media_manifest_json(
    timebase_num: u32,
    expected_frames: u64,
    digests: &[&str],
    verified: bool,
    audio_required: bool,
    audio_digests: &[&str],
    pretty: bool,
) -> String {
    let frames: Vec<Value> = digests
        .iter()
        .enumerate()
        .map(|(i, digest)| {
            json!({
                "index": i as u64,
                "pts": (i as i64) * 3000,
                "duration": 3000,
                "digest_hex": digest,
                "verified_bytes": verified,
            })
        })
        .collect();
    let chunks: Vec<Value> = audio_digests
        .iter()
        .enumerate()
        .map(|(i, digest)| {
            json!({
                "index": i as u64,
                "pts": (i as i64) * 2000,
                "digest_hex": digest,
                "verified_bytes": verified,
            })
        })
        .collect();
    let value = if pretty {
        json!({
            "audio_track_required": audio_required,
            "audio_chunks": chunks,
            "video_frames": frames,
            "expected_frame_count": expected_frames,
            "timebase_den": 90000,
            "timebase_num": timebase_num,
        })
    } else {
        json!({
            "timebase_num": timebase_num,
            "timebase_den": 90000,
            "expected_frame_count": expected_frames,
            "video_frames": frames,
            "audio_chunks": chunks,
            "audio_track_required": audio_required,
        })
    };
    if pretty {
        serde_json::to_string_pretty(&value).expect("serialize pretty media manifest")
    } else {
        serde_json::to_string(&value).expect("serialize compact media manifest")
    }
}

// ---------------------------------------------------------------------------
// Wire request & session envelope builders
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

fn hex_request(request_id: &str, format: &str, scope: &str, left: &[u8], right: &[u8]) -> Value {
    json!({
        "format": format,
        "request": {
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
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "hex", "data": hex_encode(left)},
            "right": {"encoding": "hex", "data": hex_encode(right)}
        }
    })
}

fn utf8_request(request_id: &str, format: &str, scope: &str, left: &str, right: &str) -> Value {
    json!({
        "format": format,
        "request": {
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
        },
        "input": {
            "kind": "inline",
            "left": {"encoding": "utf8", "data": left},
            "right": {"encoding": "utf8", "data": right}
        }
    })
}

fn encode_req(req: &Value) -> String {
    serde_json::to_string(req).expect("serialize request")
}

fn pair_result(response: &Value, ctx: &str) -> Value {
    assert_eq!(
        response["schema_version"], "diff-engine/1",
        "{ctx}: {response}"
    );
    assert_eq!(response["status"], "completed", "{ctx}: {response}");
    assert_eq!(response["read_only"], true, "{ctx}: {response}");
    assert_eq!(response["applicable"], false, "{ctx}: {response}");
    assert_eq!(response["outcome"]["kind"], "pair", "{ctx}: {response}");
    let result = &response["outcome"]["result"];
    assert!(result.is_object(), "{ctx}: result must be object");
    result.clone()
}

fn session_envelope(op: &str, command_id: &str, extra: Value) -> Value {
    let mut object = json!({
        "protocol_version": "diff-sdk/2",
        "schema_version": "diff-engine/1",
        "op": op,
        "command_id": command_id
    });
    if let (Some(target), Some(source)) = (object.as_object_mut(), extra.as_object()) {
        for (k, v) in source {
            target.insert(k.clone(), v.clone());
        }
    } else {
        panic!("envelope extras must be JSON object");
    }
    object
}

fn assert_cli_matches_sdk_and_caps(
    requests: &[(&str, &str, Value)],
    format_adapters: &[(&str, &str)],
) {
    for (label, expected_adapter, request) in requests {
        let out = run_cli(&["compare"], encode_req(request).as_bytes());
        assert_eq!(
            exit_code(&out),
            0,
            "{label} compare exit; stderr: {}",
            stderr_text(&out)
        );
        let cli_value = assert_single_document_protocol(&out);
        let sdk_req: diff_sdk::SdkRequest =
            serde_json::from_value(request.clone()).expect("deserialize SdkRequest");
        let sdk_value =
            serde_json::to_value(diff_sdk::compare(&sdk_req)).expect("serialize SdkResponse");
        assert_eq!(cli_value, sdk_value, "CLI/SDK parity mismatch for {label}");
        let result = pair_result(&cli_value, label);
        assert_eq!(result["adapter_version"], *expected_adapter, "{label}");
        assert_eq!(result["semantic"]["basis"], "structured", "{label}");
        assert_eq!(result["semantic_adapter_invoked"], true, "{label}");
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
        serde_json::to_value(diff_sdk::capabilities()).expect("serialize capabilities")
    );
    let formats = caps["formats"].as_array().expect("formats array");
    for (fmt_id, adapter_id) in format_adapters {
        let entry = formats
            .iter()
            .find(|f| f["id"] == *fmt_id)
            .unwrap_or_else(|| panic!("capabilities missing format `{fmt_id}`"));
        assert_eq!(entry["available"], true, "{fmt_id}");
        let adapters = entry["adapters"].as_array().expect("adapters array");
        assert!(
            adapters.iter().any(|a| a == *adapter_id),
            "{fmt_id} missing adapter {adapter_id}: {entry}"
        );
    }
    #[cfg(feature = "directory")]
    assert_eq!(caps["unavailable_reasons"], json!({}));
    #[cfg(not(feature = "directory"))]
    assert!(
        caps["unavailable_reasons"]["local_directory"]
            .as_str()
            .is_some_and(|s| s.contains("directory")),
        "capabilities: {caps}"
    );

    // Unsupported explicit format fails with unsupported_format (exit 0 only reflects valid framing).
    let mut bad_fmt = requests[0].2.clone();
    bad_fmt["format"] = json!("yaml");
    let bad_out = run_cli(&["compare"], encode_req(&bad_fmt).as_bytes());
    let bad_resp = parse_single_json(&bad_out);
    assert_eq!(bad_resp["status"], "failed");
    assert_eq!(bad_resp["outcome"]["kind"], "error");
    assert_eq!(bad_resp["outcome"]["error"]["code"], "unsupported_format");
    assert!(bad_resp["outcome"].get("result").is_none());
}

fn assert_session_paging_reassembles(
    request: &Value,
    expected_scope: &str,
    expected_adapter: &str,
) {
    let compare_out = run_cli(&["compare"], encode_req(request).as_bytes());
    assert_eq!(
        exit_code(&compare_out),
        0,
        "stderr: {}",
        stderr_text(&compare_out)
    );
    let compare_val = assert_single_document_protocol(&compare_out);
    let result = pair_result(&compare_val, expected_scope);
    assert_eq!(result["adapter_version"], expected_adapter);
    assert_eq!(result["semantic"]["verdict"], "different");
    let ground_changes = result["changes"]
        .as_array()
        .expect("ground changes")
        .clone();
    assert!(
        !ground_changes.is_empty(),
        "paging fixture must produce at least one change: {result}"
    );
    let total = result["total_changes"].as_u64().expect("total_changes");
    assert_eq!(total as usize, ground_changes.len());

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
        let mut line = serde_json::to_string(cmd).expect("serialize session cmd");
        line.push('\n');
        child_stdin.write_all(line.as_bytes()).expect("write cmd");
        child_stdin.flush().expect("flush cmd");
        let mut reply_line = String::new();
        let n = child_stdout.read_line(&mut reply_line).expect("read reply");
        assert!(n > 0, "unexpected EOF reading session reply");
        let reply: Value = serde_json::from_str(reply_line.trim()).expect("parse session reply");
        assert_eq!(reply["framing_ok"], true, "reply: {reply}");
        assert_eq!(reply["ok"], true, "reply: {reply}");
        reply
    };

    let create_reply = send_cmd(&session_envelope(
        "job.create",
        "create-1",
        json!({"request": request}),
    ));
    assert_eq!(create_reply["job_id"], "job-1");

    let page_limit = json!({"max_items": 1u32, "max_bytes": 1_048_576u64});
    let mut reassembled: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages_served = 0u64;
    loop {
        let mut payload = json!({
            "job_id": "job-1",
            "wait_ms": 30_000u64,
            "limit": page_limit.clone(),
        });
        if let Some(tok) = &cursor {
            payload["cursor"] = json!(tok);
        }
        let reply = send_cmd(&session_envelope("next_page", "page-next", payload));
        let data = &reply["data"];
        assert_eq!(data["status"], "completed", "{data}");
        assert_eq!(data["total_changes"], total, "{data}");
        assert_eq!(data["coverage_state"], "complete", "{data}");
        let items = data["page"]["items"].as_array().expect("page items");
        assert_eq!(
            items.len(),
            1,
            "max_items=1 must serve 1 item per page: {data}"
        );
        for item in items {
            assert_eq!(item["path"], expected_scope, "{item}");
            assert_eq!(item["ordinal"], reassembled.len() as u64, "{item}");
            reassembled.push(item["change"].clone());
        }
        pages_served += 1;
        if data["page"]["has_more"] == true {
            let tok = data["page"]["next_cursor"]
                .as_str()
                .expect("next_cursor must be present when has_more=true")
                .to_string();
            cursor = Some(tok);
        } else {
            assert_eq!(data["page"]["next_cursor"], Value::Null);
            break;
        }
    }

    let status_reply = send_cmd(&session_envelope(
        "job.status",
        "status-1",
        json!({"job_id": "job-1"}),
    ));
    let summary_result = &status_reply["data"]["result"]["outcome"]["result"];
    assert_eq!(summary_result["semantic"], result["semantic"]);
    assert_eq!(summary_result["bytes"], result["bytes"]);
    assert_eq!(summary_result["changes"], json!([]));

    let release_reply = send_cmd(&session_envelope(
        "release",
        "release-1",
        json!({"job_id": "job-1"}),
    ));
    assert_eq!(release_reply["data"]["released"], true);

    drop(child_stdin);
    let exit = child.wait_with_output().expect("wait session");
    assert_eq!(exit_code(&exit), 0, "stderr: {}", stderr_text(&exit));
    assert_eq!(pages_served, total);
    assert_eq!(reassembled, ground_changes);
}

fn assert_limit_and_cancel_coverage_gap(
    base_request: &Value,
    file_ext: &str,
    left_bytes: &[u8],
    right_bytes: &[u8],
) {
    // 1. max_changes = 0 (and max_changes = 1 when >1 changes exist) keeps truncation gap.
    let mut zero_changes_req = base_request.clone();
    zero_changes_req["request"]["limits"]["max_changes"] = json!(0u64);
    let zero_out = run_cli(&["compare"], encode_req(&zero_changes_req).as_bytes());
    assert_eq!(exit_code(&zero_out), 0);
    let zero_resp = parse_single_json(&zero_out);
    let zero_res = pair_result(&zero_resp, "max_changes=0");
    assert_eq!(zero_res["changes"], json!([]));
    assert_eq!(zero_res["changes_truncated"], true);
    assert_eq!(zero_res["has_more"], true);
    assert_eq!(zero_res["semantic"]["verdict"], "different");
    assert_ne!(zero_res["semantic"]["verdict"], "equivalent");

    // 2. read_bytes = 0 on inline request -> Failed with limit_exceeded and zero coverage.
    let mut zero_read_req = base_request.clone();
    zero_read_req["request"]["limits"]["read_bytes"] = json!(0u64);
    let read_out = run_cli(&["compare"], encode_req(&zero_read_req).as_bytes());
    assert_eq!(exit_code(&read_out), 0);
    let read_resp = parse_single_json(&read_out);
    assert_eq!(read_resp["status"], "failed");
    let read_res = &read_resp["outcome"]["result"];
    assert_eq!(read_res["state"], "failed");
    assert_eq!(read_res["errors"][0]["code"], "limit_exceeded");
    assert_eq!(read_res["errors"][0]["limit"], "read_bytes");
    assert_eq!(read_res["coverage"]["state"], "none");
    assert_eq!(read_res["coverage"]["reason"], "limit_exceeded");
    assert_eq!(read_res["bytes"]["verdict"], "unknown");
    assert_eq!(read_res["semantic"]["verdict"], "unknown");
    assert_ne!(read_res["semantic"]["verdict"], "equivalent");

    // 3. time_ms = 0 on Files input -> Failed with limit_exceeded(time) and zero coverage.
    let dir = TempDir::new("time-budget");
    let left_name = format!("left.{file_ext}");
    let right_name = format!("right.{file_ext}");
    dir.write(&left_name, left_bytes);
    dir.write(&right_name, right_bytes);
    let mut zero_time_req = base_request.clone();
    zero_time_req["request"]["limits"]["time_ms"] = json!(0u64);
    zero_time_req["input"] = json!({
        "kind": "files",
        "left_path": dir.path().join(&left_name).to_string_lossy(),
        "right_path": dir.path().join(&right_name).to_string_lossy()
    });
    let time_out = run_cli(&["compare"], encode_req(&zero_time_req).as_bytes());
    assert_eq!(exit_code(&time_out), 0);
    let time_resp = parse_single_json(&time_out);
    assert_eq!(time_resp["status"], "failed");
    let time_res = &time_resp["outcome"]["result"];
    assert_eq!(time_res["errors"][0]["code"], "limit_exceeded");
    assert_eq!(time_res["errors"][0]["limit"], "time");
    assert_eq!(time_res["coverage"]["state"], "none");
    assert_eq!(time_res["semantic"]["verdict"], "unknown");

    // 4. Session: zero read_bytes job fails cleanly with coverage_state == "none".
    let limit_cmds = [
        session_envelope("job.create", "c-lim", json!({"request": zero_read_req})),
        session_envelope(
            "next_page",
            "p-lim",
            json!({"job_id": "job-1", "wait_ms": 30_000}),
        ),
    ];
    let mut limit_input = String::new();
    for cmd in &limit_cmds {
        limit_input.push_str(&serde_json::to_string(cmd).expect("serialize cmd"));
        limit_input.push('\n');
    }
    let lim_sess_out = run_cli(&["session"], limit_input.as_bytes());
    assert_eq!(exit_code(&lim_sess_out), 0);
    let lim_replies = jsonl_replies(&lim_sess_out);
    assert_eq!(lim_replies.len(), 2);
    assert_eq!(lim_replies[1]["data"]["status"], "failed");
    assert_eq!(lim_replies[1]["data"]["coverage_state"], "none");
    assert_eq!(lim_replies[1]["data"]["page"]["items"], json!([]));

    // 5. Session cooperative cancel: either refused with job_cancelled or carries real coverage_state.
    let cancel_cmds = [
        session_envelope("job.create", "c-can", json!({"request": base_request})),
        session_envelope("cancel", "can-1", json!({"job_id": "job-1", "wait_ms": 0})),
        session_envelope(
            "next_page",
            "p-can",
            json!({"job_id": "job-1", "wait_ms": 30_000}),
        ),
    ];
    let mut cancel_input = String::new();
    for cmd in &cancel_cmds {
        cancel_input.push_str(&serde_json::to_string(cmd).expect("serialize cmd"));
        cancel_input.push('\n');
    }
    let cancel_out = run_cli(&["session"], cancel_input.as_bytes());
    assert_eq!(exit_code(&cancel_out), 0);
    let cancel_replies = jsonl_replies(&cancel_out);
    assert_eq!(cancel_replies.len(), 3);
    assert_eq!(cancel_replies[0]["ok"], true);
    assert_eq!(cancel_replies[1]["ok"], true);
    let page_reply = &cancel_replies[2];
    if page_reply["ok"] == true {
        let cov = page_reply["data"]["coverage_state"]
            .as_str()
            .expect("coverage_state");
        assert!(matches!(cov, "complete" | "partial"), "{page_reply}");
    } else {
        assert_eq!(page_reply["error"]["code"], "job_cancelled");
        assert!(page_reply.get("data").is_none());
    }
}

// ===========================================================================
// Document + Archive wire tests (5 roles: cli, format_document, format_archive, composition, coverage)
// ===========================================================================

#[test]
fn cli_matches_sdk_for_document_and_archive() {
    let docx_l = docx_three_parts("Alpha", "H1", "F1", false);
    let docx_r = docx_three_parts("Beta", "H1", "F1", false);
    let zip_l = build_zip(&[("m0.txt", b"left-0", false), ("m1.txt", b"left-1", false)]);
    let zip_r = build_zip(&[("m0.txt", b"right-0", true), ("m1.txt", b"left-1", true)]);

    assert_cli_matches_sdk_and_caps(
        &[
            (
                "document",
                "document-extract/1",
                hex_request("cli-doc", "document", "doc.docx", &docx_l, &docx_r),
            ),
            (
                "archive",
                "archive-container/1",
                hex_request("cli-arch", "archive", "bundle.zip", &zip_l, &zip_r),
            ),
        ],
        &[
            ("document", "document-extract/1"),
            ("archive", "archive-container/1"),
        ],
    );
}

#[test]
fn document_part_and_pdf_page_diffs_survive_transport() {
    // DOCX part diff (visible text + structure diff on word/document.xml).
    let docx_l = docx_three_parts("Paragraph One", "Header", "Footer", false);
    let docx_r = docx_three_parts("Paragraph Two", "Header", "Footer", false);
    let req = hex_request("doc-docx-wire", "document", "notes.docx", &docx_l, &docx_r);
    let out = run_cli(&["compare"], encode_req(&req).as_bytes());
    assert_eq!(exit_code(&out), 0, "stderr: {}", stderr_text(&out));
    let resp = assert_single_document_protocol(&out);
    assert_eq!(resp["format"], "document");
    let res = pair_result(&resp, "doc-docx-wire");
    assert_eq!(res["adapter_version"], "document-extract/1");
    assert_eq!(res["semantic"]["verdict"], "different");
    assert_eq!(res["semantic"]["basis"], "structured");
    assert_eq!(res["bytes"]["verdict"], "different");
    assert_eq!(res["coverage"]["state"], "complete");
    let changes = res["changes"].as_array().expect("docx changes");
    assert!(!changes.is_empty());
    let doc_change = changes
        .iter()
        .find(|c| c["pointer"] == "word/document.xml")
        .expect("word/document.xml change must survive wire transport");
    assert!(doc_change["left_value"].is_string());

    // PDF page diff: page:2 differs while page:1 matches.
    let pdf_l = simple_pdf(&[b"BT (Page 1) Tj ET", b"BT (Page 2 Old) Tj ET"]);
    let pdf_r = simple_pdf(&[b"BT (Page 1) Tj ET", b"BT (Page 2 New) Tj ET"]);
    let pdf_req = hex_request("doc-pdf-wire", "document", "report.pdf", &pdf_l, &pdf_r);
    let pdf_out = run_cli(&["compare"], encode_req(&pdf_req).as_bytes());
    assert_eq!(exit_code(&pdf_out), 0);
    let pdf_resp = assert_single_document_protocol(&pdf_out);
    let pdf_res = pair_result(&pdf_resp, "doc-pdf-wire");
    assert_eq!(pdf_res["adapter_version"], "document-extract/1");
    assert_eq!(pdf_res["semantic"]["verdict"], "different");
    let pdf_changes = pdf_res["changes"].as_array().expect("pdf changes");
    assert!(
        pdf_changes.iter().any(|c| c["pointer"] == "page:2"),
        "page:2 diff must survive transport: {pdf_changes:?}"
    );

    // Equivalent DOCX with different ZIP compression keeps bytes=different, semantic=equivalent.
    let docx_deflated = docx_three_parts("Paragraph One", "Header", "Footer", true);
    let eq_req = hex_request(
        "doc-docx-eq-wire",
        "document",
        "eq.docx",
        &docx_l,
        &docx_deflated,
    );
    let eq_out = run_cli(&["compare"], encode_req(&eq_req).as_bytes());
    let eq_resp = assert_single_document_protocol(&eq_out);
    let eq_res = pair_result(&eq_resp, "doc-docx-eq-wire");
    assert_eq!(eq_res["bytes"]["verdict"], "different");
    assert_eq!(eq_res["semantic"]["verdict"], "equivalent");

    // Corrupt DOCX over JSONL fails closed with decode_error and never claims equivalence.
    let bad_req = hex_request(
        "doc-bad-jsonl",
        "document",
        "bad.docx",
        b"corrupt-zip-bytes",
        &docx_l,
    );
    let bad_out = run_cli(&["jsonl"], format!("{}\n", encode_req(&bad_req)).as_bytes());
    assert_eq!(exit_code(&bad_out), 0);
    let events = jsonl_replies(&bad_out);
    assert_eq!(events.len(), 3);
    assert_eq!(events[2]["status"], "failed");
    let bad_res = &events[1]["response"]["outcome"]["result"];
    assert_eq!(bad_res["errors"][0]["code"], "decode_error");
    assert_eq!(bad_res["semantic"]["verdict"], "unknown");
    assert_ne!(bad_res["semantic"]["verdict"], "equivalent");
}

#[test]
fn archive_member_and_compression_diffs_survive_transport() {
    // Stored vs deflated identical members -> bytes=different, semantic=equivalent.
    let stored = build_zip(&[("alpha.txt", b"hello archive", false)]);
    let deflated = build_zip(&[("alpha.txt", b"hello archive", true)]);
    let eq_req = hex_request("arch-eq-wire", "archive", "same.zip", &stored, &deflated);
    let eq_out = run_cli(&["compare"], encode_req(&eq_req).as_bytes());
    assert_eq!(exit_code(&eq_out), 0);
    let eq_resp = assert_single_document_protocol(&eq_out);
    let eq_res = pair_result(&eq_resp, "arch-eq-wire");
    assert_eq!(eq_res["adapter_version"], "archive-container/1");
    assert_eq!(eq_res["bytes"]["verdict"], "different");
    assert_eq!(eq_res["semantic"]["verdict"], "equivalent");
    assert_eq!(eq_res["semantic"]["basis"], "structured");

    // Modified and LeftOnly members survive wire transport with member_path pointer & row_key.
    let zip_l = build_zip(&[
        ("a.txt", b"original-payload", false),
        ("only-left.txt", b"extra", false),
    ]);
    let zip_r = build_zip(&[("a.txt", b"modified", true)]);
    let diff_req = hex_request("arch-diff-wire", "archive", "diff.zip", &zip_l, &zip_r);
    let diff_out = run_cli(&["compare"], encode_req(&diff_req).as_bytes());
    assert_eq!(exit_code(&diff_out), 0);
    let diff_resp = assert_single_document_protocol(&diff_out);
    let diff_res = pair_result(&diff_resp, "arch-diff-wire");
    assert_eq!(diff_res["semantic"]["verdict"], "different");
    let changes = diff_res["changes"].as_array().expect("archive changes");
    assert_eq!(changes.len(), 2, "{changes:?}");
    let modified = changes
        .iter()
        .find(|c| c["pointer"] == "a.txt")
        .expect("a.txt change");
    assert_eq!(modified["row_key"], "a.txt");
    assert_eq!(modified["kind"], "changed");
    assert_eq!(modified["left_value"], "16");
    assert_eq!(modified["right_value"], "8");
    let left_only = changes
        .iter()
        .find(|c| c["pointer"] == "only-left.txt")
        .expect("only-left.txt change");
    assert_eq!(left_only["kind"], "left_only");
}

#[test]
fn document_archive_paging_reassembles_all_changes() {
    let docx_l = docx_three_parts("Doc L", "Hdr L", "Ftr L", false);
    let docx_r = docx_three_parts("Doc R", "Hdr R", "Ftr R", false);
    let doc_req = hex_request("page-doc", "document", "paged.docx", &docx_l, &docx_r);
    assert_session_paging_reassembles(&doc_req, "paged.docx", "document-extract/1");

    let zip_l = build_zip(&[
        ("m0.txt", b"a0", false),
        ("m1.txt", b"a1", false),
        ("m2.txt", b"a2", false),
    ]);
    let zip_r = build_zip(&[
        ("m0.txt", b"b0", false),
        ("m1.txt", b"b1", false),
        ("m2.txt", b"b2", false),
    ]);
    let arch_req = hex_request("page-arch", "archive", "paged.zip", &zip_l, &zip_r);
    assert_session_paging_reassembles(&arch_req, "paged.zip", "archive-container/1");
}

#[test]
fn document_archive_limit_or_cancel_keeps_coverage_gap() {
    let docx_l = docx_three_parts("Doc L", "Hdr L", "Ftr L", false);
    let docx_r = docx_three_parts("Doc R", "Hdr R", "Ftr R", false);
    let doc_req = hex_request("cov-doc", "document", "cov.docx", &docx_l, &docx_r);
    assert_limit_and_cancel_coverage_gap(&doc_req, "docx", &docx_l, &docx_r);

    let zip_l = build_zip(&[("m0.txt", b"a0", false), ("m1.txt", b"a1", false)]);
    let zip_r = build_zip(&[("m0.txt", b"b0", false), ("m1.txt", b"b1", false)]);
    let arch_req = hex_request("cov-arch", "archive", "cov.zip", &zip_l, &zip_r);
    assert_limit_and_cancel_coverage_gap(&arch_req, "zip", &zip_l, &zip_r);
}

// ===========================================================================
// Syntax wire tests (4 roles: cli, format_syntax, composition, coverage)
// ===========================================================================

const SYNTAX_WIRE_LEFT: &str = "fn alpha() { let a = 1; let b = 2; let s = \"// left\"; }\n";
const SYNTAX_WIRE_RIGHT: &str = "fn beta() { let a = 10; let b = 20; let s = \"// right\"; }\n";
const SYNTAX_WIRE_REFORMATTED: &str =
    "fn   alpha()  {\n    /* comment */ let a = 1; let b = 2; let s = \"// left\";\n}\n";

#[test]
fn cli_matches_sdk_for_syntax() {
    let req = utf8_request(
        "cli-syntax",
        "syntax",
        "mod.syntax.rs",
        SYNTAX_WIRE_LEFT,
        SYNTAX_WIRE_RIGHT,
    );
    assert_cli_matches_sdk_and_caps(
        &[("syntax", "code-syntax/1", req)],
        &[("syntax", "code-syntax/1")],
    );
}

#[test]
fn syntax_token_kind_and_spans_survive_transport() {
    // 1. Real AST token diffs keep descriptions and bounded re-sliceable spans.
    let diff_req = utf8_request(
        "syntax-diff-wire",
        "syntax",
        "diff.syntax.rs",
        SYNTAX_WIRE_LEFT,
        SYNTAX_WIRE_RIGHT,
    );
    let diff_out = run_cli(&["compare"], encode_req(&diff_req).as_bytes());
    assert_eq!(exit_code(&diff_out), 0);
    let diff_resp = assert_single_document_protocol(&diff_out);
    let diff_res = pair_result(&diff_resp, "syntax-diff-wire");
    assert_eq!(diff_res["adapter_version"], "code-syntax/1");
    assert_eq!(diff_res["semantic"]["verdict"], "different");
    assert_eq!(diff_res["semantic"]["basis"], "structured");
    assert_eq!(diff_res["bytes"]["verdict"], "different");
    let changes = diff_res["changes"].as_array().expect("syntax changes");
    assert!(changes.len() >= 3, "{changes:?}");
    for ch in changes {
        assert!(
            ch["pointer"].as_str().is_some_and(|p| !p.is_empty()),
            "{ch}"
        );
        let ls = ch["left"]["span"]["start"].as_u64().expect("left start") as usize;
        let le = ch["left"]["span"]["end"].as_u64().expect("left end") as usize;
        assert!(ls < le && le <= SYNTAX_WIRE_LEFT.len(), "{ch}");
        let rs = ch["right"]["span"]["start"].as_u64().expect("right start") as usize;
        let re = ch["right"]["span"]["end"].as_u64().expect("right end") as usize;
        assert!(rs < re && re <= SYNTAX_WIRE_RIGHT.len(), "{ch}");
        assert!(ch["left"]["line"].as_u64().is_some_and(|l| l >= 1));
    }

    // 2. Formatting/comment-only changes yield semantic=equivalent, bytes=different, no major changes.
    let eq_req = utf8_request(
        "syntax-eq-wire",
        "syntax",
        "fmt.syntax.rs",
        SYNTAX_WIRE_LEFT,
        SYNTAX_WIRE_REFORMATTED,
    );
    let eq_out = run_cli(&["compare"], encode_req(&eq_req).as_bytes());
    let eq_resp = assert_single_document_protocol(&eq_out);
    let eq_res = pair_result(&eq_resp, "syntax-eq-wire");
    assert_eq!(eq_res["bytes"]["verdict"], "different");
    assert_eq!(eq_res["semantic"]["verdict"], "equivalent");
    assert!(eq_res["changes"]
        .as_array()
        .expect("changes")
        .iter()
        .all(|c| c["importance"] == "minor"));

    // 3. Unbalanced syntax falls back with decode_error and never claims equivalence.
    let bad_req = utf8_request(
        "syntax-bad-wire",
        "syntax",
        "bad.syntax.rs",
        "fn broken() { let x = (1 + 2; }",
        "fn ok() {}",
    );
    let bad_out = run_cli(&["compare"], encode_req(&bad_req).as_bytes());
    assert_eq!(exit_code(&bad_out), 0);
    let bad_resp = parse_single_json(&bad_out);
    assert_eq!(bad_resp["status"], "failed");
    let bad_res = &bad_resp["outcome"]["result"];
    assert_eq!(bad_res["errors"][0]["code"], "decode_error");
    assert_eq!(bad_res["semantic"]["verdict"], "unknown");
    assert_ne!(bad_res["semantic"]["verdict"], "equivalent");
    assert_eq!(bad_res["coverage"]["state"], "partial");
}

#[test]
fn syntax_paging_reassembles_all_changes() {
    let req = utf8_request(
        "page-syntax",
        "syntax",
        "paged.syntax.rs",
        SYNTAX_WIRE_LEFT,
        SYNTAX_WIRE_RIGHT,
    );
    assert_session_paging_reassembles(&req, "paged.syntax.rs", "code-syntax/1");
}

#[test]
fn syntax_limit_or_cancel_keeps_coverage_gap() {
    let req = utf8_request(
        "cov-syntax",
        "syntax",
        "cov.syntax.rs",
        SYNTAX_WIRE_LEFT,
        SYNTAX_WIRE_RIGHT,
    );
    assert_limit_and_cancel_coverage_gap(
        &req,
        "syntax.rs",
        SYNTAX_WIRE_LEFT.as_bytes(),
        SYNTAX_WIRE_RIGHT.as_bytes(),
    );
}

// ===========================================================================
// Media wire tests (4 roles: cli, format_media, composition, coverage)
// ===========================================================================

#[test]
fn cli_matches_sdk_for_media() {
    let left = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &["a0"], false);
    let right = media_manifest_json(1, 3, &["d0", "CHANGED", "d2"], true, true, &["a0"], false);
    let req = utf8_request("cli-media", "media", "clip.media.json", &left, &right);
    assert_cli_matches_sdk_and_caps(
        &[("media", "media-manifest/1", req)],
        &[("media", "media-manifest/1")],
    );
}

#[test]
fn media_frame_digest_and_timeline_diffs_survive_transport() {
    let left = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &["a0"], false);
    let right_diff = media_manifest_json(1, 3, &["r0", "d1", "r2"], true, true, &["a0"], false);
    let diff_req = utf8_request(
        "media-diff-wire",
        "media",
        "frames.media.json",
        &left,
        &right_diff,
    );
    let diff_out = run_cli(&["compare"], encode_req(&diff_req).as_bytes());
    assert_eq!(exit_code(&diff_out), 0);
    let diff_resp = assert_single_document_protocol(&diff_out);
    let diff_res = pair_result(&diff_resp, "media-diff-wire");
    assert_eq!(diff_res["adapter_version"], "media-manifest/1");
    assert_eq!(diff_res["semantic"]["verdict"], "different");
    assert_eq!(diff_res["semantic"]["basis"], "structured");
    let changes = diff_res["changes"].as_array().expect("media changes");
    assert!(
        changes.iter().any(|c| c["pointer"] == "frame/0")
            && changes.iter().any(|c| c["pointer"] == "frame/2"),
        "changed frame indices must survive transport: {changes:?}"
    );

    // Compact vs pretty identical manifest preserves bytes=different, semantic=equivalent.
    let right_pretty = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &["a0"], true);
    let eq_req = utf8_request(
        "media-eq-wire",
        "media",
        "eq.media.json",
        &left,
        &right_pretty,
    );
    let eq_out = run_cli(&["compare"], encode_req(&eq_req).as_bytes());
    let eq_resp = assert_single_document_protocol(&eq_out);
    let eq_res = pair_result(&eq_resp, "media-eq-wire");
    assert_eq!(eq_res["bytes"]["verdict"], "different");
    assert_eq!(eq_res["semantic"]["verdict"], "equivalent");

    // Invalid JSON manifest & missing required audio both fail closed with decode_error.
    let bad_json_req = utf8_request(
        "media-bad-json-wire",
        "media",
        "bad.media.json",
        r#"{"timebase_num": 1, "video_frames": ["#,
        &left,
    );
    let missing_audio = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &[], false);
    let missing_audio_req = utf8_request(
        "media-missing-audio-wire",
        "media",
        "audio.media.json",
        &missing_audio,
        &left,
    );
    for req in [&bad_json_req, &missing_audio_req] {
        let out = run_cli(&["compare"], encode_req(req).as_bytes());
        assert_eq!(exit_code(&out), 0);
        let resp = parse_single_json(&out);
        assert_eq!(resp["status"], "failed", "{resp}");
        let res = &resp["outcome"]["result"];
        assert_eq!(res["errors"][0]["code"], "decode_error", "{res}");
        assert_eq!(res["semantic"]["verdict"], "unknown", "{res}");
        assert_ne!(res["semantic"]["verdict"], "equivalent", "{res}");
    }
}

#[test]
fn media_paging_reassembles_all_changes() {
    let left = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &["a0"], false);
    let right = media_manifest_json(1, 3, &["r0", "r1", "r2"], true, true, &["a0"], false);
    let req = utf8_request("page-media", "media", "paged.media.json", &left, &right);
    assert_session_paging_reassembles(&req, "paged.media.json", "media-manifest/1");
}

#[test]
fn media_limit_or_cancel_keeps_coverage_gap() {
    let left = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &["a0"], false);
    let right = media_manifest_json(1, 3, &["r0", "r1", "r2"], true, true, &["a0"], false);
    let req = utf8_request("cov-media", "media", "cov.media.json", &left, &right);
    assert_limit_and_cancel_coverage_gap(&req, "media.json", left.as_bytes(), right.as_bytes());
}
