//! End-to-end MCP tool tests for the P8A full tool surface.
//!
//! These tests exercise profile advertisement/enforcement, outbound leak
//! checking (including hidden DOCX comments and secret redaction), duplicate
//! detection, authorized workspace search, quarantine lifecycle, and anchor
//! restore conflict guards. They compile both with the `directory` feature and
//! with `--no-default-features`; directory-only integration points are gated.

#![forbid(unsafe_code)]

#[cfg(feature = "directory")]
use diff_core::ContentRevision;
use diff_mcp::stdio_tools::{
    StdioToolServer, ToolProfile, HIGH_LEVERAGE_5_TOOL_NAMES, HIGH_LEVERAGE_TOOL_NAMES,
    MCP_PROTOCOL_VERSION, P8A_WRITE_TOOL_NAMES, STDIO_TOOL_NAMES,
};
#[cfg(feature = "directory")]
use diff_sdk::fts5_search::FtsSyncMode;
#[cfg(feature = "directory")]
use diff_sdk::workbench_hub::UnifiedTimeMachine;
#[cfg(feature = "directory")]
use diff_sdk::workspace_search_hub::WorkspaceSearchHub;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "diff_mcp_p8a_{label}_{}_{}_{}",
            std::process::id(),
            stamp,
            seq
        ));
        if path.exists() {
            fs::remove_dir_all(&path).expect("remove stale temp dir");
        }
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TestServer(std::cell::RefCell<StdioToolServer>);

fn make_server(root: &Path, profile: ToolProfile, state_dir: Option<&Path>) -> TestServer {
    let server = StdioToolServer::with_bridge(
        root.to_path_buf(),
        1_048_576,
        vec![],
        profile,
        state_dir.map(Path::to_path_buf),
    )
    .expect("create stdio tool server");
    TestServer(std::cell::RefCell::new(server))
}

fn rpc_call(server: &TestServer, method: &str, params: Value) -> Value {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let reply = server
        .0
        .borrow_mut()
        .handle_line(&request.to_string())
        .unwrap_or_else(|| panic!("request `{method}` produced no reply"));
    serde_json::from_str(&reply)
        .unwrap_or_else(|error| panic!("invalid JSON-RPC reply ({error}): {reply}"))
}

fn tool_call(server: &TestServer, name: &str, arguments: Value) -> Value {
    rpc_call(
        server,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
}

fn error_code(response: &Value) -> Option<i64> {
    response.pointer("/error/code").and_then(Value::as_i64)
}

fn assert_error_code(response: &Value, expected: i64) {
    assert_eq!(
        error_code(response),
        Some(expected),
        "expected JSON-RPC error {expected}, got: {response}"
    );
}

fn assert_abort_reason(response: &Value, expected: &str) {
    assert_eq!(
        response
            .pointer("/error/data/abort_reason")
            .and_then(Value::as_str),
        Some(expected),
        "unexpected abort_reason in: {response}"
    );
}

fn tool_payload(response: &Value) -> Value {
    if let Some(structured) = response.pointer("/result/structuredContent") {
        if !structured.is_null() {
            return structured.clone();
        }
    }
    if let Some(text) = response
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
    {
        if let Ok(parsed) = serde_json::from_str::<Value>(text) {
            return parsed;
        }
    }
    if let Some(result) = response.get("result") {
        if result.is_object() && result.get("content").is_none() {
            return result.clone();
        }
    }
    Value::Null
}

fn successful_payload(response: &Value) -> Value {
    assert!(
        response.get("error").is_none(),
        "unexpected JSON-RPC error: {response}"
    );
    let payload = tool_payload(response);
    assert!(
        !payload.is_null(),
        "tool response lacked structured payload: {response}"
    );
    payload
}

fn field_u64(payload: &Value, key: &str) -> u64 {
    payload
        .get(key)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("missing integer field `{key}` in payload: {payload}"))
}

fn field_bool(payload: &Value, key: &str) -> bool {
    payload
        .get(key)
        .and_then(Value::as_bool)
        .unwrap_or_else(|| panic!("missing bool field `{key}` in payload: {payload}"))
}

fn name_set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn advertised_tools(server: &TestServer) -> Vec<Value> {
    let response = rpc_call(server, "tools/list", json!({}));
    assert!(
        response.get("error").is_none(),
        "tools/list failed: {response}"
    );
    response
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(|| panic!("tools/list missing result.tools: {response}"))
}

fn advertised_tool_names(tools: &[Value]) -> BTreeSet<String> {
    tools
        .iter()
        .filter_map(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .collect()
}

fn assert_annotations(tools: &[Value], name: &str, expected: &Value) {
    let tool = tools
        .iter()
        .find(|candidate| candidate.get("name").and_then(Value::as_str) == Some(name))
        .unwrap_or_else(|| panic!("tool `{name}` not advertised"));
    let annotations = tool
        .get("annotations")
        .unwrap_or_else(|| panic!("tool `{name}` missing annotations: {tool}"));
    for (key, expected_value) in expected
        .as_object()
        .expect("annotation expectation must be an object")
    {
        assert_eq!(
            annotations.get(key),
            Some(expected_value),
            "annotation `{key}` mismatch on `{name}`: {annotations}"
        );
    }
}

// ---------------------------------------------------------------------------
// Minimal STORED ZIP writer (CRC-32 IEEE) for building synthetic DOCX files
// without depending on the `zip` crate.
// ---------------------------------------------------------------------------

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

struct StoredZipEntry<'a> {
    name: &'a str,
    data: &'a [u8],
}

fn build_stored_zip(entries: &[StoredZipEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let name_bytes = entry.name.as_bytes();
        let crc = crc32_ieee(entry.data);
        let size = entry.data.len() as u32;
        let offset = out.len() as u32;

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(entry.data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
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

    let entry_count = entries.len() as u16;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_docx_with_hidden_comment() -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>
</Types>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let document = r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Draft body text for outbound review.</w:t></w:r></w:p></w:body></w:document>"#;
    let comments = r#"<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="1" w:author="Reviewer"><w:p><w:r><w:t>Internal review note</w:t></w:r></w:p></w:comment></w:comments>"#;

    let entries = [
        StoredZipEntry {
            name: "[Content_Types].xml",
            data: content_types.as_bytes(),
        },
        StoredZipEntry {
            name: "_rels/.rels",
            data: rels.as_bytes(),
        },
        StoredZipEntry {
            name: "word/document.xml",
            data: document.as_bytes(),
        },
        StoredZipEntry {
            name: "word/comments.xml",
            data: comments.as_bytes(),
        },
    ];
    build_stored_zip(&entries)
}

#[test]
fn p8a_all_five_profiles_advertise_and_enforce_exact_allowlists() {
    let tmp = TempDir::new("profiles");
    let root = tmp.path();

    let expected = [
        (ToolProfile::Legacy11, 11usize),
        (ToolProfile::HighLeverage3, 8usize),
        (ToolProfile::HighLeverage5, 10usize),
        (ToolProfile::FullCompatible14, 23usize),
        (ToolProfile::DsGateway, 15usize),
    ];

    let mut union = BTreeSet::new();
    let mut profile_sets: Vec<BTreeSet<String>> = Vec::new();
    let mut full_tools: Vec<Value> = Vec::new();

    for (profile, expected_count) in expected {
        let server = make_server(root, profile, None);
        let tools = advertised_tools(&server);
        assert_eq!(
            tools.len(),
            expected_count,
            "advertised tool count mismatch for {profile:?}"
        );
        let names = advertised_tool_names(&tools);
        assert_eq!(
            names.len(),
            expected_count,
            "distinct advertised names mismatch for {profile:?}"
        );
        union.extend(names.iter().cloned());
        profile_sets.push(names);
        if matches!(profile, ToolProfile::FullCompatible14) {
            full_tools = tools;
        }
    }

    assert_eq!(union.len(), 26, "union of advertised tools across profiles");
    let legacy_names = name_set(&STDIO_TOOL_NAMES);
    assert_eq!(legacy_names.len(), 11);
    assert_eq!(profile_sets[0], legacy_names);

    assert_eq!(HIGH_LEVERAGE_TOOL_NAMES.len(), 8);
    assert_eq!(HIGH_LEVERAGE_5_TOOL_NAMES.len(), 10);
    assert_eq!(profile_sets[1], name_set(&HIGH_LEVERAGE_TOOL_NAMES));
    assert_eq!(profile_sets[2], name_set(&HIGH_LEVERAGE_5_TOOL_NAMES));

    let write_tools = name_set(&P8A_WRITE_TOOL_NAMES);
    assert_eq!(
        write_tools,
        BTreeSet::from([
            "diffspan_quarantine".to_owned(),
            "diffspan_restore".to_owned(),
        ])
    );

    let new_tools = [
        "diffspan_dup",
        "diffspan_search",
        "diffspan_outbound_check",
        "diffspan_quarantine",
        "diffspan_restore",
    ];
    let full_names = &profile_sets[3];
    for name in new_tools {
        assert!(
            full_names.contains(name),
            "FullCompatible14 must advertise {name}"
        );
    }

    // MCP initialize handshake advertises the shared protocol version.
    let full_server = make_server(root, ToolProfile::FullCompatible14, None);
    let init = rpc_call(
        &full_server,
        "initialize",
        json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "diff-mcp-p8a-tests", "version": "0.1.0"},
        }),
    );
    assert_eq!(
        init.pointer("/result/protocolVersion")
            .and_then(Value::as_str),
        Some(MCP_PROTOCOL_VERSION),
        "initialize protocolVersion mismatch: {init}"
    );

    let read_only = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false,
    });
    for name in ["diffspan_dup", "diffspan_search", "diffspan_outbound_check"] {
        assert_annotations(&full_tools, name, &read_only);
    }
    assert_annotations(
        &full_tools,
        "diffspan_quarantine",
        &json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": false,
        }),
    );
    assert_annotations(
        &full_tools,
        "diffspan_restore",
        &json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": false,
        }),
    );

    let mut checked = 0usize;
    for (idx, (profile, _)) in expected.iter().enumerate() {
        let allowed = &profile_sets[idx];
        let server = make_server(root, *profile, None);
        for tool in &union {
            checked += 1;
            if !allowed.contains(tool) {
                let response = tool_call(&server, tool, json!({}));
                assert_error_code(&response, -32601);
                assert_abort_reason(&response, "tool_profile_denied");
            }
        }
    }
    assert_eq!(checked, 130);
}

#[test]
fn p8a_outbound_check_dual_feature_positive_change_secret_redaction_and_errors() {
    let tmp = TempDir::new("outbound");
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).expect("create root");
    let server = make_server(&root, ToolProfile::FullCompatible14, None);

    fs::write(
        root.join("clean.txt"),
        "Public release notes and weekly summary.\n",
    )
    .expect("write clean file");

    let clean_variants = [
        json!({"paths": ["clean.txt"]}),
        json!({"paths": ["clean.txt"], "format": "json"}),
    ];
    for arguments in clean_variants {
        let json_mode = arguments.get("format").and_then(Value::as_str) == Some("json");
        let response = tool_call(&server, "diffspan_outbound_check", arguments);
        let payload = successful_payload(&response);
        assert_eq!(payload.get("passed"), Some(&json!(true)), "{payload}");
        assert_eq!(payload["ok"], json!(true), "{payload}");
        assert_eq!(payload["gate_passed"], json!(true), "{payload}");
        assert_eq!(
            response.pointer("/result/isError"),
            Some(&json!(false)),
            "{response}"
        );
        assert_eq!(field_u64(&payload, "total_findings"), 0, "{payload}");
        assert_eq!(
            payload.get("coverage").and_then(Value::as_str),
            Some("complete"),
            "{payload}"
        );
        assert!(field_bool(&payload, "read_only"), "{payload}");
        if json_mode {
            let text = response
                .pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("missing JSON content text: {response}"));
            let parsed: Value =
                serde_json::from_str(text).expect("content text must be valid JSON");
            assert_eq!(parsed.get("passed"), Some(&json!(true)), "{parsed}");
            assert_eq!(parsed.get("gate_passed"), Some(&json!(true)), "{parsed}");
            assert_eq!(parsed, response["result"]["structuredContent"]);
        }
    }

    // Input change: introduce a real-looking runtime-assembled API credential
    // and a DOCX carrying a hidden reviewer comment.
    let secret = ["sk", "_", "live", "_", "9876543210", "abcdef12345678"].concat();
    fs::write(root.join("leak.txt"), format!("API token: {secret}\n")).expect("write leak file");
    fs::write(root.join("draft.docx"), build_docx_with_hidden_comment()).expect("write draft docx");

    let leak_variants = [
        json!({"paths": ["leak.txt", "draft.docx"]}),
        json!({"paths": ["leak.txt", "draft.docx"], "format": "json"}),
    ];
    for arguments in leak_variants {
        let json_mode = arguments.get("format").and_then(Value::as_str) == Some("json");
        let response = tool_call(&server, "diffspan_outbound_check", arguments);
        let serialized = serde_json::to_string(&response).expect("serialize response");
        assert!(
            !serialized.contains(&secret),
            "credential leaked in JSON-RPC response: {serialized}"
        );
        let payload = successful_payload(&response);
        assert_eq!(payload.get("passed"), Some(&json!(false)), "{payload}");
        assert_eq!(payload["ok"], json!(false), "{payload}");
        assert_eq!(payload["gate_passed"], json!(false), "{payload}");
        assert_eq!(
            response.pointer("/result/isError"),
            Some(&json!(true)),
            "{response}"
        );
        let total_findings = field_u64(&payload, "total_findings");
        assert!(
            total_findings >= 2,
            "expected API secret and hidden docx comment findings, got {total_findings}: {payload}"
        );
        if json_mode {
            let text = response
                .pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("missing JSON content text: {response}"));
            let parsed: Value =
                serde_json::from_str(text).expect("content text must be valid JSON");
            assert_eq!(parsed.get("passed"), Some(&json!(false)), "{parsed}");
            assert_eq!(parsed.get("gate_passed"), Some(&json!(false)), "{parsed}");
            assert_eq!(parsed, response["result"]["structuredContent"]);
        }
    }

    // Failure: empty paths.
    let empty_paths = tool_call(&server, "diffspan_outbound_check", json!({"paths": []}));
    assert_error_code(&empty_paths, -32602);

    // Failure: non-existent OCR model directory.
    let missing_ocr = root.join("no_such_ocr_model_dir");
    assert!(!missing_ocr.exists());
    let bad_ocr = tool_call(
        &server,
        "diffspan_outbound_check",
        json!({
            "paths": ["clean.txt"],
            "ocr_model_dir": missing_ocr.to_string_lossy().to_string(),
        }),
    );
    assert_error_code(&bad_ocr, -32602);

    // B-8: zero-existence-oracle for outside-root OCR model dirs.
    let outside_existing_ocr = tmp.path().join("outside_existing_ocr");
    fs::create_dir_all(&outside_existing_ocr).expect("create outside_existing_ocr");
    let outside_missing_ocr = tmp.path().join("outside_missing_ocr");
    assert!(!outside_missing_ocr.exists());
    let outside_existing_ocr_response = tool_call(
        &server,
        "diffspan_outbound_check",
        json!({
            "paths": ["clean.txt"],
            "ocr_model_dir": outside_existing_ocr.to_string_lossy().to_string(),
        }),
    );
    let outside_missing_ocr_response = tool_call(
        &server,
        "diffspan_outbound_check",
        json!({
            "paths": ["clean.txt"],
            "ocr_model_dir": outside_missing_ocr.to_string_lossy().to_string(),
        }),
    );
    assert_error_code(&outside_existing_ocr_response, -32602);
    assert_error_code(&outside_missing_ocr_response, -32602);
    assert_abort_reason(&outside_existing_ocr_response, "path_outside_allowed_roots");
    assert_abort_reason(&outside_missing_ocr_response, "path_outside_allowed_roots");
    let outside_existing_message = outside_existing_ocr_response
        .pointer("/error/message")
        .expect("existing outside-root OCR dir error missing /error/message");
    let outside_missing_message = outside_missing_ocr_response
        .pointer("/error/message")
        .expect("missing outside-root OCR dir error missing /error/message");
    assert_eq!(
        outside_existing_message, outside_missing_message,
        "existing and missing outside-root OCR dirs must be indistinguishable"
    );

    // Failure: traversal / outside-root path.
    let traversal = tool_call(
        &server,
        "diffspan_outbound_check",
        json!({"paths": ["../outside.txt"]}),
    );
    assert_error_code(&traversal, -32603);

    // Failure: sensitive files inside root are blocked with a stable reason.
    fs::write(root.join(".env"), "PLACEHOLDER=1\n").expect("write .env");
    fs::write(root.join("vault.dsvault"), b"vault-placeholder").expect("write vault");
    for sensitive in [".env", "vault.dsvault"] {
        let response = tool_call(
            &server,
            "diffspan_outbound_check",
            json!({"paths": [sensitive]}),
        );
        assert_error_code(&response, -32603);
        assert_abort_reason(&response, "sensitive_file_blocked");
    }
}

#[cfg(feature = "directory")]
#[test]
fn p8a_dup_positive_change_empty_and_boundary() {
    let tmp = TempDir::new("dup");
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).expect("create root");
    let server = make_server(&root, ToolProfile::FullCompatible14, None);

    let empty = successful_payload(&tool_call(&server, "diffspan_dup", json!({})));
    assert_eq!(field_u64(&empty, "group_count"), 0, "{empty}");
    assert!(field_bool(&empty, "complete"), "{empty}");
    assert_eq!(field_u64(&empty, "reclaimable_min_bytes"), 0, "{empty}");

    let payload_256 = vec![0xABu8; 256];
    fs::write(root.join("a.bin"), &payload_256).expect("write a.bin");
    fs::write(root.join("b.bin"), &payload_256).expect("write b.bin");

    let mut unique = vec![0x11u8; 256];
    unique[0] = 0xFF;
    unique[255] = 0x00;
    fs::write(root.join("unique.bin"), &unique).expect("write unique.bin");

    fs::create_dir_all(root.join(".git")).expect("create .git");
    let git_payload = vec![0x55u8; 128];
    fs::write(root.join(".git").join("copy1"), &git_payload).expect("write git copy1");
    fs::write(root.join(".git").join("copy2"), &git_payload).expect("write git copy2");

    let env_payload = b"PLACEHOLDER=1\n";
    fs::write(root.join(".env"), env_payload).expect("write .env");
    fs::write(root.join(".env.local"), env_payload).expect("write .env.local");

    let payload = successful_payload(&tool_call(&server, "diffspan_dup", json!({})));
    assert_eq!(field_u64(&payload, "group_count"), 1, "{payload}");
    assert_eq!(
        field_u64(&payload, "reclaimable_copy_count"),
        1,
        "{payload}"
    );
    assert!(
        field_u64(&payload, "reclaimable_min_bytes") > 0,
        "{payload}"
    );
    assert!(field_bool(&payload, "complete"), "{payload}");

    let groups = payload
        .get("groups")
        .unwrap_or_else(|| panic!("missing groups in payload: {payload}"));
    let groups_text = serde_json::to_string(groups).expect("serialize groups");
    assert!(
        !groups_text.contains(".git"),
        "ignored .git directory leaked into groups: {groups_text}"
    );
    assert!(
        !groups_text.contains(".env"),
        "ignored secret files leaked into groups: {groups_text}"
    );

    // Input change: break the duplicate pair.
    let mut modified = payload_256.clone();
    modified[0] ^= 0xFF;
    fs::write(root.join("b.bin"), &modified).expect("modify b.bin");
    let after_modify = successful_payload(&tool_call(&server, "diffspan_dup", json!({})));
    assert_eq!(field_u64(&after_modify, "group_count"), 0, "{after_modify}");

    // Input change: add a new matching copy.
    fs::write(root.join("c.bin"), &payload_256).expect("write c.bin");
    let after_insert = successful_payload(&tool_call(&server, "diffspan_dup", json!({})));
    assert_eq!(field_u64(&after_insert, "group_count"), 1, "{after_insert}");

    // Failure: outside root / `..` traversal.
    let traversal = tool_call(&server, "diffspan_dup", json!({"path": "../outside"}));
    assert_error_code(&traversal, -32603);
    let outside_dir = tmp.path().join("outside_dup");
    fs::create_dir_all(&outside_dir).expect("create outside_dup");
    let outside_abs = tool_call(
        &server,
        "diffspan_dup",
        json!({"path": outside_dir.to_string_lossy().to_string()}),
    );
    assert_error_code(&outside_abs, -32603);
}

#[cfg(feature = "directory")]
#[test]
fn p8a_search_authorized_whitelist_zero_ghost_and_change() {
    let tmp = TempDir::new("search");
    let base = tmp.path();
    let allowed_root = base.join("allowed_root");
    let outside_dir = base.join("outside_dir");
    fs::create_dir_all(&allowed_root).expect("create allowed_root");
    fs::create_dir_all(&outside_dir).expect("create outside_dir");

    // Missing state_dir configuration.
    let server_without_state = make_server(&allowed_root, ToolProfile::FullCompatible14, None);
    let missing_config = tool_call(
        &server_without_state,
        "diffspan_search",
        json!({"query": "needle"}),
    );
    assert_error_code(&missing_config, -32602);

    // Non-existent state_dir returns an empty result and is not created.
    let missing_state = base.join("state_never_created");
    assert!(!missing_state.exists());
    let server_with_missing_state = make_server(
        &allowed_root,
        ToolProfile::FullCompatible14,
        Some(&missing_state),
    );
    let missing_state_response = tool_call(
        &server_with_missing_state,
        "diffspan_search",
        json!({"query": "needle", "format": "json"}),
    );
    let missing_state_payload = successful_payload(&missing_state_response);
    assert_eq!(field_u64(&missing_state_payload, "hit_count"), 0);
    assert_eq!(missing_state_payload.get("hits"), Some(&json!([])));
    assert!(
        !missing_state.join("workspace_registry.json").exists()
            && !missing_state.join("fts5").exists(),
        "diffspan_search must not create search registry or fts5 indexes"
    );

    // Register and index both an authorized and an unauthorized project.
    let proj_in = allowed_root.join("proj_in");
    let proj_out = outside_dir.join("proj_out");
    fs::create_dir_all(&proj_in).expect("create proj_in");
    fs::create_dir_all(&proj_out).expect("create proj_out");
    fs::write(proj_in.join("doc.txt"), "needle_alpha_991 baseline\n").expect("write proj_in doc");
    fs::write(
        proj_out.join("secret_outside.txt"),
        "needle_alpha_991 outside\n",
    )
    .expect("write proj_out doc");

    let state_dir = base.join("state");
    #[allow(unused_mut)]
    let mut hub = WorkspaceSearchHub::open(&state_dir).expect("open workspace search hub");
    hub.register_project("proj_in", "Project In", &proj_in)
        .expect("register proj_in");
    hub.register_project("proj_out", "Project Out", &proj_out)
        .expect("register proj_out");
    hub.sync_project("proj_in", FtsSyncMode::ForceHashVerify)
        .expect("sync proj_in");
    hub.sync_project("proj_out", FtsSyncMode::ForceHashVerify)
        .expect("sync proj_out");

    let server = make_server(
        &allowed_root,
        ToolProfile::FullCompatible14,
        Some(&state_dir),
    );
    let response = tool_call(
        &server,
        "diffspan_search",
        json!({"query": "needle_alpha_991", "format": "json"}),
    );
    let payload = successful_payload(&response);
    let hits = payload
        .get("hits")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing hits array: {payload}"));
    let hit_count = field_u64(&payload, "hit_count");
    assert!(hit_count >= 1, "expected authorized search hits: {payload}");
    assert!(!hits.is_empty(), "expected non-empty hits: {payload}");
    for hit in hits {
        assert_eq!(
            hit.get("project_id").and_then(Value::as_str),
            Some("proj_in"),
            "unauthorized or unexpected hit: {hit}"
        );
        assert_ne!(
            hit.get("project_id").and_then(Value::as_str),
            Some("proj_out"),
            "outside project leaked into hits: {hit}"
        );
    }

    // Input change: update authorized content and re-index.
    fs::write(proj_in.join("doc.txt"), "needle_beta_772 updated\n").expect("update proj_in doc");
    hub.sync_project("proj_in", FtsSyncMode::ForceHashVerify)
        .expect("re-sync proj_in");
    let changed_response = tool_call(
        &server,
        "diffspan_search",
        json!({"query": "needle_beta_772", "format": "json"}),
    );
    let changed_payload = successful_payload(&changed_response);
    let changed_hits = changed_payload
        .get("hits")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing hits array after change: {changed_payload}"));
    assert!(
        field_u64(&changed_payload, "hit_count") >= 1,
        "{changed_payload}"
    );
    for hit in changed_hits {
        assert_eq!(
            hit.get("project_id").and_then(Value::as_str),
            Some("proj_in"),
            "unexpected project on changed hit: {hit}"
        );
    }

    // Removal: cascade-delete the project and verify there are zero ghosts.
    hub.remove_project_cascade("proj_in")
        .expect("remove proj_in cascade");
    let removed_response = tool_call(
        &server,
        "diffspan_search",
        json!({"query": "needle_beta_772", "format": "json"}),
    );
    let removed_payload = successful_payload(&removed_response);
    assert_eq!(
        field_u64(&removed_payload, "hit_count"),
        0,
        "{removed_payload}"
    );
    assert_eq!(removed_payload.get("hits"), Some(&json!([])));

    // Blank query is rejected.
    let blank = tool_call(&server, "diffspan_search", json!({"query": "   "}));
    assert_error_code(&blank, -32602);
}

#[cfg(feature = "directory")]
fn assert_error_in(response: &Value, expected: &[i64]) {
    let code = error_code(response);
    assert!(
        code.map(|value| expected.contains(&value)).unwrap_or(false),
        "expected JSON-RPC error in {expected:?}, got: {response}"
    );
}

#[cfg(feature = "directory")]
fn quarantine_list(server: &TestServer) -> Value {
    let response = tool_call(server, "diffspan_quarantine", json!({"action": "list"}));
    successful_payload(&response)
}

#[cfg(feature = "directory")]
#[test]
fn p8a_quarantine_lifecycle_confirm_token_and_mixed_dir_lock() {
    let tmp = TempDir::new("quarantine");
    let root = tmp.path().join("root");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&root).expect("create root");
    let server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));

    // Empty list boundary.
    let empty = quarantine_list(&server);
    assert_eq!(field_u64(&empty, "active_count"), 0, "{empty}");

    // Duplicate pair large enough for the reclaimable-candidate classifier.
    let payload_2k = vec![0x5Au8; 2048];
    fs::write(root.join("a_copy.bin"), &payload_2k).expect("write a_copy.bin");
    fs::write(root.join("b_copy.bin"), &payload_2k).expect("write b_copy.bin");

    // Mixed cache/work-product directory must never be quarantined wholesale.
    let target = root.join("target");
    fs::create_dir_all(&target).expect("create target");
    fs::write(target.join("tmp.o"), vec![0x33u8; 512]).expect("write tmp.o");
    fs::write(target.join("report.docx"), build_docx_with_hidden_comment())
        .expect("write report.docx");

    // Preview is read-only and leaves the candidate on disk.
    let preview = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "preview_stage", "paths": ["b_copy.bin"]}),
    );
    let preview_payload = successful_payload(&preview);
    assert!(
        field_bool(&preview_payload, "read_only"),
        "preview_stage must be read-only: {preview_payload}"
    );
    assert!(
        root.join("b_copy.bin").exists(),
        "preview_stage must not move the candidate"
    );

    // Staging requires explicit confirmation.
    let stage_missing_confirm = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "stage", "paths": ["b_copy.bin"]}),
    );
    assert_error_code(&stage_missing_confirm, -32602);
    assert_abort_reason(&stage_missing_confirm, "confirmation_required");
    assert!(root.join("b_copy.bin").exists());

    let staged = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "stage",
            "paths": ["b_copy.bin"],
            "confirm": true,
        }),
    );
    let staged_payload = successful_payload(&staged);
    assert_eq!(
        staged_payload["read_only"],
        json!(false),
        "{staged_payload}"
    );
    assert_eq!(staged_payload["mutated"], json!(true), "{staged_payload}");
    assert_eq!(
        staged_payload.pointer("/metrics/read_only"),
        Some(&json!(false)),
        "{staged_payload}"
    );
    assert!(
        !root.join("b_copy.bin").exists(),
        "confirmed stage must move b_copy.bin out of root"
    );

    let listed_once = quarantine_list(&server);
    assert_eq!(field_u64(&listed_once, "active_count"), 1, "{listed_once}");

    // Restore also requires explicit confirmation.
    let restore_missing_confirm =
        tool_call(&server, "diffspan_quarantine", json!({"action": "restore"}));
    assert_error_code(&restore_missing_confirm, -32602);
    assert_abort_reason(&restore_missing_confirm, "confirmation_required");

    let restored = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "restore", "confirm": true}),
    );
    let restored_payload = successful_payload(&restored);
    assert_eq!(
        restored_payload["read_only"],
        json!(false),
        "{restored_payload}"
    );
    assert_eq!(
        restored_payload["mutated"],
        json!(true),
        "{restored_payload}"
    );
    assert_eq!(
        restored_payload.pointer("/metrics/read_only"),
        Some(&json!(false)),
        "{restored_payload}"
    );
    let restored_bytes = fs::read(root.join("b_copy.bin")).expect("read restored b_copy.bin");
    assert_eq!(
        restored_bytes, payload_2k,
        "restored bytes must be identical"
    );

    // Re-stage, then exercise the two-step purge token flow.
    let restaged = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "stage",
            "paths": ["b_copy.bin"],
            "confirm": true,
        }),
    );
    let _ = successful_payload(&restaged);
    assert!(!root.join("b_copy.bin").exists());

    let preview_purge = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "preview_purge"}),
    );
    let preview_purge_payload = successful_payload(&preview_purge);
    let token = preview_purge_payload
        .get("confirmation_token")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing confirmation_token: {preview_purge_payload}"))
        .to_owned();
    assert!(!token.is_empty(), "confirmation_token must be non-empty");

    let preview_purge_json = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "preview_purge", "format": "json"}),
    );
    let preview_purge_json_result = preview_purge_json
        .get("result")
        .unwrap_or_else(|| panic!("missing result: {preview_purge_json}"));
    let preview_purge_json_text = preview_purge_json_result
        .pointer("/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing JSON content text: {preview_purge_json}"));
    let parsed_preview_purge: Value = serde_json::from_str(preview_purge_json_text)
        .expect("preview_purge JSON content text must be valid JSON");
    assert_eq!(
        parsed_preview_purge, preview_purge_json_result["structuredContent"],
        "content text must equal structuredContent"
    );
    let json_token = parsed_preview_purge
        .get("confirmation_token")
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            panic!("missing confirmation_token in parsed JSON: {parsed_preview_purge}")
        });
    assert!(
        !json_token.is_empty(),
        "confirmation_token must be non-empty"
    );
    assert_ne!(
        json_token, "[REDACTED]",
        "confirmation_token must not be redacted"
    );
    assert_eq!(
        parsed_preview_purge["confirmation_token"],
        preview_purge_json_result["structuredContent"]["confirmation_token"]
    );

    for read_only_payload in [&empty, &preview_payload, &preview_purge_payload] {
        assert_eq!(
            read_only_payload["read_only"],
            json!(true),
            "{read_only_payload}"
        );
        assert_eq!(
            read_only_payload["preview_only"],
            json!(true),
            "{read_only_payload}"
        );
        assert_eq!(
            read_only_payload["no_files_modified"],
            json!(true),
            "{read_only_payload}"
        );
    }

    let still_listed = quarantine_list(&server);
    assert_eq!(
        field_u64(&still_listed, "active_count"),
        1,
        "preview_purge must not delete entries: {still_listed}"
    );

    let purge_missing_confirm = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "purge", "confirmation_token": token}),
    );
    assert_error_code(&purge_missing_confirm, -32602);
    assert_abort_reason(&purge_missing_confirm, "confirmation_required");

    let purge_wrong_token = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "purge",
            "confirm": true,
            "confirmation_token": "wrong-token",
        }),
    );
    assert_error_code(&purge_wrong_token, -32603);
    let after_wrong_token = quarantine_list(&server);
    assert_eq!(
        field_u64(&after_wrong_token, "active_count"),
        1,
        "entry must remain after a mismatched purge token: {after_wrong_token}"
    );

    // B-3: entry-level errors must not modify files.
    let purge_nonexistent_entry = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "purge",
            "confirm": true,
            "confirmation_token": token.clone(),
            "entry_ids": ["nonexistent_entry.bin"],
        }),
    );
    assert_error_code(&purge_nonexistent_entry, -32603);
    assert_abort_reason(&purge_nonexistent_entry, "quarantine_entry_not_found");
    assert_eq!(
        purge_nonexistent_entry.pointer("/error/data/no_files_modified"),
        Some(&json!(true)),
        "{purge_nonexistent_entry}"
    );

    let restore_escape_entry = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "restore",
            "confirm": true,
            "entry_ids": ["../escape.bin"],
        }),
    );
    assert_error_code(&restore_escape_entry, -32603);
    assert_eq!(
        restore_escape_entry.pointer("/error/data/no_files_modified"),
        Some(&json!(true)),
        "{restore_escape_entry}"
    );

    let purged = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "purge",
            "confirm": true,
            "confirmation_token": token,
        }),
    );
    let purged_payload = successful_payload(&purged);
    assert_eq!(
        purged_payload["read_only"],
        json!(false),
        "{purged_payload}"
    );
    assert_eq!(purged_payload["mutated"], json!(true), "{purged_payload}");
    assert_eq!(
        purged_payload.pointer("/metrics/read_only"),
        Some(&json!(false)),
        "{purged_payload}"
    );
    let receipt = purged_payload
        .get("receipt")
        .unwrap_or_else(|| panic!("purge payload missing receipt: {purged_payload}"));
    let total_bytes = receipt
        .get("total_bytes")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("receipt missing total_bytes: {receipt}"));
    assert!(
        total_bytes > 0,
        "expected total_bytes > 0, got {total_bytes}"
    );
    let metrics = receipt
        .get("space_release_metrics")
        .unwrap_or_else(|| panic!("receipt missing space_release_metrics: {receipt}"));
    let deleted_logical = metrics
        .get("deleted_logical_bytes")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("metrics missing deleted_logical_bytes: {metrics}"));
    assert!(
        deleted_logical > 0,
        "expected deleted_logical_bytes > 0, got {deleted_logical}"
    );
    assert!(
        metrics.get("freed_allocated_bytes").is_some(),
        "metrics missing freed_allocated_bytes: {metrics}"
    );

    let after_purge = quarantine_list(&server);
    assert_eq!(
        field_u64(&after_purge, "active_count"),
        0,
        "purge must remove active entries: {after_purge}"
    );

    // Mixed directory lock: never stage a directory with protected contents.
    let mixed_stage = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "stage", "paths": ["target"], "confirm": true}),
    );
    assert_error_code(&mixed_stage, -32603);
    assert!(
        root.join("target").join("report.docx").exists(),
        "protected report.docx must remain untouched"
    );

    // Path escapes are rejected.
    let traversal = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "stage",
            "paths": ["../escape"],
            "confirm": true,
        }),
    );
    assert_error_in(&traversal, &[-32602, -32603]);

    let outside_root = tmp.path().join("outside_root");
    fs::create_dir_all(&outside_root).expect("create outside_root");
    let root_override = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "preview_stage",
            "root": outside_root.to_string_lossy().to_string(),
            "paths": ["anything.bin"],
        }),
    );
    assert_error_in(&root_override, &[-32602, -32603]);
}

#[cfg(feature = "directory")]
fn value_as_revision(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

#[cfg(feature = "directory")]
fn preview_items(payload: &Value) -> Vec<Value> {
    for pointer in ["/preview/items", "/items", "/preview/entries", "/entries"] {
        if let Some(items) = payload.pointer(pointer).and_then(Value::as_array) {
            return items.clone();
        }
    }
    Vec::new()
}

#[cfg(feature = "directory")]
fn extract_destination_revision(payload: &Value) -> Option<String> {
    let items = preview_items(payload);
    for item in &items {
        if let Some(value) = item.get("destination_revision") {
            if let Some(revision) = value_as_revision(value) {
                return Some(revision);
            }
        }
    }
    for item in &items {
        for key in [
            "current_revision",
            "existing_revision",
            "dest_revision",
            "revision",
        ] {
            if let Some(value) = item.get(key) {
                if let Some(revision) = value_as_revision(value) {
                    return Some(revision);
                }
            }
        }
    }
    for pointer in [
        "/destination_revision",
        "/preview/destination_revision",
        "/preview/current_revision",
    ] {
        if let Some(value) = payload.pointer(pointer) {
            if let Some(revision) = value_as_revision(value) {
                return Some(revision);
            }
        }
    }
    None
}

#[cfg(feature = "directory")]
fn preview_flags_conflict(payload: &Value) -> bool {
    if payload
        .get("blocked")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || payload
            .pointer("/preview/blocked")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || payload
            .get("conflict")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || payload
            .get("has_conflicts")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return true;
    }
    let items = preview_items(payload);
    items.iter().any(|item| {
        item.get("conflict").and_then(Value::as_bool) == Some(true)
            || item.get("blocked").and_then(Value::as_bool) == Some(true)
            || item.get("destination_exists").and_then(Value::as_bool) == Some(true)
            || item.get("overwrite").and_then(Value::as_bool) == Some(true)
            || item
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|status| {
                    let lowered = status.to_ascii_lowercase();
                    lowered.contains("conflict") || lowered.contains("overwrite")
                })
            || item
                .get("destination_revision")
                .and_then(value_as_revision)
                .is_some_and(|revision| !revision.is_empty())
    })
}

#[cfg(feature = "directory")]
#[test]
fn p8a_restore_anchors_preview_apply_and_revision_guard() {
    let tmp = TempDir::new("restore");
    let allowed_root = tmp.path().join("allowed_root");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&allowed_root).expect("create allowed_root");
    let server = make_server(
        &allowed_root,
        ToolProfile::FullCompatible14,
        Some(&state_dir),
    );

    // Empty anchor list boundary.
    let empty = successful_payload(&tool_call(
        &server,
        "diffspan_restore",
        json!({"action": "list_anchors"}),
    ));
    assert_eq!(field_u64(&empty, "count"), 0, "{empty}");
    assert_eq!(empty.get("anchors"), Some(&json!([])));

    // Create a manual anchor over v1 content.
    let src_dir = allowed_root.join("src_dir");
    fs::create_dir_all(&src_dir).expect("create src_dir");
    let original = "v1 original content\n";
    fs::write(src_dir.join("hello.txt"), original).expect("write hello v1");
    let mut hub = WorkspaceSearchHub::open(&state_dir).expect("open hub");
    hub.register_project("proj-demo", "demo", &src_dir)
        .expect("register proj-demo");
    let _ = UnifiedTimeMachine::load_or_default(&state_dir).create_manual_anchor(
        "proj-demo",
        "demo",
        "v1",
        &src_dir,
        1_700_000_000_000,
    );

    let listed = successful_payload(&tool_call(
        &server,
        "diffspan_restore",
        json!({"action": "list_anchors"}),
    ));
    assert_eq!(field_u64(&listed, "count"), 1, "{listed}");
    let anchors = listed
        .get("anchors")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing anchors array: {listed}"));
    assert_eq!(anchors.len(), 1, "{listed}");
    let anchor_id = anchors[0]
        .get("anchor_id")
        .or_else(|| anchors[0].get("id"))
        .and_then(value_as_revision)
        .unwrap_or_else(|| panic!("anchor record missing anchor_id: {}", anchors[0]));

    let dest_clean = allowed_root.join("dest_clean");

    // Clean preview does not write the destination.
    let clean_preview = successful_payload(&tool_call(
        &server,
        "diffspan_restore",
        json!({
            "action": "preview",
            "anchor_id": anchor_id,
            "dest": "dest_clean",
        }),
    ));
    let clean_blocked = clean_preview
        .get("blocked")
        .or_else(|| clean_preview.pointer("/preview/blocked"))
        .and_then(Value::as_bool);
    assert_eq!(
        clean_blocked,
        Some(false),
        "clean restore preview should not be blocked: {clean_preview}"
    );
    assert!(
        !dest_clean.join("hello.txt").exists(),
        "preview must not create destination files"
    );

    // Apply requires explicit confirmation.
    let apply_missing_confirm = tool_call(
        &server,
        "diffspan_restore",
        json!({
            "action": "apply",
            "anchor_id": anchor_id,
            "dest": "dest_clean",
        }),
    );
    assert_error_code(&apply_missing_confirm, -32602);
    assert_abort_reason(&apply_missing_confirm, "confirmation_required");
    assert!(!dest_clean.join("hello.txt").exists());

    let applied = tool_call(
        &server,
        "diffspan_restore",
        json!({
            "action": "apply",
            "anchor_id": anchor_id,
            "dest": "dest_clean",
            "confirm": true,
        }),
    );
    let applied_payload = successful_payload(&applied);
    assert_eq!(
        applied_payload["read_only"],
        json!(false),
        "{applied_payload}"
    );
    assert_eq!(applied_payload["mutated"], json!(true), "{applied_payload}");
    assert_eq!(
        applied_payload.pointer("/metrics/read_only"),
        Some(&json!(false)),
        "{applied_payload}"
    );
    assert_eq!(
        fs::read_to_string(dest_clean.join("hello.txt")).expect("read applied hello.txt"),
        original
    );

    // Overwrite conflict: the destination now has a newer edit.
    let newer = "v2 newer edit\n";
    fs::write(dest_clean.join("hello.txt"), newer).expect("write v2 edit");

    let conflict_preview = successful_payload(&tool_call(
        &server,
        "diffspan_restore",
        json!({
            "action": "preview",
            "anchor_id": anchor_id,
            "dest": "dest_clean",
        }),
    ));
    let destination_revision = conflict_preview
        .pointer("/conflict_revisions/hello.txt")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| extract_destination_revision(&conflict_preview))
        .unwrap_or_else(|| panic!("preview did not expose conflict revision: {conflict_preview}"));
    assert!(
        !destination_revision.is_empty(),
        "destination_revision must be non-empty: {conflict_preview}"
    );
    assert!(
        preview_flags_conflict(&conflict_preview),
        "expected preview to surface overwrite conflict/blocking: {conflict_preview}"
    );

    // Apply without expected_revisions is rejected and does not clobber v2.
    let apply_no_revisions = tool_call(
        &server,
        "diffspan_restore",
        json!({
            "action": "apply",
            "anchor_id": anchor_id,
            "dest": "dest_clean",
            "confirm": true,
        }),
    );
    assert_error_code(&apply_no_revisions, -32603);
    assert_eq!(
        fs::read_to_string(dest_clean.join("hello.txt")).expect("read v2 after rejected apply"),
        newer
    );

    // Apply with a stale/wrong revision is rejected and does not clobber v2.
    let apply_wrong_revision = tool_call(
        &server,
        "diffspan_restore",
        json!({
            "action": "apply",
            "anchor_id": anchor_id,
            "dest": "dest_clean",
            "confirm": true,
            "expected_revisions": {"hello.txt": "wrong-rev"},
        }),
    );
    assert_error_code(&apply_wrong_revision, -32603);
    assert_eq!(
        fs::read_to_string(dest_clean.join("hello.txt")).expect("read v2 after wrong revision"),
        newer
    );

    // Apply with the exact destination revision restores v1.
    let apply_matching_revision = tool_call(
        &server,
        "diffspan_restore",
        json!({
            "action": "apply",
            "anchor_id": anchor_id,
            "dest": "dest_clean",
            "confirm": true,
            "expected_revisions": {"hello.txt": destination_revision},
        }),
    );
    let _ = successful_payload(&apply_matching_revision);
    assert_eq!(
        fs::read_to_string(dest_clean.join("hello.txt")).expect("read restored v1"),
        original
    );

    // Security: destinations outside the allowed root or containing `..` are rejected.
    let outside_dest = tmp.path().join("outside_dest");
    fs::create_dir_all(&outside_dest).expect("create outside_dest");
    for dest in [
        "../outside_dest".to_owned(),
        outside_dest.to_string_lossy().to_string(),
    ] {
        let escaped = tool_call(
            &server,
            "diffspan_restore",
            json!({
                "action": "preview",
                "anchor_id": anchor_id,
                "dest": dest,
            }),
        );
        assert_error_code(&escaped, -32603);

        let escaped_apply = tool_call(
            &server,
            "diffspan_restore",
            json!({
                "action": "apply",
                "anchor_id": anchor_id,
                "dest": dest,
                "confirm": true,
                "expected_revisions": {"hello.txt": "whatever"},
            }),
        );
        assert_error_code(&escaped_apply, -32603);
    }
}

fn p8a_result_payload(response: &Value) -> Value {
    for pointer in ["/result/structuredContent", "/result/structured_content"] {
        if let Some(value) = response.pointer(pointer).filter(|value| !value.is_null()) {
            return value.clone();
        }
    }
    let text = response
        .pointer("/result/content/0/text")
        .and_then(Value::as_str);
    if let Some(parsed) = text.and_then(|text| serde_json::from_str::<Value>(text).ok()) {
        return parsed;
    }
    response
        .get("result")
        .cloned()
        .unwrap_or_else(|| response.clone())
}

#[test]
fn p8a_storage_error_and_redacted_outputs_never_leak_host_paths() {
    let tmp = TempDir::new("redact_paths");
    let root = tmp.path().join("root");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&root).expect("create root");
    fs::write(root.join("single_file.txt"), b"single file body\n").expect("write single file");
    let root_text = root.to_string_lossy().into_owned();
    let server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));

    let storage_response = tool_call(
        &server,
        "diffspan_storage",
        json!({"path": "single_file.txt", "redact_paths": true}),
    );
    assert_error_code(&storage_response, -32602);
    let storage_serialized = storage_response.to_string();
    assert!(
        !storage_serialized.contains(&root_text),
        "storage error leaked host root: {storage_serialized}"
    );
    assert!(!storage_serialized.contains(r"\\?\"));
    assert!(!storage_serialized.contains("//?/"));

    let forced_storage_response = tool_call(
        &server,
        "diffspan_storage",
        json!({"path": "single_file.txt", "redact_paths": false}),
    );
    assert_error_code(&forced_storage_response, -32602);
    let forced_storage_serialized = forced_storage_response.to_string();
    assert!(
        !forced_storage_serialized.contains(&root_text),
        "forced redaction storage error leaked host root: {forced_storage_serialized}"
    );
    assert!(!forced_storage_serialized.contains(r"\\?\"));
    assert!(!forced_storage_serialized.contains("//?/"));

    let secret = ["sk", "_", "live", "_", "1122334455", "aabbccddeeff"].concat();
    fs::write(
        root.join("secret_note.txt"),
        format!("OUTBOUND_API_KEY={secret}\n"),
    )
    .expect("write secret note");
    let outbound_response = tool_call(
        &server,
        "diffspan_outbound_check",
        json!({"paths": ["secret_note.txt"], "redact_paths": true}),
    );
    let outbound_payload = p8a_result_payload(&outbound_response);
    assert_eq!(
        outbound_payload.get("ok").and_then(Value::as_bool),
        Some(false),
        "outbound check payload: {outbound_payload}"
    );
    assert_eq!(
        outbound_payload.get("passed").and_then(Value::as_bool),
        Some(false),
        "outbound check payload: {outbound_payload}"
    );
    assert_eq!(
        outbound_payload.get("gate_passed").and_then(Value::as_bool),
        Some(false),
        "outbound check payload: {outbound_payload}"
    );
    let is_error = outbound_response
        .pointer("/result/isError")
        .or_else(|| outbound_response.pointer("/result/is_error"))
        .and_then(Value::as_bool);
    assert_eq!(
        is_error,
        Some(true),
        "outbound response: {outbound_response}"
    );
    let outbound_serialized = outbound_response.to_string();
    assert!(!outbound_serialized.contains(&root_text));
    assert!(!outbound_serialized.contains(r"\\?\"));
    assert!(!outbound_serialized.contains("//?/"));
    assert!(!outbound_serialized.contains(&secret));

    #[cfg(feature = "directory")]
    {
        for forced_tool in ["diffspan_storage", "diffspan_cleanup"] {
            let forced_response = tool_call(
                &server,
                forced_tool,
                json!({"redact_paths": false, "format": "json"}),
            );
            assert!(
                forced_response.get("error").is_none(),
                "`{forced_tool}` must not fail when redact_paths is false: {forced_response}"
            );
            let forced_payload = p8a_result_payload(&forced_response);
            assert_eq!(
                forced_payload.get("redact_paths"),
                Some(&json!(true)),
                "`{forced_tool}` payload: {forced_payload}"
            );
            assert_eq!(
                forced_payload.get("redact_paths_enforced"),
                Some(&json!(true)),
                "`{forced_tool}` payload: {forced_payload}"
            );
            let forced_serialized = forced_response.to_string();
            assert!(!forced_serialized.contains(&root_text));
            assert!(!forced_serialized.contains(r"\\?\"));
            assert!(!forced_serialized.contains("//?/"));
        }

        let redacted = tool_call(
            &server,
            "diffspan_dup",
            json!({"redact_paths": true, "format": "json"}),
        );
        let redacted_serialized = redacted.to_string();
        assert!(!redacted_serialized.contains(&root_text));
        assert!(!redacted_serialized.contains("//?/"));
        assert!(!redacted_serialized.contains(r"\\?\"));

        let raw = tool_call(
            &server,
            "diffspan_dup",
            json!({"redact_paths": false, "format": "json"}),
        );
        let raw_payload = p8a_result_payload(&raw);
        let raw_root = raw_payload
            .get("root")
            .and_then(Value::as_str)
            .expect("dup payload includes root");
        assert!(!raw_root.starts_with("//?/"));
        assert!(!raw_root.starts_with(r"\\?\"));
    }
}

#[cfg(feature = "directory")]
#[test]
fn p8a_search_fails_closed_on_corrupt_pending_removals() {
    let tmp = TempDir::new("corrupt_pending");
    let root = tmp.path().join("root");
    let proj_in = root.join("proj_in");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&proj_in).expect("create project root");
    fs::create_dir_all(&state_dir).expect("create state dir");
    fs::write(proj_in.join("note.txt"), b"hello searchable world\n").expect("write note");

    {
        let mut hub = WorkspaceSearchHub::open(&state_dir).expect("open hub");
        hub.register_project("proj_in", "Project In", &proj_in)
            .expect("register project");
        hub.sync_project("proj_in", FtsSyncMode::ForceHashVerify)
            .expect("sync index");
    }
    fs::write(state_dir.join("pending_removals.json"), "{broken")
        .expect("write corrupt pending removals");

    let server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));
    let response = tool_call(&server, "diffspan_search", json!({"query": "hello"}));
    assert_error_code(&response, -32603);
    assert_abort_reason(&response, "pending_removals_unreadable");
}

#[cfg(feature = "directory")]
#[test]
fn p8a_quarantine_restore_requires_expected_revisions_when_target_occupied() {
    let tmp = TempDir::new("restore_occupied");
    let root = tmp.path().join("root");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&root).expect("create root");
    let v1 = vec![0x5Au8; 2048];
    fs::write(root.join("a_copy.bin"), &v1).expect("write a_copy");
    fs::write(root.join("b_copy.bin"), &v1).expect("write b_copy");
    let server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));

    let stage_response = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "stage",
            "paths": ["b_copy.bin"],
            "confirm": true
        }),
    );
    assert!(
        stage_response.get("error").is_none(),
        "stage should succeed: {stage_response}"
    );
    assert!(!root.join("b_copy.bin").exists());

    let v2: &[u8] = b"brand-new-v2-user-work-bytes\n";
    fs::write(root.join("b_copy.bin"), v2).expect("write v2 at occupied target");

    let blocked = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "restore",
            "paths": ["b_copy.bin"],
            "confirm": true
        }),
    );
    assert_error_code(&blocked, -32603);
    assert_abort_reason(&blocked, "restore_target_occupied");
    assert_eq!(
        blocked
            .pointer("/error/data/no_files_modified")
            .and_then(Value::as_bool),
        Some(true),
        "blocked restore should report no_files_modified: {blocked}"
    );
    assert_eq!(
        fs::read(root.join("b_copy.bin"))
            .expect("read v2")
            .as_slice(),
        v2
    );

    let expected_revision = ContentRevision::of_bytes(v2).as_str().to_string();
    let restored = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "restore",
            "paths": ["b_copy.bin"],
            "confirm": true,
            "expected_revisions": {"b_copy.bin": expected_revision}
        }),
    );
    assert!(
        restored.get("error").is_none(),
        "restore with expected revisions should succeed: {restored}"
    );
    let restored_payload = p8a_result_payload(&restored);
    assert_eq!(
        restored_payload.get("read_only").and_then(Value::as_bool),
        Some(false),
        "restore payload: {restored_payload}"
    );
    assert_eq!(
        restored_payload.get("mutated").and_then(Value::as_bool),
        Some(true),
        "restore payload: {restored_payload}"
    );
    assert_eq!(
        fs::read(root.join("b_copy.bin")).expect("read restored"),
        v1
    );
}

#[cfg(feature = "directory")]
#[test]
fn p8a_restore_rejects_outside_sandbox_anchors_and_corrupt_time_machine() {
    let tmp = TempDir::new("restore_sandbox");
    let allowed_root = tmp.path().join("allowed");
    let outside_proj = tmp.path().join("outside");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&allowed_root).expect("create allowed root");
    fs::create_dir_all(&outside_proj).expect("create outside project");
    fs::create_dir_all(&state_dir).expect("create state dir");
    fs::write(
        outside_proj.join("secret_outside.txt"),
        b"outside sandbox secret\n",
    )
    .expect("write outside secret");

    {
        let mut hub = WorkspaceSearchHub::open(&state_dir).expect("open hub");
        hub.register_project("proj-outside", "outside", &outside_proj)
            .expect("register outside project");
    }

    let outside_anchor_id = {
        let mut tm = UnifiedTimeMachine::load_or_default(&state_dir);
        let outside_anchor = tm
            .create_manual_anchor(
                "proj-outside",
                "outside",
                "v1",
                &outside_proj,
                1_700_000_000_000,
            )
            .expect("create outside anchor");
        let _unregistered_anchor = tm
            .create_manual_anchor(
                "proj-unregistered",
                "unregistered",
                "v1",
                &outside_proj,
                1_700_000_000_001,
            )
            .expect("create unregistered anchor");
        outside_anchor.id
    };

    let server = make_server(
        &allowed_root,
        ToolProfile::FullCompatible14,
        Some(&state_dir),
    );
    let list_response = tool_call(
        &server,
        "diffspan_restore",
        json!({"action": "list_anchors"}),
    );
    assert!(
        list_response.get("error").is_none(),
        "list_anchors should succeed: {list_response}"
    );
    let list_payload = p8a_result_payload(&list_response);
    assert_eq!(
        list_payload.get("count").and_then(Value::as_u64),
        Some(0),
        "no anchors should be visible across sandbox: {list_payload}"
    );
    assert_eq!(
        list_payload
            .get("anchors")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0),
        "anchors must be empty: {list_payload}"
    );

    for action in ["preview", "apply"] {
        let response = tool_call(
            &server,
            "diffspan_restore",
            json!({
                "action": action,
                "anchor_id": outside_anchor_id.clone(),
                "dest": "exfil_dest",
                "confirm": true
            }),
        );
        assert_error_code(&response, -32603);
        assert_abort_reason(&response, "anchor_outside_allowed_roots");
        assert_eq!(
            response
                .pointer("/error/data/no_files_modified")
                .and_then(Value::as_bool),
            Some(true),
            "{action} should report no_files_modified: {response}"
        );
        assert!(!allowed_root.join("exfil_dest").exists());
    }

    let corrupt_tmp = TempDir::new("corrupt_tm");
    let corrupt_root = corrupt_tmp.path().join("root");
    let corrupt_state = corrupt_tmp.path().join("state");
    fs::create_dir_all(&corrupt_root).expect("create corrupt root");
    fs::create_dir_all(&corrupt_state).expect("create corrupt state");
    fs::write(corrupt_state.join("time_machine.json"), "{").expect("write corrupt time machine");
    let corrupt_server = make_server(
        &corrupt_root,
        ToolProfile::FullCompatible14,
        Some(&corrupt_state),
    );
    let corrupt_response = tool_call(
        &corrupt_server,
        "diffspan_restore",
        json!({"action": "list_anchors"}),
    );
    assert_error_code(&corrupt_response, -32603);
    assert_abort_reason(&corrupt_response, "time_machine_corrupt");
}

#[cfg(not(feature = "directory"))]
#[test]
fn p8a_directory_tools_return_feature_disabled_without_directory() {
    let tmp = TempDir::new("feature_disabled");
    let root = tmp.path().join("root");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&root).expect("create root");
    let server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));

    let calls = [
        ("diffspan_dup", json!({})),
        ("diffspan_search", json!({"query": "hello"})),
        ("diffspan_quarantine", json!({"action": "list"})),
        ("diffspan_restore", json!({"action": "list_anchors"})),
    ];
    for (tool, arguments) in calls {
        let response = tool_call(&server, tool, arguments);
        assert_error_code(&response, -32603);
        assert_abort_reason(&response, "feature_disabled");
        assert_eq!(
            response
                .pointer("/error/data/feature")
                .and_then(Value::as_str),
            Some("directory"),
            "tool `{tool}` should report the missing directory feature: {response}"
        );
    }
}

#[cfg(feature = "directory")]
#[test]
fn p8a_quarantine_purge_ledger_write_failure_preserves_receipt_and_never_claims_no_files_modified()
{
    let tmp = TempDir::new("quarantine_purge_ledger_failure");
    let root = tmp.path().join("root");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&root).expect("create root");
    let duplicate_body = vec![b'q'; 2048];
    fs::write(root.join("a_copy.bin"), &duplicate_body).expect("write a_copy.bin");
    fs::write(root.join("b_copy.bin"), &duplicate_body).expect("write b_copy.bin");
    let server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));

    let stage_response = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "stage", "paths": ["b_copy.bin"], "confirm": true}),
    );
    assert!(
        stage_response.get("error").is_none(),
        "stage failed: {stage_response}"
    );

    let preview_response = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "preview_purge"}),
    );
    assert!(
        preview_response.get("error").is_none(),
        "preview_purge failed: {preview_response}"
    );
    let preview_payload = p8a_result_payload(&preview_response);
    assert!(preview_payload.pointer("/metrics/scanned_files").is_none());
    assert!(preview_payload
        .pointer("/metrics/dedup_saved_bytes")
        .is_none());
    assert!(preview_payload
        .pointer("/metrics/pre_pack_candidates")
        .is_none());
    assert!(preview_payload
        .pointer("/metrics/pre_pack_total_bytes")
        .is_none());
    let token = preview_payload
        .pointer("/confirmation_token")
        .and_then(Value::as_str)
        .expect("preview_purge returns confirmation_token")
        .to_owned();

    let ledger_path = state_dir.join("savings_ledger.json");
    if ledger_path.is_file() {
        fs::remove_file(&ledger_path).expect("remove savings ledger file");
    }
    fs::create_dir_all(&ledger_path).expect("create blocking ledger dir");

    let purge_response = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "purge", "confirm": true, "confirmation_token": token}),
    );
    assert_error_code(&purge_response, -32603);
    assert_abort_reason(&purge_response, "ledger_write_failed");
    assert_eq!(
        purge_response.pointer("/error/data/no_files_modified"),
        Some(&json!(false))
    );
    assert_eq!(
        purge_response.pointer("/error/data/mutated"),
        Some(&json!(true))
    );
    assert!(
        purge_response
            .pointer("/error/data/ledger_warning")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "purge response: {purge_response}"
    );
    assert!(
        purge_response
            .pointer("/error/data/receipt/purged")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty()),
        "purge response: {purge_response}"
    );
    assert!(
        purge_response
            .pointer("/error/data/receipt/space_release_metrics/deleted_logical_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0,
        "purge response: {purge_response}"
    );
}

#[cfg(feature = "directory")]
#[test]
fn p8a_tight_budget_write_actions_never_report_no_files_modified_and_preserve_receipt() {
    let temp = TempDir::new("tight_budget_writes");
    let root = temp.path().join("tight-root");
    let state_dir = temp.path().join("tight-state");
    fs::create_dir_all(&root).expect("create root");
    fs::create_dir_all(&state_dir).expect("create state dir");

    let body = vec![b'x'; 2048];
    fs::write(root.join("a_copy.bin"), &body).expect("write a_copy.bin");
    fs::write(root.join("b_copy.bin"), &body).expect("write b_copy.bin");

    let tight = TestServer(std::cell::RefCell::new(
        StdioToolServer::with_bridge(
            root.clone(),
            512,
            vec![],
            ToolProfile::FullCompatible14,
            Some(state_dir.clone()),
        )
        .expect("tight server"),
    ));
    let server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));

    fn assert_post_mutation_budget_response(resp: &Value, label: &str) {
        assert_ne!(
            resp.pointer("/error/data/no_files_modified"),
            Some(&json!(true)),
            "{label} must never report no_files_modified=true: {resp}"
        );
        assert_ne!(
            resp.pointer("/result/structuredContent/no_files_modified"),
            Some(&json!(true)),
            "{label} must never report no_files_modified=true: {resp}"
        );
        if resp.get("error").is_some() {
            assert_error_code(resp, -32603);
            assert_abort_reason(resp, "response_budget_exceeded_after_mutation");
            assert_eq!(
                resp.pointer("/error/data/no_files_modified"),
                Some(&json!(false)),
                "{label}: {resp}"
            );
            assert_eq!(
                resp.pointer("/error/data/mutation_state"),
                Some(&json!("committed")),
                "{label}: {resp}"
            );
            assert!(
                resp.pointer("/error/data/receipt_summary")
                    .is_some_and(Value::is_object),
                "{label}: {resp}"
            );
        } else {
            let payload = successful_payload(resp);
            assert_eq!(payload["read_only"], json!(false), "{label}: {payload}");
            assert_eq!(payload["mutated"], json!(true), "{label}: {payload}");
        }
    }

    let stage_resp = tool_call(
        &tight,
        "diffspan_quarantine",
        json!({"action": "stage", "paths": ["b_copy.bin"], "confirm": true}),
    );
    assert!(
        !root.join("b_copy.bin").exists(),
        "stage must move b_copy.bin off disk: {stage_resp}"
    );
    assert_post_mutation_budget_response(&stage_resp, "stage");
    if stage_resp.get("error").is_some() {
        assert!(
            stage_resp
                .pointer("/error/data/receipt_summary/staged_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                >= 1,
            "stage receipt_summary: {stage_resp}"
        );
        assert!(
            stage_resp
                .pointer("/error/data/receipt_summary/total_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0,
            "stage receipt_summary: {stage_resp}"
        );
    }

    let preview_resp = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "preview_purge"}),
    );
    assert!(
        preview_resp.get("error").is_none(),
        "preview_purge failed: {preview_resp}"
    );
    let preview_payload = p8a_result_payload(&preview_resp);
    let token = preview_payload
        .pointer("/confirmation_token")
        .and_then(Value::as_str)
        .expect("preview_purge returns confirmation_token")
        .to_owned();

    let purge_resp = tool_call(
        &tight,
        "diffspan_quarantine",
        json!({"action": "purge", "confirm": true, "confirmation_token": token}),
    );

    let list_resp = tool_call(&server, "diffspan_quarantine", json!({"action": "list"}));
    let list_payload = p8a_result_payload(&list_resp);
    let active_count = list_payload
        .pointer("/active_count")
        .or_else(|| list_payload.pointer("/summary/active_count"))
        .and_then(Value::as_u64);
    assert_eq!(
        active_count,
        Some(0),
        "quarantine must be empty after purge: {list_resp}"
    );

    assert_post_mutation_budget_response(&purge_resp, "purge");
    if purge_resp.get("error").is_some() {
        assert!(
            purge_resp
                .pointer("/error/data/receipt_summary/deleted_logical_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0,
            "purge receipt_summary: {purge_resp}"
        );
    } else {
        let payload = successful_payload(&purge_resp);
        let deleted = payload
            .get("deleted_logical_bytes")
            .and_then(Value::as_u64)
            .or_else(|| {
                payload
                    .pointer("/receipt/space_release_metrics/deleted_logical_bytes")
                    .and_then(Value::as_u64)
            })
            .unwrap_or(0);
        assert!(deleted > 0, "purge deleted_logical_bytes: {purge_resp}");
    }

    let src_dir = root.join("src_tight");
    fs::create_dir_all(&src_dir).expect("create src_dir");
    fs::write(src_dir.join("hello.txt"), "tight-budget v1\n").expect("write hello.txt");

    let mut hub = WorkspaceSearchHub::open(&state_dir).expect("open hub");
    hub.register_project("proj-tight", "tight", &src_dir)
        .expect("register proj-tight");
    let anchor = UnifiedTimeMachine::load_or_default(&state_dir)
        .create_manual_anchor("proj-tight", "tight", "v1", &src_dir, 1_700_000_000_123)
        .expect("create anchor");

    let apply_resp = tool_call(
        &tight,
        "diffspan_restore",
        json!({
            "action": "apply",
            "anchor_id": anchor.id.clone(),
            "dest": "dest_tight",
            "confirm": true
        }),
    );
    assert_eq!(
        fs::read_to_string(root.join("dest_tight").join("hello.txt")).expect("read restored"),
        "tight-budget v1\n"
    );
    assert_post_mutation_budget_response(&apply_resp, "restore apply");
    if apply_resp.get("error").is_some() {
        assert_eq!(
            apply_resp
                .pointer("/error/data/receipt_summary/anchor_id")
                .and_then(Value::as_str),
            Some(anchor.id.as_str()),
            "restore apply receipt_summary: {apply_resp}"
        );
        assert!(
            apply_resp
                .pointer("/error/data/receipt_summary/restored_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                >= 1,
            "restore apply receipt_summary: {apply_resp}"
        );
    }
}

#[cfg(feature = "directory")]
fn p8a_b3_fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(feature = "directory")]
fn derive_cli_project_id(root: &Path) -> String {
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let raw = canonical.to_string_lossy().into_owned();
    let trimmed = if let Some(rest) = raw.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = raw.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else if let Some(rest) = raw.strip_prefix("//?/") {
        rest.to_string()
    } else {
        raw
    };
    let dir_name = canonical
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "root".to_string());
    let sanitized: String = dir_name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let trimmed_sanitized = sanitized.trim_matches('-');
    let label = if trimmed_sanitized.is_empty() {
        "root"
    } else {
        trimmed_sanitized
    };
    format!("proj-{label}-{:016x}", p8a_b3_fnv1a_64(trimmed.as_bytes()))
}

#[cfg(feature = "directory")]
fn p8a_b3_result_payload(resp: &Value) -> Option<Value> {
    if let Some(structured) = resp.pointer("/result/structuredContent") {
        return Some(structured.clone());
    }
    if let Some(text) = resp
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
    {
        if let Ok(parsed) = serde_json::from_str::<Value>(text) {
            return Some(parsed);
        }
    }
    let result = resp.get("result")?;
    if result.is_object() {
        Some(result.clone())
    } else {
        None
    }
}

#[cfg(feature = "directory")]
fn p8a_b3_find_key<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => {
            if let Some(found) = map.get(key) {
                return Some(found);
            }
            for entry in map.values() {
                if let Some(found) = p8a_b3_find_key(entry, key) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for entry in items {
                if let Some(found) = p8a_b3_find_key(entry, key) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(feature = "directory")]
fn p8a_b3_bool(payload: &Value, key: &str) -> Option<bool> {
    payload
        .get(key)
        .and_then(Value::as_bool)
        .or_else(|| p8a_b3_find_key(payload, key).and_then(Value::as_bool))
}

#[cfg(feature = "directory")]
fn p8a_b3_str<'a>(payload: &'a Value, key: &str) -> Option<&'a str> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .or_else(|| p8a_b3_find_key(payload, key).and_then(Value::as_str))
}

#[cfg(feature = "directory")]
fn p8a_b3_u64(payload: &Value, key: &str) -> Option<u64> {
    payload
        .get(key)
        .and_then(Value::as_u64)
        .or_else(|| p8a_b3_find_key(payload, key).and_then(Value::as_u64))
}

#[cfg(feature = "directory")]
fn p8a_b3_json_contains_string(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(text) => text == needle,
        Value::Array(items) => items
            .iter()
            .any(|item| p8a_b3_json_contains_string(item, needle)),
        Value::Object(map) => {
            map.contains_key(needle)
                || map
                    .values()
                    .any(|item| p8a_b3_json_contains_string(item, needle))
        }
        _ => false,
    }
}

#[cfg(feature = "directory")]
fn p8a_b3_json_contains_item(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(text) => {
            if text == needle {
                return true;
            }
            if let Some(prefix) = text.strip_suffix(needle) {
                return prefix.ends_with('/') || prefix.ends_with('\\');
            }
            false
        }
        Value::Array(items) => items
            .iter()
            .any(|item| p8a_b3_json_contains_item(item, needle)),
        Value::Object(map) => map
            .values()
            .any(|item| p8a_b3_json_contains_item(item, needle)),
        _ => false,
    }
}

#[cfg(feature = "directory")]
fn p8a_b3_json_has_true(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(map) => {
            if map.get(key).and_then(Value::as_bool) == Some(true) {
                return true;
            }
            map.values().any(|item| p8a_b3_json_has_true(item, key))
        }
        Value::Array(items) => items.iter().any(|item| p8a_b3_json_has_true(item, key)),
        _ => false,
    }
}

#[cfg(feature = "directory")]
fn p8a_b3_anchor_path(state_dir: &Path, anchor_id: &str) -> std::path::PathBuf {
    state_dir.join("anchors").join(format!("{anchor_id}.json"))
}

#[cfg(feature = "directory")]
fn p8a_b3_assert_anchor_root_path(state_dir: &Path, anchor_id: &str) {
    let path = p8a_b3_anchor_path(state_dir, anchor_id);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read anchor {}: {err}", path.display()));
    let value: Value = serde_json::from_str(&text).expect("parse anchor json");
    let root_path = value
        .get("root_path")
        .and_then(Value::as_str)
        .expect("anchor json must contain string root_path");
    assert!(!root_path.is_empty(), "anchor root_path must be non-empty");
    assert!(
        !root_path.contains("\\\\?\\"),
        "anchor root_path must not use a verbatim Windows prefix: {root_path}"
    );
    assert!(
        !root_path.contains("//?/"),
        "anchor root_path must not use a verbatim prefix: {root_path}"
    );
}

#[cfg(feature = "directory")]
fn p8a_b3_strip_anchor_root_path(state_dir: &Path, anchor_id: &str) {
    let path = p8a_b3_anchor_path(state_dir, anchor_id);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read anchor {}: {err}", path.display()));
    let mut value: Value = serde_json::from_str(&text).expect("parse anchor json");
    let object = value
        .as_object_mut()
        .expect("anchor json must be an object");
    assert!(
        object.remove("root_path").is_some(),
        "anchor json must contain root_path before stripping"
    );
    let stripped = serde_json::to_string_pretty(&value).expect("serialize legacy anchor json");
    fs::write(&path, stripped).expect("write legacy anchor json without root_path");
}

#[cfg(feature = "directory")]
fn p8a_b3_assert_outside_rejected(resp: &Value, label: &str) {
    assert_eq!(
        resp.pointer("/error/code").and_then(Value::as_i64),
        Some(-32603),
        "{label}: {resp}"
    );
    assert_eq!(
        resp.pointer("/error/data/abort_reason")
            .and_then(Value::as_str),
        Some("anchor_outside_allowed_roots"),
        "{label}: {resp}"
    );
    assert_eq!(
        resp.pointer("/error/data/no_files_modified")
            .and_then(Value::as_bool),
        Some(true),
        "{label}: {resp}"
    );
}

#[cfg(feature = "directory")]
fn p8a_b3_assert_committed_budget_error(resp: &Value, min_restored: u64, label: &str) {
    assert_eq!(
        resp.pointer("/error/code").and_then(Value::as_i64),
        Some(-32603),
        "{label}: {resp}"
    );
    assert_eq!(
        resp.pointer("/error/data/abort_reason")
            .and_then(Value::as_str),
        Some("response_budget_exceeded_after_mutation"),
        "{label}: {resp}"
    );
    assert_eq!(
        resp.pointer("/error/data/read_only")
            .and_then(Value::as_bool),
        Some(false),
        "{label}: {resp}"
    );
    assert_eq!(
        resp.pointer("/error/data/truncated")
            .and_then(Value::as_bool),
        Some(true),
        "{label}: {resp}"
    );
    assert_eq!(
        resp.pointer("/error/data/coverage_partial")
            .and_then(Value::as_bool),
        Some(true),
        "{label}: {resp}"
    );
    assert_eq!(
        resp.pointer("/error/data/no_files_modified")
            .and_then(Value::as_bool),
        Some(false),
        "{label}: {resp}"
    );
    assert_eq!(
        resp.pointer("/error/data/mutated").and_then(Value::as_bool),
        Some(true),
        "{label}: {resp}"
    );
    assert_eq!(
        resp.pointer("/error/data/mutation_state")
            .and_then(Value::as_str),
        Some("committed"),
        "{label}: {resp}"
    );
    let restored_count = resp
        .pointer("/error/data/receipt_summary/restored_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    assert!(
        restored_count >= min_restored,
        "{label}: restored_count {restored_count} < {min_restored}: {resp}"
    );
}

#[cfg(feature = "directory")]
fn p8a_b3_quarantine_contains_all(state_dir: &Path, candidates: &[&str]) -> bool {
    let root = state_dir.join("quarantine").join("quarantine");
    candidates.iter().all(|rel| root.join(rel).is_file())
}

#[cfg(feature = "directory")]
fn p8a_b3_stage_quarantine(
    server: &TestServer,
    state_dir: &Path,
    candidates: &[&str],
    master: Option<&str>,
) -> Value {
    let actions = [
        "stage",
        "quarantine",
        "apply",
        "stage_quarantine",
        "quarantine_duplicates",
    ];
    let candidate_keys = ["paths", "files", "candidates", "candidate_paths", "items"];
    let master_keys = [
        "keep",
        "master",
        "reference_path",
        "master_path",
        "keep_path",
    ];
    let mut attempts: Vec<Value> = Vec::new();

    for action in actions {
        let mut combined = serde_json::Map::new();
        combined.insert("action".to_string(), json!(action));
        combined.insert("confirm".to_string(), json!(true));
        for key in candidate_keys {
            combined.insert(key.to_string(), json!(candidates));
        }
        if candidates.len() == 1 {
            for key in ["path", "file", "candidate", "item"] {
                combined.insert(key.to_string(), json!(candidates[0]));
            }
        }
        if let Some(master) = master {
            for key in master_keys {
                combined.insert(key.to_string(), json!(master));
            }
        }
        attempts.push(Value::Object(combined));

        for key in candidate_keys {
            let mut single = serde_json::Map::new();
            single.insert("action".to_string(), json!(action));
            single.insert("confirm".to_string(), json!(true));
            single.insert(key.to_string(), json!(candidates));
            attempts.push(Value::Object(single.clone()));
            if let Some(master) = master {
                for master_key in ["keep", "master"] {
                    let mut with_master = single.clone();
                    with_master.insert(master_key.to_string(), json!(master));
                    attempts.push(Value::Object(with_master));
                }
            }
        }

        let mut bare = serde_json::Map::new();
        bare.insert("action".to_string(), json!(action));
        bare.insert("confirm".to_string(), json!(true));
        attempts.push(Value::Object(bare));
    }

    let mut fallback_ok: Option<Value> = None;
    let mut last_error: Option<Value> = None;
    for args in attempts {
        let resp = tool_call(server, "diffspan_quarantine", args);
        if resp.get("error").is_none() {
            if p8a_b3_quarantine_contains_all(state_dir, candidates) {
                return resp;
            }
            if fallback_ok.is_none() {
                fallback_ok = Some(resp);
            }
        } else {
            last_error = Some(resp);
        }
    }
    if let Some(resp) = fallback_ok {
        return resp;
    }
    panic!("unable to stage quarantine candidates {candidates:?}; last error: {last_error:?}");
}

#[cfg(feature = "directory")]
#[test]
fn m1_cli_to_mcp_anchor_interop_five_dir_classes_and_outside_root_rejection() {
    let temp = TempDir::new("p8a_m1_cli_mcp_interop");
    let names = [
        "proj_with_underscore",
        "proj-with-hyphen",
        "ProjUpperCase",
        "Proj With Space",
        "项目目录_中文",
    ];

    for (idx, name) in names.iter().enumerate() {
        let proj_dir = temp.path().join("allowed").join(name);
        let state_dir = temp.path().join("state").join(format!("dir_{idx}"));
        fs::create_dir_all(&proj_dir).expect("create project dir");
        fs::create_dir_all(&state_dir).expect("create state dir");
        let payload = format!("payload-for-{name}\n");
        fs::write(proj_dir.join("hello.txt"), payload.as_bytes()).expect("write hello.txt");

        let cli_pid = derive_cli_project_id(&proj_dir);
        let anchor_with_root = UnifiedTimeMachine::load_or_default(&state_dir)
            .create_manual_anchor(&cli_pid, name, "v1", &proj_dir, 1_700_000_000_123)
            .expect("create anchor with root_path");
        let anchor_legacy = UnifiedTimeMachine::load_or_default(&state_dir)
            .create_manual_anchor(&cli_pid, name, "v2", &proj_dir, 1_700_000_000_456)
            .expect("create legacy anchor");

        p8a_b3_assert_anchor_root_path(&state_dir, &anchor_with_root.id);
        p8a_b3_strip_anchor_root_path(&state_dir, &anchor_legacy.id);

        let server = make_server(&proj_dir, ToolProfile::FullCompatible14, Some(&state_dir));
        let list_resp = tool_call(
            &server,
            "diffspan_restore",
            json!({"action": "list_anchors"}),
        );
        assert!(
            list_resp.get("error").is_none(),
            "list_anchors failed for {name}: {list_resp}"
        );
        let list_payload =
            p8a_b3_result_payload(&list_resp).expect("list_anchors must return a JSON payload");
        let anchors = list_payload
            .get("anchors")
            .or_else(|| p8a_b3_find_key(&list_payload, "anchors"))
            .expect("list_anchors payload must contain anchors");
        assert!(
            anchors.is_array(),
            "anchors must be an array for {name}: {list_resp}"
        );
        assert!(
            p8a_b3_json_contains_string(anchors, &anchor_with_root.id),
            "anchor with root_path must be listed for {name}: {list_resp}"
        );
        assert!(
            p8a_b3_json_contains_string(anchors, &anchor_legacy.id),
            "legacy anchor without root_path must be listed for {name}: {list_resp}"
        );

        for anchor in [&anchor_with_root, &anchor_legacy] {
            let preview_resp = tool_call(
                &server,
                "diffspan_restore",
                json!({
                    "action": "preview",
                    "anchor_id": anchor.id.clone(),
                    "dest": "restored_check"
                }),
            );
            assert!(
                preview_resp.get("error").is_none(),
                "preview must succeed for {name} anchor {}: {preview_resp}",
                anchor.id
            );
            let preview_payload =
                p8a_b3_result_payload(&preview_resp).expect("preview must return a JSON payload");
            let blocked = p8a_b3_bool(&preview_payload, "blocked").unwrap_or(false);
            assert!(
                !blocked,
                "preview must not be blocked for {name} anchor {}: {preview_resp}",
                anchor.id
            );
        }

        let restores = [
            (&anchor_with_root, "restored_with_root"),
            (&anchor_legacy, "restored_legacy"),
        ];
        for (anchor, dest) in restores {
            let apply_resp = tool_call(
                &server,
                "diffspan_restore",
                json!({
                    "action": "apply",
                    "anchor_id": anchor.id.clone(),
                    "dest": dest,
                    "confirm": true
                }),
            );
            assert!(
                apply_resp.get("error").is_none(),
                "apply must succeed for {name} anchor {}: {apply_resp}",
                anchor.id
            );
            let restored = fs::read(proj_dir.join(dest).join("hello.txt"))
                .unwrap_or_else(|err| panic!("read restored file for {name} {dest}: {err}"));
            assert_eq!(
                restored,
                payload.as_bytes(),
                "restored bytes must match for {name} {dest}"
            );
        }
    }

    let allowed_root = temp.path().join("allowed").join("proj_with_underscore");
    let outside_root = temp.path().join("outside").join("proj_with_underscore");
    fs::create_dir_all(&outside_root).expect("create outside dir");
    fs::write(outside_root.join("secret.txt"), b"outside-secret\n").expect("write secret");

    let shared_state = temp.path().join("shared_outside_state");
    fs::create_dir_all(&shared_state).expect("create shared state dir");
    let outside_pid = derive_cli_project_id(&outside_root);
    let outside_with_root = UnifiedTimeMachine::load_or_default(&shared_state)
        .create_manual_anchor(
            &outside_pid,
            "outside_with_root",
            "v1",
            &outside_root,
            1_700_000_000_789,
        )
        .expect("create outside anchor with root");
    let outside_legacy = UnifiedTimeMachine::load_or_default(&shared_state)
        .create_manual_anchor(
            &outside_pid,
            "outside_legacy",
            "v2",
            &outside_root,
            1_700_000_000_790,
        )
        .expect("create outside legacy anchor");
    p8a_b3_assert_anchor_root_path(&shared_state, &outside_with_root.id);
    p8a_b3_strip_anchor_root_path(&shared_state, &outside_legacy.id);

    let server = make_server(
        &allowed_root,
        ToolProfile::FullCompatible14,
        Some(&shared_state),
    );
    let list_resp = tool_call(
        &server,
        "diffspan_restore",
        json!({"action": "list_anchors"}),
    );
    assert!(
        list_resp.get("error").is_none(),
        "list_anchors must succeed for outside-root check: {list_resp}"
    );
    let list_payload =
        p8a_b3_result_payload(&list_resp).expect("list_anchors must return a JSON payload");
    let anchors = list_payload
        .get("anchors")
        .or_else(|| p8a_b3_find_key(&list_payload, "anchors"))
        .expect("list_anchors payload must contain anchors");
    let anchors_array = anchors.as_array().expect("anchors must be an array");
    assert!(
        anchors_array.is_empty(),
        "outside anchors must not be listed for allowed root: {list_resp}"
    );
    assert!(!p8a_b3_json_contains_string(anchors, &outside_with_root.id));
    assert!(!p8a_b3_json_contains_string(anchors, &outside_legacy.id));

    for anchor in [&outside_with_root, &outside_legacy] {
        let preview_resp = tool_call(
            &server,
            "diffspan_restore",
            json!({
                "action": "preview",
                "anchor_id": anchor.id.clone(),
                "dest": "outside_preview"
            }),
        );
        p8a_b3_assert_outside_rejected(&preview_resp, "outside preview");

        let apply_resp = tool_call(
            &server,
            "diffspan_restore",
            json!({
                "action": "apply",
                "anchor_id": anchor.id.clone(),
                "dest": "outside_apply",
                "confirm": true
            }),
        );
        p8a_b3_assert_outside_rejected(&apply_resp, "outside apply");
    }
    assert!(
        !allowed_root.join("outside_apply").exists(),
        "outside-root apply must not create destination files"
    );
}

#[cfg(feature = "directory")]
#[test]
fn m2_ledger_write_failed_redacts_receipt_ledger_warning_under_both_redact_modes() {
    let temp = TempDir::new("p8a_m2_ledger_redaction");
    let marker = "secret-ledger-host-marker-77";

    for (idx, redact_paths) in [false, true].into_iter().enumerate() {
        let host_root = temp.path().join(marker);
        let root = host_root.join(format!("root_{idx}"));
        let state_dir = host_root.join(format!("state_{idx}"));
        fs::create_dir_all(&root).expect("create workspace root");
        fs::create_dir_all(&state_dir).expect("create state dir");

        let bytes = format!("ledger-failure-duplicate-{idx}\n").into_bytes();
        fs::write(root.join("b.bin"), &bytes).expect("write master b.bin");
        fs::write(root.join("b_copy.bin"), &bytes).expect("write duplicate b_copy.bin");

        let server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));
        p8a_b3_stage_quarantine(&server, &state_dir, &["b_copy.bin"], Some("b.bin"));

        let preview_resp = tool_call(
            &server,
            "diffspan_quarantine",
            json!({"action": "preview_purge"}),
        );
        assert!(
            preview_resp.get("error").is_none(),
            "preview_purge must succeed (redact_paths={redact_paths}): {preview_resp}"
        );
        let preview_payload =
            p8a_b3_result_payload(&preview_resp).expect("preview_purge must return a JSON payload");
        let token = p8a_b3_str(&preview_payload, "confirmation_token")
            .expect("preview_purge must return confirmation_token")
            .to_string();

        let ledger_path = state_dir.join("savings_ledger.json");
        if ledger_path.is_dir() {
            fs::remove_dir_all(&ledger_path).expect("clear existing ledger directory");
        } else if ledger_path.exists() {
            fs::remove_file(&ledger_path).expect("remove existing ledger file");
        }
        fs::create_dir_all(&ledger_path).expect("replace savings_ledger.json with directory");

        let purge_resp = tool_call(
            &server,
            "diffspan_quarantine",
            json!({
                "action": "purge",
                "confirm": true,
                "confirmation_token": token,
                "redact_paths": redact_paths
            }),
        );
        assert_eq!(
            purge_resp.pointer("/error/code").and_then(Value::as_i64),
            Some(-32603),
            "ledger write failure must surface as -32603 (redact_paths={redact_paths}): {purge_resp}"
        );
        assert_eq!(
            purge_resp
                .pointer("/error/data/abort_reason")
                .and_then(Value::as_str),
            Some("ledger_write_failed"),
            "abort_reason (redact_paths={redact_paths}): {purge_resp}"
        );
        assert_eq!(
            purge_resp
                .pointer("/error/data/no_files_modified")
                .and_then(Value::as_bool),
            Some(false),
            "no_files_modified must be false (redact_paths={redact_paths}): {purge_resp}"
        );
        assert_eq!(
            purge_resp
                .pointer("/error/data/mutated")
                .and_then(Value::as_bool),
            Some(true),
            "mutated must be true (redact_paths={redact_paths}): {purge_resp}"
        );

        let data_warning = purge_resp
            .pointer("/error/data/ledger_warning")
            .and_then(Value::as_str)
            .expect("error.data.ledger_warning must be present");
        let receipt_warning = purge_resp
            .pointer("/error/data/receipt/ledger_warning")
            .and_then(Value::as_str)
            .expect("error.data.receipt.ledger_warning must be present");
        assert!(
            !data_warning.is_empty(),
            "error.data.ledger_warning must be non-empty (redact_paths={redact_paths})"
        );
        assert!(
            !receipt_warning.is_empty(),
            "error.data.receipt.ledger_warning must be non-empty (redact_paths={redact_paths})"
        );

        let state_dir_text = state_dir.display().to_string();
        let escaped_state_json =
            serde_json::to_string(&state_dir_text).expect("serialize state_dir text as JSON");
        let escaped_state = escaped_state_json.trim_matches('"');
        let receipt_serialized = purge_resp
            .pointer("/error/data/receipt")
            .expect("error.data.receipt must be present")
            .to_string();

        assert_eq!(
            receipt_warning, data_warning,
            "error.data.receipt.ledger_warning must mirror the redacted error.data.ledger_warning under redact_paths={redact_paths}"
        );

        let env_state_raw: Vec<String> = ["USERPROFILE", "HOME"]
            .iter()
            .filter_map(|key| std::env::var(key).ok())
            .filter(|value| !value.trim().is_empty())
            .flat_map(|value| {
                let forward = value.replace('\\', "/");
                [value, forward]
            })
            .collect();
        let env_users_raw: Vec<String> = ["USERNAME", "USER"]
            .iter()
            .filter_map(|key| std::env::var(key).ok())
            .filter(|value| value.len() >= 3)
            .collect();

        let _ = marker;
        for (label, text) in [
            ("error.data.ledger_warning", data_warning),
            ("error.data.receipt.ledger_warning", receipt_warning),
            ("serialized error.data.receipt", receipt_serialized.as_str()),
        ] {
            assert!(
                !text.contains(&state_dir_text),
                "{label} leaked raw state_dir under redact_paths={redact_paths}: {text}"
            );
            assert!(
                !text.contains(escaped_state),
                "{label} leaked escaped state_dir under redact_paths={redact_paths}: {text}"
            );
            assert!(
                !text.contains(r"\\?\") && !text.contains("//?/"),
                "{label} leaked extended-length path prefix under redact_paths={redact_paths}: {text}"
            );
            for raw in &env_state_raw {
                assert!(
                    !text.contains(raw.as_str()),
                    "{label} leaked raw host home path under redact_paths={redact_paths}: {text}"
                );
            }
            let lower = text.to_ascii_lowercase();
            assert!(
                !lower.contains("c:\\users\\") && !lower.contains("c:/users/"),
                "{label} leaked C:\\Users host prefix under redact_paths={redact_paths}: {text}"
            );
            for user in &env_users_raw {
                let user_lower = user.to_ascii_lowercase();
                assert!(
                    !lower.contains(&user_lower),
                    "{label} leaked raw host username under redact_paths={redact_paths}: {text}"
                );
                for prefix in ["C:\\Users\\", "C:/Users/", "/Users/", "/home/"] {
                    let composed = format!("{prefix}{user}").to_ascii_lowercase();
                    assert!(
                        !lower.contains(&composed),
                        "{label} leaked composed host user path under redact_paths={redact_paths}: {text}"
                    );
                }
            }
        }
    }
}

#[cfg(feature = "directory")]
#[test]
fn m3_quarantine_restore_tight_budget_and_compact_envelope_manifest() {
    {
        let temp = TempDir::new("p8a_m3_restore_512");
        let root = temp.path().join("root");
        let state_dir = temp.path().join("state");
        fs::create_dir_all(&root).expect("create root");
        fs::create_dir_all(&state_dir).expect("create state dir");

        let bytes = b"quarantine-restore-tight-budget-bytes";
        fs::write(root.join("aaa_master.bin"), bytes).expect("write master");
        let names = ["f1.bin", "f2.bin", "f3.bin"];
        for name in names {
            fs::write(root.join(name), bytes).expect("write duplicate");
        }

        let staging_server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));
        p8a_b3_stage_quarantine(&staging_server, &state_dir, &names, Some("aaa_master.bin"));
        drop(staging_server);

        let budget_server = TestServer(std::cell::RefCell::new(
            StdioToolServer::with_bridge(
                root.clone(),
                512,
                vec![],
                ToolProfile::FullCompatible14,
                Some(state_dir.clone()),
            )
            .expect("create 512-byte restore server"),
        ));
        let resp = tool_call(
            &budget_server,
            "diffspan_quarantine",
            json!({"action": "restore", "confirm": true}),
        );

        for name in names {
            let restored = fs::read(root.join(name))
                .unwrap_or_else(|err| panic!("restore failed to write {name}: {err}"));
            assert_eq!(restored, bytes, "restored bytes must match for {name}");
        }
        assert!(
            !p8a_b3_json_has_true(&resp, "no_files_modified"),
            "restore response must never claim no_files_modified: {resp}"
        );
        if resp.get("error").is_some() {
            p8a_b3_assert_committed_budget_error(&resp, 3, "512-byte restore");
        } else {
            let payload =
                p8a_b3_result_payload(&resp).expect("restore success must return a JSON payload");
            assert_eq!(
                p8a_b3_bool(&payload, "read_only"),
                Some(false),
                "read_only on ok restore: {resp}"
            );
            assert_eq!(
                p8a_b3_bool(&payload, "no_files_modified"),
                Some(false),
                "no_files_modified on ok restore: {resp}"
            );
            assert_eq!(
                p8a_b3_str(&payload, "mutation_state"),
                Some("committed"),
                "mutation_state on ok restore: {resp}"
            );
        }
    }

    {
        let temp = TempDir::new("p8a_m3_restore_1200");
        let root = temp.path().join("root");
        let state_dir = temp.path().join("state");
        fs::create_dir_all(&root).expect("create root");
        fs::create_dir_all(&state_dir).expect("create state dir");

        let bytes = b"quarantine-restore-compact-envelope-bytes";
        fs::write(root.join("aaa_master.bin"), bytes).expect("write master");
        let names: Vec<String> = (0..20)
            .map(|idx| format!("copy_long_filename_{idx:02}.bin"))
            .collect();
        for name in &names {
            fs::write(root.join(name), bytes).expect("write long-named copy");
        }
        let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();

        let staging_server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));
        p8a_b3_stage_quarantine(
            &staging_server,
            &state_dir,
            &name_refs,
            Some("aaa_master.bin"),
        );
        drop(staging_server);

        let budget_server = TestServer(std::cell::RefCell::new(
            StdioToolServer::with_bridge(
                root.clone(),
                760,
                vec![],
                ToolProfile::FullCompatible14,
                Some(state_dir.clone()),
            )
            .expect("create 760-byte restore server"),
        ));
        let resp = tool_call(
            &budget_server,
            "diffspan_quarantine",
            json!({"action": "restore", "confirm": true}),
        );

        for name in &names {
            let restored = fs::read(root.join(name))
                .unwrap_or_else(|err| panic!("restore failed to write {name}: {err}"));
            assert_eq!(restored, bytes, "restored bytes must match for {name}");
        }
        assert!(
            !p8a_b3_json_has_true(&resp, "no_files_modified"),
            "760-byte restore must never claim no_files_modified: {resp}"
        );

        if resp.get("error").is_some() {
            p8a_b3_assert_committed_budget_error(&resp, 20, "760-byte restore");
        } else {
            let payload = p8a_b3_result_payload(&resp)
                .expect("760-byte restore success must return a JSON payload");
            let envelope = &payload;
            assert!(
                envelope.is_object(),
                "compact envelope payload must be an object: {resp}"
            );
            assert_eq!(
                p8a_b3_bool(envelope, "manifest_truncated"),
                Some(true),
                "compact_envelope.manifest_truncated: {resp}"
            );
            assert_eq!(
                p8a_b3_u64(envelope, "total_count"),
                Some(20),
                "compact_envelope.total_count: {resp}"
            );
            let omitted = p8a_b3_u64(envelope, "omitted_count")
                .expect("compact_envelope.omitted_count must be present");
            assert!(
                omitted > 0,
                "compact_envelope.omitted_count must be positive: {resp}"
            );
            let restored_list = envelope
                .get("restored")
                .or_else(|| p8a_b3_find_key(envelope, "restored"))
                .expect("compact_envelope.restored must be present");
            assert!(
                restored_list.is_array(),
                "compact_envelope.restored must be an array: {resp}"
            );
            assert_eq!(
                p8a_b3_bool(&payload, "read_only"),
                Some(false),
                "read_only: {resp}"
            );
            assert_eq!(
                p8a_b3_bool(&payload, "no_files_modified"),
                Some(false),
                "no_files_modified: {resp}"
            );
            assert_eq!(
                p8a_b3_str(&payload, "mutation_state"),
                Some("committed"),
                "mutation_state: {resp}"
            );
        }
    }
}

#[cfg(feature = "directory")]
#[test]
fn m3_quarantine_purge_partial_io_failure_reports_partial_purged_manifest() {
    let temp = TempDir::new("p8a_m3_purge_partial_io");
    let root = temp.path().join("root");
    let state_dir = temp.path().join("state");
    fs::create_dir_all(&root).expect("create root");
    fs::create_dir_all(&state_dir).expect("create state dir");

    let bytes = vec![b'p'; 2048];
    fs::write(root.join("000_keep.bin"), &bytes).expect("write keep master");
    fs::write(root.join("a_part.bin"), &bytes).expect("write a_part duplicate");
    fs::create_dir_all(root.join("sub")).expect("create sub dir");
    fs::write(root.join("sub").join("b_part.bin"), &bytes).expect("write b_part duplicate");

    let server = make_server(&root, ToolProfile::FullCompatible14, Some(&state_dir));
    let stage_resp = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "stage", "paths": ["a_part.bin", "sub/b_part.bin"], "confirm": true}),
    );
    assert!(
        stage_resp.get("error").is_none(),
        "stage failed: {stage_resp}"
    );

    let preview_resp = tool_call(
        &server,
        "diffspan_quarantine",
        json!({"action": "preview_purge"}),
    );
    assert!(
        preview_resp.get("error").is_none(),
        "preview_purge must succeed before partial purge: {preview_resp}"
    );
    let preview_payload =
        p8a_b3_result_payload(&preview_resp).expect("preview_purge must return a JSON payload");
    let token = p8a_b3_str(&preview_payload, "confirmation_token")
        .expect("preview_purge must return confirmation_token")
        .to_string();

    let quarantine_root = state_dir.join("quarantine").join("quarantine");
    let a_path = quarantine_root.join("a_part.bin");
    let b_path = quarantine_root.join("sub").join("b_part.bin");
    assert!(
        a_path.is_file(),
        "a_part.bin must be staged at {}",
        a_path.display()
    );
    assert!(
        b_path.is_file(),
        "b_part.bin must be staged at {}",
        b_path.display()
    );

    #[cfg(windows)]
    let win_guard = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(3)
            .open(&b_path)
            .expect("open b_part.bin with FILE_SHARE_READ | FILE_SHARE_WRITE")
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sub_dir = b_path.parent().expect("b_part.bin parent directory");
        std::fs::set_permissions(sub_dir, std::fs::Permissions::from_mode(0o555))
            .expect("make quarantine sub directory read-only for unlink");
    }

    let purge_resp = tool_call(
        &server,
        "diffspan_quarantine",
        json!({
            "action": "purge",
            "confirm": true,
            "confirmation_token": token
        }),
    );

    #[cfg(windows)]
    drop(win_guard);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sub_dir = b_path.parent().expect("b_part.bin parent directory");
        std::fs::set_permissions(sub_dir, std::fs::Permissions::from_mode(0o755))
            .expect("restore quarantine sub directory permissions");
    }

    assert_eq!(
        purge_resp.pointer("/error/code").and_then(Value::as_i64),
        Some(-32603),
        "partial purge failure must surface as -32603: {purge_resp}"
    );
    assert!(
        !a_path.exists(),
        "a_part.bin must be physically deleted after partial purge: {purge_resp}"
    );
    assert!(
        b_path.exists(),
        "b_part.bin must remain quarantined after IO failure: {purge_resp}"
    );
    assert_eq!(
        purge_resp
            .pointer("/error/data/no_files_modified")
            .and_then(Value::as_bool),
        Some(false),
        "partial purge must not claim no_files_modified: {purge_resp}"
    );
    assert_eq!(
        purge_resp
            .pointer("/error/data/read_only")
            .and_then(Value::as_bool),
        Some(false),
        "partial purge read_only: {purge_resp}"
    );
    assert_eq!(
        purge_resp
            .pointer("/error/data/mutated")
            .and_then(Value::as_bool),
        Some(true),
        "partial purge mutated: {purge_resp}"
    );
    assert_eq!(
        purge_resp
            .pointer("/error/data/mutation_state")
            .and_then(Value::as_str),
        Some("partial"),
        "partial purge mutation_state: {purge_resp}"
    );

    let partial_purged = purge_resp
        .pointer("/error/data/partial_purged")
        .expect("error.data.partial_purged must be present");
    assert!(
        partial_purged.is_array(),
        "partial_purged must be a JSON array: {purge_resp}"
    );
    assert!(
        p8a_b3_json_contains_item(partial_purged, "a_part.bin"),
        "partial_purged must contain a_part.bin: {purge_resp}"
    );
    let remaining_items = purge_resp
        .pointer("/error/data/remaining_items")
        .expect("error.data.remaining_items must be present");
    assert!(
        p8a_b3_json_contains_item(remaining_items, "sub/b_part.bin"),
        "remaining_items must contain sub/b_part.bin: {purge_resp}"
    );
}
