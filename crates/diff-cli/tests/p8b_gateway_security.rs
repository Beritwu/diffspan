//! End-to-end security and four-view API integration tests for the localhost gateway.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use diff_cli::gateway::security::{ConfirmError, ConfirmTokenStore, ReviewTicketStore};
use diff_cli::gateway::{bind_gateway, GatewayConfig, GatewayHandle, GATEWAY_RUNTIME_FILE_NAME};
use diff_mcp::canvas_session::{ensure_project_session, read_committed_annotations, write_scene};
use serde_json::{json, Value};

#[cfg(feature = "directory")]
use diff_sdk::fts5_search::FtsSyncMode;
#[cfg(feature = "directory")]
use diff_sdk::workbench_hub::UnifiedTimeMachine;
#[cfg(feature = "directory")]
use diff_sdk::workspace_search_hub::WorkspaceSearchHub;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRoot {
    root: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        let unique = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let sanitized: String = tag
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        let root =
            std::env::temp_dir().join(format!("diffspan_p8b_{sanitized}_{pid}_{nanos}_{unique}"));
        fs::create_dir_all(&root).expect("create unique temp root");
        Self { root }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[derive(Debug)]
struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    raw_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn headers_all(&self, name: &str) -> Vec<&str> {
        let lower = name.to_ascii_lowercase();
        self.raw_headers
            .iter()
            .filter(|(key, _)| key.to_ascii_lowercase() == lower)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|error| {
            panic!(
                "invalid JSON response (status {}): {error}; body={}",
                self.status,
                self.text()
            )
        })
    }
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

fn response_complete(raw: &[u8]) -> bool {
    let Some(head_end) = find_header_end(raw) else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let mut is_chunked = false;
    for line in head.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                if let Ok(length) = value.parse::<usize>() {
                    return raw.len() >= head_end + 4 + length;
                }
            }
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }
    is_chunked && raw[head_end + 4..].ends_with(b"0\r\n\r\n")
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::new();
    while let Some(line_end) = data.windows(2).position(|window| window == b"\r\n") {
        let size_line = String::from_utf8_lossy(&data[..line_end]);
        let size_text = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = start + size;
        if end > data.len() {
            decoded.extend_from_slice(&data[start..]);
            break;
        }
        decoded.extend_from_slice(&data[start..end]);
        data = &data[end..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    decoded
}

fn parse_response(raw: &[u8]) -> HttpResp {
    let Some(head_end) = find_header_end(raw) else {
        panic!(
            "malformed HTTP response: {:?}",
            String::from_utf8_lossy(raw)
        );
    };
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|token| token.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("invalid HTTP status line: {status_line}"));
    let mut headers = HashMap::new();
    let mut raw_headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let trimmed_name = name.trim();
            let trimmed_value = value.trim();
            raw_headers.push((trimmed_name.to_string(), trimmed_value.to_string()));
            headers
                .entry(trimmed_name.to_ascii_lowercase())
                .or_insert_with(|| trimmed_value.to_string());
        }
    }
    let mut body = raw[head_end + 4..].to_vec();
    let chunked = headers
        .get("transfer-encoding")
        .map(|value| value.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    if chunked {
        body = decode_chunked(&body);
    }
    HttpResp {
        status,
        headers,
        raw_headers,
        body,
    }
}

fn send_raw(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> HttpResp {
    let addr: SocketAddr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect to gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("set write timeout");

    let mut request = String::new();
    write!(&mut request, "{method} {path} HTTP/1.1\r\n").expect("format request line");
    let has_connection = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("connection"));
    let has_content_length = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    for (name, value) in headers {
        write!(&mut request, "{name}: {value}\r\n").expect("format request header");
    }
    if !has_connection {
        request.push_str("Connection: close\r\n");
    }
    if let Some(body) = body {
        if !has_content_length {
            write!(&mut request, "Content-Length: {}\r\n", body.len())
                .expect("format content length");
        }
    }
    request.push_str("\r\n");

    stream
        .write_all(request.as_bytes())
        .expect("write request headers");
    if let Some(body) = body {
        stream.write_all(body).expect("write request body");
    }
    stream.flush().expect("flush request");

    let mut raw = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                raw.extend_from_slice(&buffer[..count]);
                if response_complete(&raw) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    parse_response(&raw)
}

fn host_for(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

fn api_request(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    cookie: Option<&str>,
    extra_headers: &[(&str, &str)],
    json_body: Option<&Value>,
) -> HttpResp {
    let host = host_for(port);
    let serialized =
        json_body.map(|value| serde_json::to_string(value).expect("serialize request JSON"));
    let mut headers: Vec<(&str, &str)> = Vec::with_capacity(4 + extra_headers.len());
    headers.push(("Host", host.as_str()));
    if json_body.is_some() {
        headers.push(("Content-Type", "application/json"));
    }
    if let Some(token) = token {
        headers.push(("X-DiffSpan-Token", token));
    }
    if let Some(cookie) = cookie {
        headers.push(("Cookie", cookie));
    }
    headers.extend_from_slice(extra_headers);
    send_raw(
        port,
        method,
        path,
        &headers,
        serialized.as_deref().map(str::as_bytes),
    )
}

fn request_with_host(
    port: u16,
    method: &str,
    path: &str,
    host: Option<&str>,
    token: Option<&str>,
    json_body: Option<&Value>,
) -> HttpResp {
    let serialized =
        json_body.map(|value| serde_json::to_string(value).expect("serialize request JSON"));
    let mut headers: Vec<(&str, &str)> = Vec::with_capacity(3);
    if let Some(host) = host {
        headers.push(("Host", host));
    }
    if json_body.is_some() {
        headers.push(("Content-Type", "application/json"));
    }
    if let Some(token) = token {
        headers.push(("X-DiffSpan-Token", token));
    }
    send_raw(
        port,
        method,
        path,
        &headers,
        serialized.as_deref().map(str::as_bytes),
    )
}

fn api_get(port: u16, path: &str, token: Option<&str>) -> HttpResp {
    api_request(port, "GET", path, token, None, &[], None)
}

fn api_post(port: u16, path: &str, token: Option<&str>, body: &Value) -> HttpResp {
    api_request(port, "POST", path, token, None, &[], Some(body))
}

fn diffspan_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_diffspan"))
        .args(args)
        .output()
        .expect("run diffspan binary")
}

struct TestGateway {
    handle: GatewayHandle,
    port: u16,
    token: String,
}

impl TestGateway {
    fn start(root: &Path, state_dir: &Path) -> Self {
        let mut config = GatewayConfig::new(vec![root.to_path_buf()]);
        config.host = "127.0.0.1".to_string();
        config.port = 0;
        config.state_dir = Some(state_dir.to_path_buf());
        config.no_open = true;
        let handle = bind_gateway(config).expect("gateway should bind on ephemeral loopback port");
        let port = handle.bound_port();
        let token = handle.session_token().to_string();
        Self {
            handle,
            port,
            token,
        }
    }

    fn start_with_confirm_ttl(root: &Path, state_dir: &Path, confirm_ttl_secs: u64) -> Self {
        let mut config = GatewayConfig::new(vec![root.to_path_buf()]);
        config.host = "127.0.0.1".to_string();
        config.port = 0;
        config.state_dir = Some(state_dir.to_path_buf());
        config.no_open = true;
        let config = config.with_confirm_ttl_secs_for_test(confirm_ttl_secs);
        let handle = bind_gateway(config).expect("gateway should bind on ephemeral loopback port");
        let port = handle.bound_port();
        let token = handle.session_token().to_string();
        Self {
            handle,
            port,
            token,
        }
    }

    fn get(&self, path: &str) -> HttpResp {
        api_get(self.port, path, Some(&self.token))
    }

    fn post(&self, path: &str, body: &Value) -> HttpResp {
        api_post(self.port, path, Some(&self.token), body)
    }

    fn shutdown(self) {
        self.handle.shutdown();
    }
}

struct ChildGuard(std::process::Child);

impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(child)
    }

    fn inner_mut(&mut self) -> &mut std::process::Child {
        &mut self.0
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.0.try_wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for_exit(child: &mut ChildGuard, timeout: Duration) -> Option<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn snapshot_tree(root: &Path) -> HashMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut HashMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir() {
                walk(base, &path, out);
            } else if meta.file_type().is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if let Ok(bytes) = fs::read(&path) {
                    out.insert(rel, bytes);
                }
            }
        }
    }
    let mut out = HashMap::new();
    walk(root, root, &mut out);
    out
}

fn create_owner_only_dir_for_test(path: &Path) {
    fs::create_dir_all(path).expect("create test directory");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .expect("set owner-only mode on test directory");
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let whoami_output = Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("run whoami to resolve current user SID");
        assert!(
            whoami_output.status.success(),
            "whoami failed: {}",
            String::from_utf8_lossy(&whoami_output.stderr)
        );
        let whoami_stdout = String::from_utf8_lossy(&whoami_output.stdout);
        let sid = whoami_stdout
            .lines()
            .find_map(|line| line.split(',').nth(1))
            .map(|value| value.trim().trim_matches('"').to_string())
            .filter(|value| !value.is_empty())
            .expect("parse current user SID from whoami output");

        let path_text = path.to_string_lossy().into_owned();
        let stripped = diff_cli::gateway::security::strip_verbatim_prefix(&path_text);
        let stripped = stripped.to_string();
        let grant = format!("*{sid}:(OI)(CI)F");
        let icacls_output = Command::new("icacls")
            .arg(&stripped)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(&grant)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("run icacls to set owner-only ACL");
        assert!(
            icacls_output.status.success(),
            "icacls failed: {} {}",
            String::from_utf8_lossy(&icacls_output.stdout),
            String::from_utf8_lossy(&icacls_output.stderr)
        );
    }
}

fn writeback_preview(gw: &TestGateway, rel_path: &str, edits: &Value) -> (String, String) {
    let response = gw.post(
        "/api/review/writeback/preview",
        &json!({"rel_path": rel_path, "edits": edits}),
    );
    assert_eq!(
        response.status,
        200,
        "writeback preview {rel_path}: {}",
        response.text()
    );
    let json = response.json();
    let revision = json["preview"]["current_revision"]
        .as_str()
        .unwrap_or_else(|| panic!("missing current_revision: {json}"))
        .to_string();
    let token = expect_token(&json, "confirm_token");
    (revision, token)
}

fn sanitize_preview(gw: &TestGateway, input_rel: &str, output_rel: &str) -> (String, String) {
    let response = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({"input_rel": input_rel, "output_rel": output_rel}),
    );
    assert_eq!(
        response.status,
        200,
        "sanitize preview {input_rel}: {}",
        response.text()
    );
    let json = response.json();
    let revision = json["source_revision"]
        .as_str()
        .unwrap_or_else(|| panic!("missing source_revision: {json}"))
        .to_string();
    let token = expect_token(&json, "confirm_token");
    (revision, token)
}

#[cfg(not(feature = "directory"))]
fn assert_feature_disabled(response: &HttpResp, path: &str) {
    assert_eq!(
        response.status,
        501,
        "{path} should return HTTP 501: {}",
        response.text()
    );
    let value = response.json();
    assert_eq!(value["ok"].as_bool(), Some(false), "{path}: {value}");
    assert_eq!(
        value["error"]["code"].as_str(),
        Some("feature_disabled"),
        "{path}: {value}"
    );
}

fn expect_token(value: &Value, key: &str) -> String {
    let direct = value.get(key).and_then(Value::as_str);
    let nested = value
        .get("preview")
        .and_then(|preview| preview.get(key))
        .and_then(Value::as_str);
    direct
        .or(nested)
        .unwrap_or_else(|| panic!("missing {key} in {value}"))
        .to_string()
}

fn assert_no_files_modified(value: &Value) {
    let flag = value
        .get("no_files_modified")
        .and_then(Value::as_bool)
        .or_else(|| {
            value
                .get("result")
                .and_then(|result| result.get("no_files_modified"))
                .and_then(Value::as_bool)
        });
    assert_eq!(
        flag,
        Some(true),
        "expected no_files_modified=true in response: {value}"
    );
}

fn record_error(errors: &mut Vec<(u16, String)>, response: &HttpResp) {
    if matches!(response.status, 400 | 401 | 403 | 404) {
        let mut surface = response.text();
        for (name, value) in &response.headers {
            surface.push('\n');
            surface.push_str(name);
            surface.push('=');
            surface.push_str(value);
        }
        errors.push((response.status, surface));
    }
}

fn session_id_from_entry(entry: &Value) -> Option<&str> {
    if let Some(id) = entry.as_str() {
        return Some(id);
    }
    for key in ["session_id", "id", "sid"] {
        if let Some(id) = entry.get(key).and_then(Value::as_str) {
            return Some(id);
        }
    }
    None
}

#[cfg(feature = "directory")]
fn serialized_entity_id<T: serde::Serialize>(value: &T, keys: &[&str], label: &str) -> String {
    let serialized = serde_json::to_value(value).expect("serialize directory entity");
    if let Some(id) = serialized.as_str() {
        return id.to_string();
    }
    for key in keys {
        if let Some(id) = serialized.get(*key).and_then(Value::as_str) {
            return id.to_string();
        }
    }
    panic!("missing {label} id in {serialized}");
}

#[cfg(feature = "directory")]
fn anchor_id_of_entry(entry: &Value) -> Option<&str> {
    entry.as_str().or_else(|| {
        entry
            .get("anchor_id")
            .and_then(Value::as_str)
            .or_else(|| entry.get("id").and_then(Value::as_str))
    })
}

#[cfg(unix)]
fn create_file_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
struct JunctionGuard(PathBuf);

#[cfg(windows)]
impl Drop for JunctionGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut central_directory = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        let size = data.len() as u32;
        let local_offset = archive.len() as u32;

        archive.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&size.to_le_bytes());
        archive.extend_from_slice(&size.to_le_bytes());
        archive.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(data);

        central_directory.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central_directory.extend_from_slice(&20u16.to_le_bytes());
        central_directory.extend_from_slice(&20u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&crc.to_le_bytes());
        central_directory.extend_from_slice(&size.to_le_bytes());
        central_directory.extend_from_slice(&size.to_le_bytes());
        central_directory.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u32.to_le_bytes());
        central_directory.extend_from_slice(&local_offset.to_le_bytes());
        central_directory.extend_from_slice(name_bytes);
    }

    let central_offset = archive.len() as u32;
    let central_size = central_directory.len() as u32;
    archive.extend_from_slice(&central_directory);

    let entry_count = entries.len() as u16;
    archive.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&central_size.to_le_bytes());
    archive.extend_from_slice(&central_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive
}

fn build_sample_docx() -> Vec<u8> {
    let content_types = r##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>
</Types>"##;
    let relationships = r##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"##;
    let document_rels = r##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>
</Relationships>"##;
    let document = r##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:commentRangeStart w:id="0"/>
      <w:r><w:t>Tracked review copy with an internal comment.</w:t></w:r>
      <w:commentRangeEnd w:id="0"/>
      <w:r><w:commentReference w:id="0"/></w:r>
    </w:p>
    <w:p>
      <w:del w:id="1" w:author="Reviewer" w:date="2026-01-01T00:00:00Z">
        <w:r><w:delText>Removed tracked sentence.</w:delText></w:r>
      </w:del>
    </w:p>
  </w:body>
</w:document>"##;
    let comments = r##"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:comment w:id="0" w:author="Insider" w:date="2026-01-01T00:00:00Z">
    <w:p><w:r><w:t>Internal reviewer comment that must not leave the organization.</w:t></w:r></w:p>
  </w:comment>
</w:comments>"##;

    build_stored_zip(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", relationships.as_bytes()),
        ("word/document.xml", document.as_bytes()),
        ("word/comments.xml", comments.as_bytes()),
        ("word/_rels/document.xml.rels", document_rels.as_bytes()),
    ])
}

#[test]
fn s1_rejects_non_literal_loopback_hosts_and_cli_validation() {
    let tmp = TempRoot::new("s1");
    let root = tmp.join("workspace");
    fs::create_dir_all(&root).expect("create workspace");

    for bad_host in ["0.0.0.0", "::", "::1", "localhost", "192.168.1.10", ""] {
        let mut config = GatewayConfig::new(vec![root.clone()]);
        config.host = bad_host.to_string();
        config.no_open = true;
        match bind_gateway(config) {
            Ok(handle) => {
                handle.shutdown();
                panic!("bind_gateway must reject non-literal loopback host {bad_host:?}");
            }
            Err(error) => {
                assert_eq!(
                    error.exit_code, 2,
                    "host {bad_host:?} must map to exit code 2"
                );
            }
        }
    }

    let root_arg = root.to_string_lossy().into_owned();
    for host in ["0.0.0.0", "::", "::1", "localhost", "192.168.1.10"] {
        let output = diffspan_cli(&["ui", "--root", root_arg.as_str(), "--host", host]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "CLI ui --host {host} must exit 2; stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    for args in [vec!["ui", "--help"], vec!["serve", "--help"]] {
        let output = diffspan_cli(&args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "CLI {args:?} --help must exit 0; stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let missing_root = diffspan_cli(&["ui"]);
    assert_eq!(
        missing_root.status.code(),
        Some(2),
        "CLI ui without --root must exit 2; stderr={}",
        String::from_utf8_lossy(&missing_root.stderr)
    );
}

#[test]
fn s2_blocks_dns_rebinding_csrf_and_enforces_security_headers() {
    let tmp = TempRoot::new("s2");
    let root = tmp.join("workspace");
    fs::create_dir_all(&root).expect("create workspace");
    let state = tmp.join("state");
    fs::write(root.join("a.txt"), b"one\n").expect("write a.txt");
    fs::write(root.join("b.txt"), b"two\n").expect("write b.txt");

    let gw = TestGateway::start(&root, &state);
    let port = gw.port;
    let token = gw.token.clone();
    assert!(
        is_lower_hex_64(&token),
        "session token must be 64 lowercase hex: {token}"
    );

    let health = api_get(port, "/api/health", None);
    assert_eq!(health.status, 200, "health: {}", health.text());
    let health_json = health.json();
    assert_eq!(health_json["ok"].as_bool(), Some(true));
    assert_eq!(health_json["service"].as_str(), Some("diffspan-gateway"));

    let other_port = if port == 65535 { 1 } else { port + 1 };
    let bad_hosts = [
        format!("evil.com:{port}"),
        format!("127.0.0.1.nip.io:{port}"),
        format!("localhost:{port}"),
        format!("127.0.0.1:{other_port}"),
        format!("127.1:{port}"),
        format!("2130706433:{port}"),
        format!("0177.0.0.1:{port}"),
        format!("127.0.0.1.:{port}"),
    ];
    for bad_host in &bad_hosts {
        let response = request_with_host(port, "GET", "/api/health", Some(bad_host), None, None);
        assert_eq!(
            response.status,
            403,
            "Host {bad_host} must be rejected: {}",
            response.text()
        );
    }
    let missing_host = request_with_host(port, "GET", "/api/health", None, None, None);
    assert_eq!(
        missing_host.status,
        403,
        "missing Host must be rejected: {}",
        missing_host.text()
    );

    let missing_token = api_get(port, "/api/workspace/summary", None);
    assert_eq!(
        missing_token.status,
        401,
        "missing token must be 401: {}",
        missing_token.text()
    );
    let wrong_token = api_get(
        port,
        "/api/workspace/summary",
        Some("definitely-not-the-session-token"),
    );
    assert_eq!(
        wrong_token.status,
        403,
        "wrong token must be 403: {}",
        wrong_token.text()
    );

    let cookie = format!("ds_session={token}");
    let compare_body = json!({
        "left_rel": "a.txt",
        "right_rel": "b.txt",
        "mode": "semantic",
    });

    let bad_origin = api_request(
        port,
        "POST",
        "/api/review/compare",
        Some(&token),
        Some(&cookie),
        &[("Origin", "https://evil.com")],
        Some(&compare_body),
    );
    assert_eq!(
        bad_origin.status,
        403,
        "bad Origin must be rejected: {}",
        bad_origin.text()
    );

    let cross_site = api_request(
        port,
        "POST",
        "/api/review/compare",
        Some(&token),
        Some(&cookie),
        &[("Sec-Fetch-Site", "cross-site")],
        Some(&compare_body),
    );
    assert_eq!(
        cross_site.status,
        403,
        "cross-site Sec-Fetch-Site must be rejected: {}",
        cross_site.text()
    );

    let origin = format!("http://127.0.0.1:{port}");
    let same_origin = api_request(
        port,
        "POST",
        "/api/review/compare",
        Some(&token),
        Some(&cookie),
        &[
            ("Origin", origin.as_str()),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        Some(&compare_body),
    );
    assert_eq!(
        same_origin.status,
        200,
        "same-origin Origin+Sec-Fetch-Site must succeed: {}",
        same_origin.text()
    );

    let null_origin = api_request(
        port,
        "POST",
        "/api/review/compare",
        Some(&token),
        Some(&cookie),
        &[("Origin", "null")],
        Some(&compare_body),
    );
    assert_eq!(
        null_origin.status,
        403,
        "Origin: null must be rejected: {}",
        null_origin.text()
    );

    let dup_host = host_for(port);
    let serialized_compare = serde_json::to_vec(&compare_body).expect("serialize compare");
    let dup_host_resp = send_raw(
        port,
        "POST",
        "/api/review/compare",
        &[
            ("Host", dup_host.as_str()),
            ("Host", dup_host.as_str()),
            ("Content-Type", "application/json"),
            ("X-DiffSpan-Token", token.as_str()),
        ],
        Some(serialized_compare.as_slice()),
    );
    assert_eq!(
        dup_host_resp.status,
        400,
        "duplicate Host must be 400: {}",
        dup_host_resp.text()
    );

    let dup_origin_resp = send_raw(
        port,
        "POST",
        "/api/review/compare",
        &[
            ("Host", dup_host.as_str()),
            ("Content-Type", "application/json"),
            ("X-DiffSpan-Token", token.as_str()),
            ("Origin", origin.as_str()),
            ("Origin", "http://127.0.0.1:1"),
        ],
        Some(serialized_compare.as_slice()),
    );
    assert_eq!(
        dup_origin_resp.status,
        400,
        "duplicate Origin must be 400: {}",
        dup_origin_resp.text()
    );

    let dup_cookie_header = format!("ds_session={token}");
    let dup_cookie_resp = send_raw(
        port,
        "POST",
        "/api/review/compare",
        &[
            ("Host", dup_host.as_str()),
            ("Content-Type", "application/json"),
            ("X-DiffSpan-Token", token.as_str()),
            ("Cookie", dup_cookie_header.as_str()),
            ("Cookie", dup_cookie_header.as_str()),
        ],
        Some(serialized_compare.as_slice()),
    );
    assert_eq!(
        dup_cookie_resp.status,
        400,
        "duplicate Cookie must be 400: {}",
        dup_cookie_resp.text()
    );

    let dup_token_resp = send_raw(
        port,
        "POST",
        "/api/review/compare",
        &[
            ("Host", dup_host.as_str()),
            ("Content-Type", "application/json"),
            ("X-DiffSpan-Token", token.as_str()),
            ("X-DiffSpan-Token", token.as_str()),
        ],
        Some(serialized_compare.as_slice()),
    );
    assert_eq!(
        dup_token_resp.status,
        400,
        "duplicate X-DiffSpan-Token must be 400: {}",
        dup_token_resp.text()
    );

    let cookie_bootstrap = api_request(
        port,
        "GET",
        "/api/session/bootstrap",
        None,
        Some(&cookie),
        &[],
        None,
    );
    assert_eq!(
        cookie_bootstrap.status,
        200,
        "cookie-only GET bootstrap must succeed: {}",
        cookie_bootstrap.text()
    );
    let bootstrap_json = cookie_bootstrap.json();
    assert_eq!(bootstrap_json["ok"].as_bool(), Some(true));
    assert!(
        bootstrap_json["session_token"].as_str().is_some(),
        "bootstrap must include session_token: {bootstrap_json}"
    );
    assert!(bootstrap_json["views"].is_array());
    assert!(bootstrap_json["workspaces"].is_array());
    assert!(bootstrap_json["directory_enabled"].is_boolean());
    assert!(bootstrap_json["has_state_dir"].is_boolean());

    let cookie_compare = api_request(
        port,
        "POST",
        "/api/review/compare",
        None,
        Some(&cookie),
        &[],
        Some(&compare_body),
    );
    assert_eq!(
        cookie_compare.status,
        401,
        "cookie-only mutation must require X-DiffSpan-Token: {}",
        cookie_compare.text()
    );

    let responses = vec![
        ("GET /", api_get(port, "/", None)),
        ("GET /api/health", api_get(port, "/api/health", None)),
        (
            "GET /api/workspace/summary",
            api_get(port, "/api/workspace/summary", Some(&token)),
        ),
    ];
    for (label, response) in &responses {
        assert_eq!(response.status, 200, "{label}: {}", response.text());
        assert!(
            response.header("access-control-allow-origin").is_none(),
            "{label} must not set Access-Control-Allow-Origin"
        );
        let csp = response
            .header("content-security-policy")
            .unwrap_or_else(|| panic!("{label} missing Content-Security-Policy"));
        let csp_lower = csp.to_ascii_lowercase();
        assert!(
            csp_lower.contains("default-src 'none'"),
            "{label} CSP missing default-src 'none': {csp}"
        );
        assert!(
            csp_lower.contains("script-src 'self'"),
            "{label} CSP missing script-src 'self': {csp}"
        );
        for directive in [
            "style-src 'self'",
            "connect-src 'self'",
            "frame-ancestors 'none'",
            "form-action 'none'",
        ] {
            assert!(
                csp_lower.contains(directive),
                "{label} CSP missing {directive}: {csp}"
            );
        }
        assert!(
            response
                .header("x-content-type-options")
                .is_some_and(|value| value.eq_ignore_ascii_case("nosniff")),
            "{label} X-Content-Type-Options must be nosniff"
        );
        assert!(
            response
                .header("x-frame-options")
                .is_some_and(|value| value.eq_ignore_ascii_case("deny")),
            "{label} X-Frame-Options must be DENY"
        );
        assert!(
            response
                .header("referrer-policy")
                .is_some_and(|value| value.eq_ignore_ascii_case("no-referrer")),
            "{label} Referrer-Policy must be no-referrer"
        );
        assert!(
            response
                .header("cache-control")
                .is_some_and(|value| value.to_ascii_lowercase().contains("no-store")),
            "{label} Cache-Control must contain no-store"
        );
    }

    let summary_json = responses[2].1.json();
    assert_eq!(summary_json["ok"].as_bool(), Some(true));
    assert!(summary_json["workspaces"].is_array());
    assert!(summary_json["directory_enabled"].is_boolean());
    assert!(summary_json["has_state_dir"].is_boolean());
    assert!(summary_json["views"].is_object());

    gw.shutdown();
}

#[test]
fn s3_one_time_review_ticket_and_mcp_bridge_link_and_confirm_token_defenses() {
    let tmp = TempRoot::new("s3");
    let root = tmp.join("workspace");
    fs::create_dir_all(&root).expect("create workspace");
    let state = tmp.join("state");
    fs::write(root.join("notes.txt"), b"line one\nline two\nline three\n").expect("write notes");
    fs::write(root.join("file_a.txt"), b"alpha\n").expect("write file_a");
    fs::write(root.join("file_b.txt"), b"beta\n").expect("write file_b");
    let original_notes = fs::read(root.join("notes.txt")).expect("read notes");
    let original_a = fs::read(root.join("file_a.txt")).expect("read file_a");
    let original_b = fs::read(root.join("file_b.txt")).expect("read file_b");

    let gw = TestGateway::start(&root, &state);
    let port = gw.port;
    let token = gw.token.clone();
    let sessions_root = state.join("sessions");
    let session = ensure_project_session(&sessions_root, &root, false).expect("create session");

    let runtime_path = state.join(GATEWAY_RUNTIME_FILE_NAME);
    assert!(
        runtime_path.exists(),
        "gateway_runtime.json must exist while the gateway is running"
    );
    let runtime_text = fs::read_to_string(&runtime_path).expect("read gateway runtime file");
    assert!(
        !runtime_text.contains("session_token"),
        "runtime file must not expose session_token: {runtime_text}"
    );
    assert!(
        !runtime_text.contains(&token),
        "runtime file must not contain the session token value"
    );

    let ticket_response = gw.post(
        "/api/review/ticket",
        &json!({"session_id": &session.session_id}),
    );
    assert_eq!(
        ticket_response.status,
        200,
        "ticket endpoint: {}",
        ticket_response.text()
    );
    let ticket_json = ticket_response.json();
    assert_eq!(ticket_json["ok"].as_bool(), Some(true));
    assert_eq!(
        ticket_json["session_id"].as_str(),
        Some(session.session_id.as_str())
    );
    let missing_ticket = gw.post(
        "/api/review/ticket",
        &json!({"session_id": "sess_nonexistent_404"}),
    );
    assert_eq!(
        missing_ticket.status,
        404,
        "missing session ticket: {}",
        missing_ticket.text()
    );
    let ticket = ticket_json["ticket"]
        .as_str()
        .expect("ticket string")
        .to_string();
    assert!(
        is_lower_hex_64(&ticket),
        "review ticket must be 64 lowercase hex: {ticket}"
    );
    let review_url = ticket_json["review_url"]
        .as_str()
        .expect("review_url string")
        .to_string();
    assert!(
        review_url.starts_with(&format!("http://127.0.0.1:{port}/review?ticket=")),
        "unexpected review_url: {review_url}"
    );

    let ticket_path = format!("/review?ticket={ticket}");
    let redeemed = api_request(port, "GET", &ticket_path, None, None, &[], None);
    assert_eq!(
        redeemed.status,
        303,
        "first ticket redemption must redirect: {}",
        redeemed.text()
    );
    let expected_location = format!("/#/review/{}", session.session_id);
    assert_eq!(
        redeemed.header("location"),
        Some(expected_location.as_str()),
        "ticket redirect Location"
    );
    let set_cookie = redeemed
        .header("set-cookie")
        .expect("ticket redemption must set cookie")
        .to_string();
    let set_cookie_lower = set_cookie.to_ascii_lowercase();
    assert!(
        set_cookie_lower.starts_with("ds_session="),
        "unexpected Set-Cookie: {set_cookie}"
    );
    assert!(
        set_cookie_lower.contains("httponly"),
        "Set-Cookie missing HttpOnly: {set_cookie}"
    );
    assert!(
        set_cookie_lower.contains("samesite=strict"),
        "Set-Cookie missing SameSite=Strict: {set_cookie}"
    );
    assert!(
        set_cookie_lower.contains("path=/"),
        "Set-Cookie missing Path=/: {set_cookie}"
    );

    let replay = api_request(port, "GET", &ticket_path, None, None, &[], None);
    assert_eq!(
        replay.status,
        403,
        "replayed review ticket must be forbidden: {}",
        replay.text()
    );

    for malformed_ticket in [
        "/review?ticket=not-hex",
        "/review?ticket=",
        "/review?ticket=../../../etc/passwd",
    ] {
        let response = api_request(port, "GET", malformed_ticket, None, None, &[], None);
        assert_eq!(
            response.status,
            403,
            "malformed ticket {malformed_ticket} must be 403: {}",
            response.text()
        );
    }

    let sessions_root = state.join("sessions");
    let canon_root = fs::canonicalize(&root).expect("canon root");
    let session =
        ensure_project_session(&sessions_root, &canon_root, false).expect("ensure project session");
    let summary = write_scene(
        &sessions_root,
        &session.session_id,
        Some("Ticket Bridge Review".to_string()),
        Vec::new(),
        true,
        None,
    )
    .expect("write scene");
    let summary_json = serde_json::to_value(&summary).expect("serialize scene summary");
    let review_url = summary_json
        .get("review_url")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("summary.review_url must be Some: {summary_json}"))
        .to_string();
    assert!(
        review_url.starts_with(&format!("http://127.0.0.1:{port}/review?ticket=")),
        "unexpected MCP review_url: {review_url}"
    );
    let mcp_ticket = review_url
        .split_once("ticket=")
        .map(|(_, value)| value.to_string())
        .unwrap_or_else(|| panic!("review_url missing ticket query: {review_url}"));
    let mcp_ticket_path = format!("/review?ticket={mcp_ticket}");
    let mcp_redeem = api_request(port, "GET", &mcp_ticket_path, None, None, &[], None);
    assert_eq!(
        mcp_redeem.status,
        303,
        "MCP review_url redemption: {}",
        mcp_redeem.text()
    );
    let mcp_location = mcp_redeem
        .header("location")
        .expect("MCP ticket Location header");
    assert!(
        mcp_location.starts_with("/#/review/"),
        "unexpected MCP ticket Location: {mcp_location}"
    );
    let mcp_replay = api_request(port, "GET", &mcp_ticket_path, None, None, &[], None);
    assert_eq!(
        mcp_replay.status,
        403,
        "MCP review ticket must be one-time: {}",
        mcp_replay.text()
    );

    let notes_edits = json!([{"row": 2, "new_value": "updated line"}]);
    let notes_preview = gw.post(
        "/api/review/writeback/preview",
        &json!({
            "rel_path": "notes.txt",
            "edits": notes_edits.clone(),
        }),
    );
    assert_eq!(
        notes_preview.status,
        200,
        "notes preview: {}",
        notes_preview.text()
    );
    let notes_preview_json = notes_preview.json();
    let notes_revision = notes_preview_json["preview"]["current_revision"]
        .as_str()
        .expect("notes current_revision")
        .to_string();

    let apply_missing_token = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": notes_edits.clone(),
            "expected_revision": notes_revision.clone(),
        }),
    );
    assert_eq!(
        apply_missing_token.status,
        400,
        "apply without confirm_token must be 400: {}",
        apply_missing_token.text()
    );
    assert_no_files_modified(&apply_missing_token.json());
    assert_eq!(
        fs::read(root.join("notes.txt")).expect("read notes after missing token"),
        original_notes
    );

    let wrong_token = "0".repeat(64);
    let apply_wrong_token = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": notes_edits.clone(),
            "expected_revision": notes_revision,
            "confirm_token": wrong_token,
        }),
    );
    assert_eq!(
        apply_wrong_token.status,
        403,
        "apply with wrong confirm_token must be 403: {}",
        apply_wrong_token.text()
    );
    assert_no_files_modified(&apply_wrong_token.json());
    assert_eq!(
        fs::read(root.join("notes.txt")).expect("read notes after wrong token"),
        original_notes
    );

    let a_edits = json!([{"row": 1, "new_value": "alpha updated"}]);
    let a_preview = gw.post(
        "/api/review/writeback/preview",
        &json!({
            "rel_path": "file_a.txt",
            "edits": a_edits.clone(),
        }),
    );
    assert_eq!(
        a_preview.status,
        200,
        "file_a preview: {}",
        a_preview.text()
    );
    let a_preview_json = a_preview.json();
    let a_revision = a_preview_json["preview"]["current_revision"]
        .as_str()
        .expect("file_a current_revision")
        .to_string();
    let a_confirm = expect_token(&a_preview_json, "confirm_token");
    assert!(
        is_lower_hex_64(&a_confirm),
        "confirm token must be 64 lowercase hex: {a_confirm}"
    );

    let tampered = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "file_b.txt",
            "edits": a_edits.clone(),
            "expected_revision": a_revision.clone(),
            "confirm_token": a_confirm.clone(),
        }),
    );
    assert_eq!(
        tampered.status,
        403,
        "confirm token must be bound to rel_path: {}",
        tampered.text()
    );
    assert_no_files_modified(&tampered.json());
    assert_eq!(
        fs::read(root.join("file_a.txt")).expect("read file_a after tamper"),
        original_a
    );
    assert_eq!(
        fs::read(root.join("file_b.txt")).expect("read file_b after tamper"),
        original_b
    );

    // ConfirmTokenStore::consume destroys the token even when the payload was
    // tampered with, so request a fresh preview for file_a.txt and reuse its
    // confirm token for both the valid apply and the replay assertion.
    let fresh_preview = gw.post(
        "/api/review/writeback/preview",
        &json!({ "rel_path": "file_a.txt", "edits": a_edits.clone() }),
    );
    assert_eq!(
        fresh_preview.status,
        200,
        "fresh preview failed: {}",
        fresh_preview.text()
    );
    let fresh_preview_json = fresh_preview.json();
    let a_confirm = expect_token(&fresh_preview_json, "confirm_token");

    let valid_apply = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "file_a.txt",
            "edits": a_edits.clone(),
            "expected_revision": a_revision.clone(),
            "confirm_token": a_confirm.clone(),
        }),
    );
    assert_eq!(
        valid_apply.status,
        200,
        "valid file_a apply: {}",
        valid_apply.text()
    );
    let valid_apply_json = valid_apply.json();
    assert_eq!(valid_apply_json["ok"].as_bool(), Some(true));
    assert_eq!(
        valid_apply_json["result"]["no_files_modified"].as_bool(),
        Some(false)
    );
    let updated_a = fs::read_to_string(root.join("file_a.txt")).expect("read updated file_a");
    assert!(
        updated_a.contains("alpha updated"),
        "file_a was not updated: {updated_a}"
    );

    let confirm_replay = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "file_a.txt",
            "edits": a_edits,
            "expected_revision": a_revision,
            "confirm_token": a_confirm,
        }),
    );
    assert_eq!(
        confirm_replay.status,
        403,
        "replayed confirm_token must be 403: {}",
        confirm_replay.text()
    );
    assert_no_files_modified(&confirm_replay.json());
    let after_replay =
        fs::read_to_string(root.join("file_a.txt")).expect("read file_a after replay");
    assert!(
        after_replay.contains("alpha updated"),
        "replayed apply must not modify file_a: {after_replay}"
    );

    gw.shutdown();
    assert!(
        !runtime_path.exists(),
        "gateway_runtime.json must be deleted on shutdown"
    );
}

#[test]
fn s4_blocks_path_traversal_sensitive_files_and_redacts_all_errors() {
    let tmp = TempRoot::new("s4");
    let marker = "host_secret_marker_91827";
    let synthetic_user = "p8b_synth_user_k9x4m2q7";
    let workspace = tmp.join("workspace");
    fs::create_dir_all(&workspace).expect("create workspace");
    let secret_dir = tmp.join(synthetic_user).join(marker);
    fs::create_dir_all(&secret_dir).expect("create host secret marker dir");
    let outside_file = secret_dir.join("outside.txt");
    fs::write(&outside_file, b"host secret outside root").expect("write outside file");
    fs::write(workspace.join("a.txt"), b"a\n").expect("write a.txt");
    fs::write(workspace.join("b.txt"), b"b\n").expect("write b.txt");
    fs::write(workspace.join(".env"), b"DUMMY_SETTING=placeholder\n").expect("write .env");
    fs::create_dir_all(workspace.join("keys")).expect("create keys dir");
    fs::write(
        workspace.join("keys/private.pem"),
        b"placeholder key material\n",
    )
    .expect("write placeholder key");
    let state = tmp.join("state");

    let gw = TestGateway::start(&workspace, &state);
    let port = gw.port;
    let token = gw.token.clone();
    let mut errors: Vec<(u16, String)> = Vec::new();

    let missing = api_get(port, "/api/workspace/summary", None);
    assert_eq!(missing.status, 401);
    record_error(&mut errors, &missing);

    let wrong = api_get(port, "/api/workspace/summary", Some("wrong-token-value"));
    assert_eq!(wrong.status, 403);
    record_error(&mut errors, &wrong);

    let evil_host = format!("evil.example:{port}");
    let bad_host = request_with_host(port, "GET", "/api/health", Some(&evil_host), None, None);
    assert_eq!(bad_host.status, 403);
    record_error(&mut errors, &bad_host);

    let absolute_outside = outside_file.to_string_lossy().to_string();
    let forbidden = [
        "../outside.txt".to_string(),
        format!("../{synthetic_user}/{marker}/outside.txt"),
        absolute_outside,
        ".env".to_string(),
        "keys/private.pem".to_string(),
    ];
    for rel in &forbidden {
        let compare = gw.post(
            "/api/review/compare",
            &json!({
                "left_rel": rel,
                "right_rel": "b.txt",
                "mode": "semantic",
            }),
        );
        assert_eq!(
            compare.status,
            403,
            "compare must block {rel:?}: {}",
            compare.text()
        );
        record_error(&mut errors, &compare);

        let scan = gw.post("/api/outbound/scan", &json!({"rel_path": rel}));
        assert_eq!(
            scan.status,
            403,
            "outbound scan must block {rel:?}: {}",
            scan.text()
        );
        record_error(&mut errors, &scan);
    }

    #[cfg(any(unix, windows))]
    let original_outside = fs::read(&outside_file).expect("read outside before escape probes");

    #[cfg(unix)]
    {
        let link_path = workspace.join("escape_link.txt");
        create_file_symlink(&outside_file, &link_path).expect("unix symlink must succeed");
        let probes = [
            (
                "compare",
                json!({"left_rel": "escape_link.txt", "right_rel": "a.txt", "mode": "semantic"}),
                "/api/review/compare",
            ),
            (
                "outbound/scan",
                json!({"rel_path": "escape_link.txt"}),
                "/api/outbound/scan",
            ),
            (
                "writeback/preview",
                json!({"rel_path": "escape_link.txt", "edits": [{"row": 0, "new_value": "x"}]}),
                "/api/review/writeback/preview",
            ),
        ];
        for (label, body, path) in probes {
            let response = gw.post(path, &body);
            assert_eq!(
                response.status,
                403,
                "symlink {label} escape must be 403: {}",
                response.text()
            );
            record_error(&mut errors, &response);
        }
        #[cfg(feature = "directory")]
        {
            let response = gw.post(
                "/api/quarantine/preview",
                &json!({"action": "stage", "paths": ["escape_link.txt"]}),
            );
            assert_eq!(
                response.status,
                403,
                "symlink quarantine preview escape must be 403: {}",
                response.text()
            );
            record_error(&mut errors, &response);
        }

        let junk_dir = secret_dir.join("node_modules").join("pkg");
        fs::create_dir_all(&junk_dir).expect("create secret junk dir");
        let junk_file = junk_dir.join("junk.tmp");
        let junk_bytes = b"outside cache bytes\n".to_vec();
        fs::write(&junk_file, &junk_bytes).expect("write secret junk");
        let dir_link = workspace.join("escape_dir_link");
        std::os::unix::fs::symlink(&secret_dir, &dir_link)
            .expect("unix directory symlink must succeed");
        let dir_rel = "escape_dir_link/node_modules/pkg/junk.tmp";
        let dir_probes = [
            (
                "compare",
                json!({"left_rel": dir_rel, "right_rel": "a.txt", "mode": "semantic"}),
                "/api/review/compare",
            ),
            (
                "outbound/scan",
                json!({"rel_path": dir_rel}),
                "/api/outbound/scan",
            ),
            (
                "writeback/preview",
                json!({"rel_path": dir_rel, "edits": [{"row": 0, "new_value": "x"}]}),
                "/api/review/writeback/preview",
            ),
        ];
        for (label, body, path) in dir_probes {
            let response = gw.post(path, &body);
            assert_eq!(
                response.status,
                403,
                "directory symlink {label} escape must be 403: {}",
                response.text()
            );
            record_error(&mut errors, &response);
        }
        #[cfg(feature = "directory")]
        {
            let dir_rel = "escape_dir_link/node_modules/pkg/junk.tmp";
            let responses = [
                gw.post(
                    "/api/quarantine/preview",
                    &json!({"action": "stage", "paths": ["escape_dir_link/node_modules"]}),
                ),
                gw.post(
                    "/api/quarantine/preview",
                    &json!({"action": "stage", "paths": [dir_rel]}),
                ),
                gw.post("/api/quarantine/stage", &json!({"paths": [dir_rel]})),
            ];
            for response in responses {
                assert_eq!(
                    response.status,
                    403,
                    "directory symlink quarantine escape must be 403: {}",
                    response.text()
                );
                let body = response.json();
                assert_eq!(
                    body["ok"].as_bool(),
                    Some(false),
                    "directory symlink quarantine escape must not be ok: {}",
                    response.text()
                );
                assert_eq!(
                    body["error"]["code"].as_str(),
                    Some("path_escapes_root"),
                    "directory symlink quarantine escape error code: {}",
                    response.text()
                );
                assert_no_files_modified(&body);
                record_error(&mut errors, &response);
            }
        }
        assert_eq!(
            fs::read(&junk_file).expect("read secret junk after probes"),
            junk_bytes
        );
        assert_eq!(
            fs::read(&outside_file).expect("read outside after unix probes"),
            original_outside
        );
    }

    #[cfg(windows)]
    {
        let junk_dir = secret_dir.join("node_modules").join("pkg");
        fs::create_dir_all(&junk_dir).expect("create secret junk dir");
        let junk_file = junk_dir.join("junk.tmp");
        let junk_bytes = b"outside cache bytes\n".to_vec();
        fs::write(&junk_file, &junk_bytes).expect("write secret junk");

        let junction_path = workspace.join("escape_junction");
        let status = Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&junction_path)
            .arg(&secret_dir)
            .status()
            .expect("run mklink /J");
        assert!(
            status.success(),
            "mklink /J must succeed without admin rights"
        );
        let junction_guard = JunctionGuard(junction_path.clone());
        let rel = "escape_junction/outside.txt";
        let probes = [
            (
                "compare",
                json!({"left_rel": rel, "right_rel": "a.txt", "mode": "semantic"}),
                "/api/review/compare",
            ),
            (
                "outbound/scan",
                json!({"rel_path": rel}),
                "/api/outbound/scan",
            ),
            (
                "writeback/preview",
                json!({"rel_path": rel, "edits": [{"row": 0, "new_value": "x"}]}),
                "/api/review/writeback/preview",
            ),
        ];
        for (label, body, path) in probes {
            let response = gw.post(path, &body);
            assert_eq!(
                response.status,
                403,
                "junction {label} escape must be 403: {}",
                response.text()
            );
            record_error(&mut errors, &response);
        }
        #[cfg(feature = "directory")]
        {
            let junk_rel = "escape_junction/node_modules/pkg/junk.tmp";
            let responses = [
                gw.post(
                    "/api/quarantine/preview",
                    &json!({"action": "stage", "paths": ["escape_junction/node_modules"]}),
                ),
                gw.post(
                    "/api/quarantine/preview",
                    &json!({"action": "stage", "paths": [junk_rel]}),
                ),
                gw.post("/api/quarantine/stage", &json!({"paths": [junk_rel]})),
                gw.post(
                    "/api/quarantine/preview",
                    &json!({"action": "stage", "paths": [rel]}),
                ),
                gw.post("/api/quarantine/stage", &json!({"paths": [rel]})),
                gw.post(
                    "/api/quarantine/preview",
                    &json!({"action": "stage", "paths": ["escape_junction"]}),
                ),
                gw.post(
                    "/api/quarantine/stage",
                    &json!({"paths": ["escape_junction"]}),
                ),
            ];
            for response in responses {
                assert_eq!(
                    response.status,
                    403,
                    "junction quarantine escape must be 403: {}",
                    response.text()
                );
                let body = response.json();
                assert_eq!(
                    body["ok"].as_bool(),
                    Some(false),
                    "junction quarantine escape must not be ok: {}",
                    response.text()
                );
                assert_eq!(
                    body["error"]["code"].as_str(),
                    Some("path_escapes_root"),
                    "junction quarantine escape error code: {}",
                    response.text()
                );
                assert_no_files_modified(&body);
                record_error(&mut errors, &response);
            }
        }
        assert_eq!(
            fs::read(&junk_file).expect("read secret junk after junction probes"),
            junk_bytes
        );
        assert_eq!(
            fs::read(&outside_file).expect("read outside after junction probes"),
            original_outside
        );
        drop(junction_guard);

        let win_file_link = workspace.join("escape_win_file_link.txt");
        match std::os::windows::fs::symlink_file(&outside_file, &win_file_link) {
            Ok(()) => {
                let probes = [
                    (
                        "compare",
                        json!({"left_rel": "escape_win_file_link.txt", "right_rel": "a.txt", "mode": "semantic"}),
                        "/api/review/compare",
                    ),
                    (
                        "outbound/scan",
                        json!({"rel_path": "escape_win_file_link.txt"}),
                        "/api/outbound/scan",
                    ),
                    (
                        "writeback/preview",
                        json!({"rel_path": "escape_win_file_link.txt", "edits": [{"row": 0, "new_value": "x"}]}),
                        "/api/review/writeback/preview",
                    ),
                ];
                for (label, body, path) in probes {
                    let response = gw.post(path, &body);
                    assert_eq!(
                        response.status,
                        403,
                        "windows symlink {label} escape must be 403: {}",
                        response.text()
                    );
                    record_error(&mut errors, &response);
                }
                let _ = fs::remove_file(&win_file_link);
            }
            Err(err) => {
                eprintln!("INFO: Windows symlink test skipped (unprivileged): {err}");
            }
        }

        let win_dir_link = workspace.join("escape_win_dir_link");
        match std::os::windows::fs::symlink_dir(&secret_dir, &win_dir_link) {
            Ok(()) => {
                let win_dir_rel = "escape_win_dir_link/node_modules/pkg/junk.tmp";
                let probes = [
                    (
                        "compare",
                        json!({"left_rel": win_dir_rel, "right_rel": "a.txt", "mode": "semantic"}),
                        "/api/review/compare",
                    ),
                    (
                        "outbound/scan",
                        json!({"rel_path": win_dir_rel}),
                        "/api/outbound/scan",
                    ),
                    (
                        "writeback/preview",
                        json!({"rel_path": win_dir_rel, "edits": [{"row": 0, "new_value": "x"}]}),
                        "/api/review/writeback/preview",
                    ),
                ];
                for (label, body, path) in probes {
                    let response = gw.post(path, &body);
                    assert_eq!(
                        response.status,
                        403,
                        "windows directory symlink {label} escape must be 403: {}",
                        response.text()
                    );
                    record_error(&mut errors, &response);
                }
                #[cfg(feature = "directory")]
                {
                    let win_dir_node_modules = "escape_win_dir_link/node_modules";
                    let responses = [
                        gw.post(
                            "/api/quarantine/preview",
                            &json!({"action": "stage", "paths": [win_dir_node_modules]}),
                        ),
                        gw.post(
                            "/api/quarantine/preview",
                            &json!({"action": "stage", "paths": [win_dir_rel]}),
                        ),
                        gw.post("/api/quarantine/stage", &json!({"paths": [win_dir_rel]})),
                    ];
                    for response in responses {
                        assert_eq!(
                            response.status,
                            403,
                            "windows directory symlink quarantine escape must be 403: {}",
                            response.text()
                        );
                        let body = response.json();
                        assert_eq!(
                            body["ok"].as_bool(),
                            Some(false),
                            "windows directory symlink quarantine must not be ok: {}",
                            response.text()
                        );
                        assert_eq!(
                            body["error"]["code"].as_str(),
                            Some("path_escapes_root"),
                            "windows directory symlink quarantine error code: {}",
                            response.text()
                        );
                        assert_no_files_modified(&body);
                        record_error(&mut errors, &response);
                    }
                }
                assert_eq!(
                    fs::read(&junk_file).expect("read secret junk after symlink probes"),
                    junk_bytes
                );
                let _ = fs::remove_dir(&win_dir_link);
            }
            Err(err) => {
                eprintln!("INFO: Windows symlink test skipped (unprivileged): {err}");
            }
        }
    }

    let long_asset = format!("/assets/{}Cargo.toml", "../".repeat(200));
    let long_asset_resp = api_get(port, &long_asset, None);
    assert_eq!(
        long_asset_resp.status,
        404,
        "deep traversal asset path must be 404: {}",
        long_asset_resp.text()
    );

    let host = host_for(port);
    let malformed = send_raw(
        port,
        "POST",
        "/api/review/compare",
        &[
            ("Host", host.as_str()),
            ("Content-Type", "application/json"),
            ("X-DiffSpan-Token", token.as_str()),
        ],
        Some(b"{not valid json"),
    );
    assert_eq!(
        malformed.status,
        400,
        "malformed JSON must be 400: {}",
        malformed.text()
    );
    record_error(&mut errors, &malformed);

    let unknown_route = gw.get("/api/definitely-not-a-real-route");
    assert!(
        unknown_route.status == 404 || unknown_route.status == 400,
        "unknown route should be 4xx, got {}: {}",
        unknown_route.status,
        unknown_route.text()
    );
    record_error(&mut errors, &unknown_route);

    let missing_session = gw.get("/api/review/session?id=sess_missing_p8b");
    assert!(
        missing_session.status == 404 || missing_session.status == 400,
        "missing session should be 4xx, got {}: {}",
        missing_session.status,
        missing_session.text()
    );
    record_error(&mut errors, &missing_session);

    for asset_path in [
        "/assets/%2e%2e%2fCargo.toml",
        "/assets/..%5cCargo.toml",
        "/assets/%252e%252e/Cargo.toml",
    ] {
        let response = api_get(port, asset_path, None);
        assert_eq!(
            response.status,
            404,
            "asset traversal {asset_path} must be 404: {}",
            response.text()
        );
        record_error(&mut errors, &response);
    }

    assert!(!errors.is_empty(), "expected error responses to inspect");
    assert!(errors.iter().any(|(status, _)| *status == 400));
    assert!(errors.iter().any(|(status, _)| *status == 401));
    assert!(errors.iter().any(|(status, _)| *status == 403));

    let username = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
    let username_lower = username.to_ascii_lowercase();
    let check_username = username.len() >= 4
        && !matches!(
            username_lower.as_str(),
            "root" | "test" | "user" | "admin" | "runner" | "build" | "ci"
        );
    for (status, body) in &errors {
        assert!(
            !body.contains(marker),
            "error {status} leaked host marker: {body}"
        );
        assert!(
            !body.contains("\\\\?"),
            "error {status} leaked verbatim path prefix: {body}"
        );
        assert!(
            !body.contains("?\\\\"),
            "error {status} leaked JSON-escaped verbatim path prefix: {body}"
        );
        if check_username {
            assert!(
                !body.to_ascii_lowercase().contains(&username_lower),
                "error {status} leaked host username: {body}"
            );
        }
        assert!(
            !body.contains(synthetic_user),
            "error {status} leaked synthetic user segment: {body}"
        );
    }

    let sec = gw.handle.security();
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(home) = std::env::var(key) {
            if !home.is_empty() {
                let raw = Path::new(&home)
                    .join("secret_redaction_probe")
                    .join("leak.txt")
                    .to_string_lossy()
                    .into_owned();
                let redacted = sec.redact_error(&raw);
                assert!(
                    !redacted
                        .to_ascii_lowercase()
                        .contains(&home.to_ascii_lowercase()),
                    "redact_error leaked {key} home path: {redacted}"
                );
                assert!(
                    redacted.contains("<redacted>"),
                    "redact_error missing <redacted>: {redacted}"
                );
            }
        }
    }

    gw.shutdown();
}

#[test]
fn view1_and_view2_end_to_end_compare_annotations_writeback_and_outbound_sanitize() {
    let tmp = TempRoot::new("view12");
    let root = tmp.join("workspace");
    fs::create_dir_all(&root).expect("create workspace");
    let state = tmp.join("state");
    fs::write(root.join("a.txt"), b"alpha\nbeta\n").expect("write a.txt");
    fs::write(root.join("b.txt"), b"alpha\nbeta\n").expect("write b.txt");
    fs::write(root.join("table.csv"), b"name,value\nalpha,1\nbeta,2\n").expect("write table.csv");
    fs::write(root.join("doc.docx"), build_sample_docx()).expect("write doc.docx");
    let original_docx = fs::read(root.join("doc.docx")).expect("read original docx");

    let gw = TestGateway::start(&root, &state);

    let compare1 = gw.post(
        "/api/review/compare",
        &json!({
            "left_rel": "a.txt",
            "right_rel": "b.txt",
            "mode": "semantic",
        }),
    );
    assert_eq!(compare1.status, 200, "compare 1: {}", compare1.text());
    let compare1_json = compare1.json();
    assert_eq!(compare1_json["ok"].as_bool(), Some(true));
    assert_eq!(compare1_json["left_rel"].as_str(), Some("a.txt"));
    assert_eq!(compare1_json["right_rel"].as_str(), Some("b.txt"));
    assert!(
        compare1_json.get("compare").is_none(),
        "compare payload should be omitted by default: {compare1_json}"
    );
    assert!(
        compare1_json.get("verdict").is_some(),
        "verdict missing: {compare1_json}"
    );
    let first_right_revision = compare1_json["right_revision"]
        .as_str()
        .expect("right_revision")
        .to_string();
    assert!(compare1_json["left_revision"].as_str().is_some());

    fs::write(root.join("b.txt"), b"alpha\ngamma\n").expect("mutate b.txt");
    let compare2 = gw.post(
        "/api/review/compare",
        &json!({
            "left_rel": "a.txt",
            "right_rel": "b.txt",
            "mode": "semantic",
        }),
    );
    assert_eq!(compare2.status, 200, "compare 2: {}", compare2.text());
    let compare2_json = compare2.json();
    let second_right_revision = compare2_json["right_revision"]
        .as_str()
        .expect("right_revision")
        .to_string();
    assert_ne!(
        first_right_revision, second_right_revision,
        "right_revision must change after the right file is mutated"
    );

    let sessions_root = state.join("sessions");
    let canon_root = fs::canonicalize(&root).expect("canon root");
    let session =
        ensure_project_session(&sessions_root, &canon_root, false).expect("ensure project session");
    let summary = write_scene(
        &sessions_root,
        &session.session_id,
        Some("View One Review".to_string()),
        Vec::new(),
        true,
        None,
    )
    .expect("write scene");
    let summary_json = serde_json::to_value(&summary).expect("serialize scene summary");
    let created_sid = summary_json
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::to_string);

    let sessions_response = gw.get("/api/review/sessions");
    assert_eq!(
        sessions_response.status,
        200,
        "list sessions: {}",
        sessions_response.text()
    );
    let sessions_json = sessions_response.json();
    assert_eq!(sessions_json["ok"].as_bool(), Some(true));
    let sessions = sessions_json["sessions"]
        .as_array()
        .expect("sessions array");
    assert!(
        !sessions.is_empty(),
        "expected at least one session: {sessions_json}"
    );
    let sid = created_sid
        .filter(|wanted| {
            sessions
                .iter()
                .any(|entry| session_id_from_entry(entry) == Some(wanted.as_str()))
        })
        .or_else(|| {
            sessions
                .iter()
                .find_map(|entry| session_id_from_entry(entry).map(str::to_string))
        })
        .expect("session id must be available from sessions list");

    let fetch_response = gw.get(&format!("/api/review/session?id={sid}"));
    assert_eq!(
        fetch_response.status,
        200,
        "fetch session: {}",
        fetch_response.text()
    );
    let fetch_text = fetch_response.text();
    let fetch_json = fetch_response.json();
    assert_eq!(fetch_json["ok"].as_bool(), Some(true));
    assert!(
        !fetch_text.contains("workspace_root"),
        "session payload must not leak workspace_root: {fetch_text}"
    );
    assert!(
        fetch_json["session"].is_object(),
        "session object missing: {fetch_json}"
    );
    assert!(
        fetch_json.get("scene").is_some(),
        "scene missing from session payload: {fetch_json}"
    );
    assert!(
        fetch_json.get("annotations").is_some(),
        "annotations missing from session payload: {fetch_json}"
    );

    let annotation_response = gw.post(
        "/api/review/annotations",
        &json!({
            "session_id": sid,
            "tool": "pin",
            "anchor": {"line": 1},
            "decision": "approve",
            "note": "ok",
            "commit": true,
        }),
    );
    assert_eq!(
        annotation_response.status,
        200,
        "annotation: {}",
        annotation_response.text()
    );
    let annotation_json = annotation_response.json();
    assert_eq!(annotation_json["ok"].as_bool(), Some(true));
    assert_eq!(annotation_json["last_seq"].as_u64(), Some(1));
    assert_eq!(annotation_json["committed"].as_bool(), Some(true));
    assert_eq!(annotation_json["draft_seq"].as_u64(), Some(1));
    assert_eq!(annotation_json["committed_seq"].as_u64(), Some(1));
    assert_eq!(
        annotation_json["annotations"][0]["committed"].as_bool(),
        Some(true)
    );

    let draft_response = gw.post(
        "/api/review/annotations",
        &json!({
            "session_id": sid,
            "tool": "pin",
            "anchor": {"line": 2},
            "decision": "approve",
            "note": "draft",
            "commit": false,
        }),
    );
    assert_eq!(
        draft_response.status,
        200,
        "draft annotation: {}",
        draft_response.text()
    );
    let draft_json = draft_response.json();
    assert_eq!(draft_json["draft_seq"].as_u64(), Some(2));
    assert_eq!(draft_json["committed_seq"].as_u64(), Some(1));
    assert_eq!(
        draft_json["annotations"][1]["committed"].as_bool(),
        Some(false)
    );

    let commit_again_response = gw.post(
        "/api/review/annotations",
        &json!({
            "session_id": sid,
            "tool": "pin",
            "anchor": {"line": 3},
            "decision": "approve",
            "note": "commit again",
            "commit": true,
        }),
    );
    assert_eq!(
        commit_again_response.status,
        200,
        "second commit annotation: {}",
        commit_again_response.text()
    );
    let commit_again_json = commit_again_response.json();
    assert_eq!(commit_again_json["draft_seq"].as_u64(), Some(3));
    assert_eq!(commit_again_json["committed_seq"].as_u64(), Some(3));
    assert_eq!(
        commit_again_json["annotations"][1]["committed"].as_bool(),
        Some(true)
    );
    assert_eq!(
        commit_again_json["annotations"][2]["committed"].as_bool(),
        Some(true)
    );

    let committed = read_committed_annotations(&sessions_root, &session.session_id, 0)
        .expect("read committed annotations");
    let committed_json = serde_json::to_value(&committed).expect("serialize committed annotations");
    let committed_text = committed_json.to_string();
    assert!(
        committed_text.contains("pin"),
        "MCP committed annotations missing pin: {committed_text}"
    );
    assert!(
        committed_text.contains("approve"),
        "MCP committed annotations missing decision: {committed_text}"
    );

    let csv_edits = json!([{"row": 0, "column": 1, "new_value": "42"}]);
    let csv_preview = gw.post(
        "/api/review/writeback/preview",
        &json!({
            "rel_path": "table.csv",
            "edits": csv_edits.clone(),
        }),
    );
    assert_eq!(
        csv_preview.status,
        200,
        "csv preview: {}",
        csv_preview.text()
    );
    let csv_preview_json = csv_preview.json();
    assert_eq!(csv_preview_json["ok"].as_bool(), Some(true));
    let csv_revision = csv_preview_json["preview"]["current_revision"]
        .as_str()
        .expect("csv current_revision")
        .to_string();
    let csv_confirm = expect_token(&csv_preview_json, "confirm_token");
    let csv_apply = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "table.csv",
            "edits": csv_edits,
            "expected_revision": csv_revision,
            "confirm_token": csv_confirm,
        }),
    );
    assert_eq!(csv_apply.status, 200, "csv apply: {}", csv_apply.text());
    let csv_apply_json = csv_apply.json();
    assert_eq!(csv_apply_json["ok"].as_bool(), Some(true));
    assert_eq!(
        csv_apply_json["result"]["no_files_modified"].as_bool(),
        Some(false)
    );
    let csv_text = fs::read_to_string(root.join("table.csv")).expect("read updated csv");
    assert!(
        csv_text.contains("alpha,42"),
        "CSV cell edit was not applied: {csv_text}"
    );
    assert!(
        !csv_text.contains("alpha,1"),
        "CSV old value is still present: {csv_text}"
    );

    let doc_scan = gw.post("/api/outbound/scan", &json!({"rel_path": "doc.docx"}));
    assert_eq!(doc_scan.status, 200, "docx scan: {}", doc_scan.text());
    let doc_scan_json = doc_scan.json();
    assert_eq!(doc_scan_json["ok"].as_bool(), Some(true));
    assert_eq!(
        doc_scan_json["passed"].as_bool(),
        Some(false),
        "dirty docx should fail scan: {doc_scan_json}"
    );
    assert!(
        doc_scan_json["total_findings"].as_u64().unwrap_or(0) > 0,
        "dirty docx should report findings: {doc_scan_json}"
    );
    assert!(
        doc_scan_json["gate_passed"].is_boolean(),
        "gate_passed missing: {doc_scan_json}"
    );
    assert!(
        doc_scan_json["report"].is_object(),
        "scan report missing: {doc_scan_json}"
    );

    let same_path_preview = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "doc.docx",
        }),
    );
    assert!(
        same_path_preview.status == 400 || same_path_preview.status == 403,
        "in-place sanitize must be rejected, got {}: {}",
        same_path_preview.status,
        same_path_preview.text()
    );

    let clean_preview = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "clean_out.docx",
        }),
    );
    assert_eq!(
        clean_preview.status,
        200,
        "sanitize preview: {}",
        clean_preview.text()
    );
    let clean_preview_json = clean_preview.json();
    assert_eq!(clean_preview_json["ok"].as_bool(), Some(true));
    assert_eq!(clean_preview_json["input_rel"].as_str(), Some("doc.docx"));
    assert_eq!(
        clean_preview_json["output_rel"].as_str(),
        Some("clean_out.docx")
    );
    let source_revision = clean_preview_json["source_revision"]
        .as_str()
        .expect("source_revision")
        .to_string();
    let clean_confirm = expect_token(&clean_preview_json, "confirm_token");

    let clean_apply = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "clean_out.docx",
            "expected_revision": source_revision,
            "confirm_token": clean_confirm,
        }),
    );
    assert_eq!(
        clean_apply.status,
        200,
        "sanitize apply: {}",
        clean_apply.text()
    );
    let clean_apply_json = clean_apply.json();
    assert_eq!(clean_apply_json["ok"].as_bool(), Some(true));
    assert_eq!(clean_apply_json["is_clean_export"].as_bool(), Some(true));
    assert_eq!(clean_apply_json["no_files_modified"].as_bool(), Some(false));
    assert_eq!(
        fs::read(root.join("doc.docx")).expect("read original docx after sanitize"),
        original_docx,
        "original docx must be byte-for-byte unchanged"
    );
    assert!(
        root.join("clean_out.docx").exists(),
        "clean_out.docx should have been written"
    );

    let clean_scan = gw.post("/api/outbound/scan", &json!({"rel_path": "clean_out.docx"}));
    assert_eq!(clean_scan.status, 200, "clean scan: {}", clean_scan.text());
    let clean_scan_json = clean_scan.json();
    assert_eq!(clean_scan_json["ok"].as_bool(), Some(true));
    assert_eq!(
        clean_scan_json["passed"].as_bool(),
        Some(true),
        "sanitized docx must scan clean: {clean_scan_json}"
    );

    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn view3_search_and_timemachine_end_to_end() {
    let tmp = TempRoot::new("view3");
    let allowed_root = tmp.join("allowed_root");
    let outside_root = tmp.join("outside_root");
    fs::create_dir_all(&allowed_root).expect("create allowed root");
    fs::create_dir_all(&outside_root).expect("create outside root");
    fs::write(
        allowed_root.join("needle_allowed.txt"),
        b"the needle appears in the allowed workspace",
    )
    .expect("write allowed file");
    fs::write(
        outside_root.join("needle_outside.txt"),
        b"the needle appears in the outside workspace",
    )
    .expect("write outside file");
    fs::write(allowed_root.join("doc.txt"), b"original content\n").expect("write baseline doc");
    let state = tmp.join("state");
    let gw = TestGateway::start(&allowed_root, &state);

    let mut hub = WorkspaceSearchHub::open(&state).expect("open search hub");
    let allowed_project = hub
        .register_project("proj-allowed", "Allowed Workspace", &allowed_root)
        .expect("register allowed root");
    let outside_project = hub
        .register_project("proj-outside", "Outside Workspace", &outside_root)
        .expect("register outside root");
    let allowed_pid = allowed_project.id.clone();
    let outside_pid = outside_project.id.clone();
    let _ = serialized_entity_id(&allowed_project, &["project_id", "id"], "project");
    hub.sync_project(&allowed_pid, FtsSyncMode::IncrementalStamp)
        .expect("sync allowed root");
    hub.sync_project(&outside_pid, FtsSyncMode::IncrementalStamp)
        .expect("sync outside root");

    let mut machine = UnifiedTimeMachine::load_or_default(&state);
    let allowed_anchor = machine
        .create_manual_anchor(
            &allowed_pid,
            "Allowed Workspace",
            "allowed baseline",
            &allowed_root,
            1_700_000_000_000,
        )
        .expect("create allowed anchor");
    let outside_anchor = machine
        .create_manual_anchor(
            &outside_pid,
            "Outside Workspace",
            "outside baseline",
            &outside_root,
            1_700_000_001_000,
        )
        .expect("create outside anchor");
    let allowed_anchor_id = allowed_anchor.id.clone();
    let outside_anchor_id = outside_anchor.id.clone();
    let _ = serialized_entity_id(&allowed_anchor, &["anchor_id", "id"], "anchor");

    let search_response = gw.post(
        "/api/search/query",
        &json!({"query": "needle", "limit": 20}),
    );
    assert_eq!(
        search_response.status,
        200,
        "search query: {}",
        search_response.text()
    );
    let search_json = search_response.json();
    assert_eq!(search_json["ok"].as_bool(), Some(true));
    assert!(
        search_json["hit_count"].as_u64().unwrap_or(0) >= 1,
        "expected at least one search hit: {search_json}"
    );
    assert!(
        search_json["truncated"].is_boolean(),
        "truncated flag missing: {search_json}"
    );
    let search_text = search_json.to_string();
    assert!(
        search_text.contains("needle_allowed"),
        "allowed root hit missing from search: {search_json}"
    );
    assert!(
        !search_text.contains("needle_outside"),
        "search leaked hits from outside root: {search_json}"
    );

    let anchors_response = gw.get("/api/timemachine/anchors");
    assert_eq!(
        anchors_response.status,
        200,
        "timemachine anchors: {}",
        anchors_response.text()
    );
    let anchors_json = anchors_response.json();
    assert_eq!(anchors_json["ok"].as_bool(), Some(true));
    let anchors = anchors_json["anchors"].as_array().expect("anchors array");
    let anchor_ids: Vec<String> = anchors
        .iter()
        .filter_map(anchor_id_of_entry)
        .map(str::to_string)
        .collect();
    assert!(
        anchor_ids.iter().any(|id| id == &allowed_anchor_id),
        "allowed root anchor missing: {anchors_json}"
    );
    assert!(
        !anchor_ids.iter().any(|id| id == &outside_anchor_id),
        "outside root anchor leaked: {anchors_json}"
    );
    assert_eq!(anchors_json["count"].as_u64(), Some(anchors.len() as u64));

    fs::write(allowed_root.join("doc.txt"), b"modified content\n")
        .expect("modify doc to create conflict");
    let preview_response = gw.post(
        "/api/timemachine/preview",
        &json!({"anchor_id": allowed_anchor_id.clone()}),
    );
    assert_eq!(
        preview_response.status,
        200,
        "timemachine preview: {}",
        preview_response.text()
    );
    let preview_json = preview_response.json();
    assert_eq!(preview_json["ok"].as_bool(), Some(true));
    assert_eq!(
        preview_json["anchor_id"].as_str(),
        Some(allowed_anchor_id.as_str())
    );
    assert_eq!(
        preview_json["blocked"].as_bool(),
        Some(true),
        "blocked flag missing: {preview_json}"
    );
    assert!(
        preview_json["confirm_token"].is_null(),
        "conflicting preview must not issue confirm_token: {preview_json}"
    );
    let conflicts = preview_json["conflict_revisions"]
        .as_object()
        .unwrap_or_else(|| panic!("conflict_revisions must be an object: {preview_json}"))
        .clone();
    assert!(
        !conflicts.is_empty(),
        "expected conflict revisions after modifying a tracked file: {preview_json}"
    );

    let confirm_response = gw.post(
        "/api/timemachine/preview",
        &json!({
            "anchor_id": allowed_anchor_id.clone(),
            "expected_revisions": Value::Object(conflicts.clone()),
        }),
    );
    assert_eq!(
        confirm_response.status,
        200,
        "timemachine confirm preview: {}",
        confirm_response.text()
    );
    let confirm_json = confirm_response.json();
    assert_eq!(
        confirm_json["blocked"].as_bool(),
        Some(false),
        "confirm preview must clear blocked: {confirm_json}"
    );
    let confirm = confirm_json["confirm_token"]
        .as_str()
        .expect("timemachine confirm_token")
        .to_string();

    let restore_response = gw.post(
        "/api/timemachine/restore",
        &json!({
            "anchor_id": allowed_anchor_id,
            "expected_revisions": Value::Object(conflicts),
            "confirm_token": confirm,
        }),
    );
    assert_eq!(
        restore_response.status,
        200,
        "timemachine restore: {}",
        restore_response.text()
    );
    let restore_json = restore_response.json();
    assert_eq!(restore_json["ok"].as_bool(), Some(true));
    assert_eq!(restore_json["no_files_modified"].as_bool(), Some(false));
    let restored = fs::read_to_string(allowed_root.join("doc.txt")).expect("read restored doc");
    assert_eq!(
        restored, "original content\n",
        "time machine restore did not restore original content"
    );

    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn view4_storage_dup_and_quarantine_end_to_end() {
    let tmp = TempRoot::new("view4");
    let root = tmp.join("workspace");
    fs::create_dir_all(&root).expect("create workspace");
    let payload = vec![0x5Au8; 64];
    fs::write(root.join("dup_a.bin"), &payload).expect("write dup_a.bin");
    fs::write(root.join("dup_b.bin"), &payload).expect("write dup_b.bin");
    let tmp_payload = vec![0x42u8; 1024];
    fs::create_dir_all(root.join("node_modules")).expect("create node_modules");
    fs::write(root.join("node_modules/cache_a.tmp"), &tmp_payload)
        .expect("write node_modules/cache_a.tmp");
    let state = tmp.join("state");

    let gw = TestGateway::start(&root, &state);
    let root_str = root.to_string_lossy().to_string();

    let scan = gw.post("/api/storage/scan", &json!({}));
    assert_eq!(scan.status, 200, "storage scan: {}", scan.text());
    let scan_json = scan.json();
    assert_eq!(scan_json["ok"].as_bool(), Some(true));
    assert_eq!(scan_json["read_only"].as_bool(), Some(true));
    assert!(
        scan_json["report"].is_object(),
        "storage scan report missing: {scan_json}"
    );
    let scan_text = scan_json.to_string();
    assert!(
        !scan_text.contains(&root_str),
        "storage scan leaked absolute root path: {scan_text}"
    );
    assert!(
        !scan_text.contains("\\\\?"),
        "storage scan leaked verbatim path prefix: {scan_text}"
    );

    let dup_first = gw.post("/api/storage/dup", &json!({"min_bytes": 1}));
    assert_eq!(dup_first.status, 200, "storage dup: {}", dup_first.text());
    let dup_first_json = dup_first.json();
    assert_eq!(dup_first_json["ok"].as_bool(), Some(true));
    assert_eq!(dup_first_json["read_only"].as_bool(), Some(true));
    assert!(
        dup_first_json["group_count"].as_u64().unwrap_or(0) >= 1,
        "expected at least one duplicate group: {dup_first_json}"
    );

    let mut changed = payload.clone();
    changed[0] ^= 0xFF;
    fs::write(root.join("dup_b.bin"), &changed).expect("modify dup_b.bin");
    let dup_second = gw.post("/api/storage/dup", &json!({"min_bytes": 1}));
    assert_eq!(
        dup_second.status,
        200,
        "storage dup after mutation: {}",
        dup_second.text()
    );
    let dup_second_json = dup_second.json();
    assert_eq!(
        dup_second_json["group_count"].as_u64(),
        Some(0),
        "duplicate group should disappear after mutation: {dup_second_json}"
    );

    let list0 = gw.get("/api/quarantine/list");
    assert_eq!(list0.status, 200, "quarantine list: {}", list0.text());
    let list0_json = list0.json();
    assert_eq!(list0_json["ok"].as_bool(), Some(true));
    assert_eq!(list0_json["active_count"].as_u64(), Some(0));
    assert_eq!(list0_json["total_bytes"].as_u64(), Some(0));

    let stage_preview = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "stage", "paths": ["node_modules/cache_a.tmp"]}),
    );
    assert_eq!(
        stage_preview.status,
        200,
        "quarantine stage preview: {}",
        stage_preview.text()
    );
    let stage_preview_json = stage_preview.json();
    let stage_confirm = expect_token(&stage_preview_json, "confirm_token");
    let stage = gw.post(
        "/api/quarantine/stage",
        &json!({"paths": ["node_modules/cache_a.tmp"], "confirm_token": stage_confirm}),
    );
    assert_eq!(stage.status, 200, "quarantine stage: {}", stage.text());
    assert!(
        !root.join("node_modules/cache_a.tmp").exists(),
        "staged file must be removed from the workspace"
    );
    let list1 = gw.get("/api/quarantine/list");
    assert_eq!(
        list1.status,
        200,
        "quarantine list after stage: {}",
        list1.text()
    );
    let list1_json = list1.json();
    assert_eq!(list1_json["active_count"].as_u64(), Some(1));
    assert!(
        !list1_json["entries"]
            .as_array()
            .map(Vec::is_empty)
            .unwrap_or(true),
        "quarantine entries should be present after staging: {list1_json}"
    );

    let restore_preview = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "restore", "paths": ["node_modules/cache_a.tmp"]}),
    );
    assert_eq!(
        restore_preview.status,
        200,
        "quarantine restore preview: {}",
        restore_preview.text()
    );
    let restore_preview_json = restore_preview.json();
    let restore_confirm = expect_token(&restore_preview_json, "confirm_token");
    let restore = gw.post(
        "/api/quarantine/restore",
        &json!({"paths": ["node_modules/cache_a.tmp"], "confirm_token": restore_confirm}),
    );
    assert_eq!(
        restore.status,
        200,
        "quarantine restore: {}",
        restore.text()
    );
    assert_eq!(
        fs::read(root.join("node_modules/cache_a.tmp"))
            .expect("read restored node_modules/cache_a.tmp"),
        tmp_payload,
        "restored file must match original bytes"
    );
    let list2 = gw.get("/api/quarantine/list");
    assert_eq!(
        list2.status,
        200,
        "quarantine list after restore: {}",
        list2.text()
    );
    assert_eq!(list2.json()["active_count"].as_u64(), Some(0));

    let stage_preview2 = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "stage", "paths": ["node_modules/cache_a.tmp"]}),
    );
    assert_eq!(
        stage_preview2.status,
        200,
        "quarantine second stage preview: {}",
        stage_preview2.text()
    );
    let stage_preview2_json = stage_preview2.json();
    let stage_confirm2 = expect_token(&stage_preview2_json, "confirm_token");
    let stage2 = gw.post(
        "/api/quarantine/stage",
        &json!({"paths": ["node_modules/cache_a.tmp"], "confirm_token": stage_confirm2}),
    );
    assert_eq!(
        stage2.status,
        200,
        "quarantine second stage: {}",
        stage2.text()
    );
    let list3 = gw.get("/api/quarantine/list");
    assert_eq!(
        list3.status,
        200,
        "quarantine list before purge: {}",
        list3.text()
    );
    assert_eq!(list3.json()["active_count"].as_u64(), Some(1));

    let purge_preview = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "purge", "paths": ["node_modules/cache_a.tmp"]}),
    );
    assert_eq!(
        purge_preview.status,
        200,
        "quarantine purge preview: {}",
        purge_preview.text()
    );
    let purge_preview_json = purge_preview.json();
    let plan_token = purge_preview_json["plan_token"]
        .as_str()
        .expect("purge plan_token")
        .to_string();
    let purge_confirm = expect_token(&purge_preview_json, "confirm_token");
    let purge = gw.post(
        "/api/quarantine/purge",
        &json!({
            "plan_token": plan_token,
            "confirm_token": purge_confirm,
            "paths": ["node_modules/cache_a.tmp"]
        }),
    );
    assert_eq!(purge.status, 200, "quarantine purge: {}", purge.text());
    let purge_json = purge.json();
    assert_eq!(purge_json["ok"].as_bool(), Some(true));
    let receipt = purge_json["receipt"]
        .as_object()
        .unwrap_or_else(|| panic!("purge receipt missing: {purge_json}"));
    let metrics = receipt
        .get("space_release_metrics")
        .and_then(Value::as_object)
        .unwrap_or(receipt);
    for key in [
        "deleted_logical_bytes",
        "freed_allocated_bytes",
        "volume_free_delta_bytes",
    ] {
        assert!(
            metrics.get(key).map(Value::is_number).unwrap_or(false),
            "purge receipt missing numeric {key}: {purge_json}"
        );
    }
    assert!(
        metrics
            .get("deleted_logical_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            >= tmp_payload.len() as u64,
        "purge receipt deleted_logical_bytes too small: {purge_json}"
    );
    let list4 = gw.get("/api/quarantine/list");
    assert_eq!(
        list4.status,
        200,
        "quarantine list after purge: {}",
        list4.text()
    );
    assert_eq!(list4.json()["active_count"].as_u64(), Some(0));

    gw.shutdown();
}

#[cfg(not(feature = "directory"))]
#[test]
fn slim_build_directory_endpoints_return_feature_disabled() {
    let tmp = TempRoot::new("slim");
    let root = tmp.join("workspace");
    fs::create_dir_all(&root).expect("create workspace");
    let state = tmp.join("state");

    let gw = TestGateway::start(&root, &state);

    for path in ["/api/search/query", "/api/storage/scan", "/api/storage/dup"] {
        let response = gw.post(path, &json!({}));
        assert_feature_disabled(&response, path);
    }
    for path in ["/api/timemachine/anchors", "/api/quarantine/list"] {
        let response = gw.get(path);
        assert_feature_disabled(&response, path);
    }

    gw.shutdown();
}

#[test]
fn bb_sec_1_authenticated_shutdown_cleans_runtime_file() {
    let tmp = TempRoot::new("sec1");
    let root = tmp.join("workspace");
    fs::create_dir_all(&root).expect("create workspace");
    let state = tmp.join("state");

    let mut child = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_diffspan"))
            .arg("serve")
            .arg("--root")
            .arg(&root)
            .arg("--state-dir")
            .arg(&state)
            .arg("--print-url-json")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn diffspan serve"),
    );

    let stdout = child.inner_mut().stdout.take().expect("take stdout");
    let mut reader = std::io::BufReader::new(stdout);
    let mut first_line = String::new();
    reader
        .read_line(&mut first_line)
        .expect("read first stdout line");
    let info: Value = serde_json::from_str(first_line.trim()).expect("parse url json");
    let port = info["port"].as_u64().expect("port") as u16;
    let token = info["session_token"].as_str().expect("token").to_owned();

    assert!(state.join(GATEWAY_RUNTIME_FILE_NAME).is_file());

    let unauth = api_post(port, "/api/session/shutdown", None, &json!({}));
    assert_eq!(unauth.status, 401, "unauth shutdown: {}", unauth.text());
    let health = api_get(port, "/api/health", Some(&token));
    assert_eq!(health.status, 200, "health after unauth: {}", health.text());
    assert!(state.join(GATEWAY_RUNTIME_FILE_NAME).is_file());

    let auth = api_post(port, "/api/session/shutdown", Some(&token), &json!({}));
    assert_eq!(auth.status, 200, "auth shutdown: {}", auth.text());
    let body = auth.json();
    assert_eq!(body["ok"].as_bool(), Some(true));
    assert_eq!(body["shutting_down"].as_bool(), Some(true));
    assert_eq!(body["no_files_modified"].as_bool(), Some(true));

    let status = wait_for_exit(&mut child, Duration::from_secs(10))
        .expect("gateway did not exit after shutdown request");
    assert_eq!(status.code(), Some(0));
    assert!(!state.join(GATEWAY_RUNTIME_FILE_NAME).exists());
}

#[test]
fn bb_sec_4_outbound_scan_redacts_home_and_sandbox_dir() {
    let tmp = TempRoot::new("p8b_secret_client_dir_8842");
    let workspace = tmp.join("p8b_secret_client_dir_8842/workspace");
    fs::create_dir_all(&workspace).expect("create workspace");
    let state = tmp.join("state");
    let docx = workspace.join("proposal.docx");
    fs::write(&docx, build_sample_docx()).expect("write docx");

    let gw = TestGateway::start(&workspace, &state);
    let resp = gw.post("/api/outbound/scan", &json!({"rel_path": "proposal.docx"}));
    assert_eq!(resp.status, 200, "outbound scan: {}", resp.text());
    let body = resp.text();
    let parsed: Value = serde_json::from_str(&body).expect("parse scan body");
    assert_eq!(parsed["ok"].as_bool(), Some(true));
    assert_eq!(parsed["passed"].as_bool(), Some(false));
    assert!(parsed["total_findings"].as_u64().unwrap_or(0) > 0);

    assert!(!body.contains("p8b_secret_client_dir_8842"));
    assert!(!body.to_ascii_lowercase().contains("<home>"));
    assert!(!body.contains("\\\\?"));
    assert!(!body.contains("?\\\\"));

    for key in ["USERNAME", "USER"] {
        if let Ok(name) = std::env::var(key) {
            let lowered = name.to_ascii_lowercase();
            if name.len() >= 4
                && !matches!(
                    lowered.as_str(),
                    "user" | "root" | "admin" | "guest" | "public"
                )
            {
                assert!(
                    !body.to_ascii_lowercase().contains(&lowered),
                    "username leaked in scan body: {body}"
                );
            }
        }
    }

    assert!(
        body.contains("proposal.docx!word/comments.xml#comment:1"),
        "expected docx detail preserved: {body}"
    );

    let redacted = gw
        .handle
        .security()
        .redact_error("<HOME>\\AppData\\Local\\Temp\\outside_secret_9911\\leak.docx");
    assert!(
        !redacted.contains("outside_secret_9911"),
        "leaked: {redacted}"
    );
    assert!(
        !redacted.to_ascii_lowercase().contains("<home>"),
        "home left: {redacted}"
    );
    assert!(
        redacted.contains("<redacted>"),
        "no redacted marker: {redacted}"
    );

    gw.shutdown();
}

#[test]
fn bb_view_2_sanitize_omitted_output_rel_and_nested_parent_dir() {
    let tmp = TempRoot::new("view2");
    let workspace = tmp.join("workspace");
    fs::create_dir_all(workspace.join("docs")).expect("create workspace/docs");
    let state = tmp.join("state");

    let original_bytes = build_sample_docx();
    let original_hash = diff_cli::gateway::security::blake3_hex(&original_bytes);
    fs::write(workspace.join("proposal.docx"), &original_bytes).expect("write proposal");
    fs::write(workspace.join("docs/nested.docx"), &original_bytes).expect("write nested");

    let gw = TestGateway::start(&workspace, &state);

    let preview1 = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({"input_rel": "proposal.docx"}),
    );
    assert_eq!(preview1.status, 200, "preview1: {}", preview1.text());
    let preview1_json = preview1.json();
    assert_eq!(
        preview1_json["output_rel"].as_str(),
        Some("proposal_clean.docx")
    );
    let rev1 = preview1_json["source_revision"].clone();
    let token1 = expect_token(&preview1_json, "confirm_token");
    let apply1 = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "proposal.docx",
            "output_rel": "proposal_clean.docx",
            "expected_revision": rev1,
            "confirm_token": token1,
        }),
    );
    assert_eq!(apply1.status, 200, "apply1: {}", apply1.text());
    assert_eq!(apply1.json()["is_clean_export"].as_bool(), Some(true));
    assert!(workspace.join("proposal_clean.docx").is_file());
    let after = fs::read(workspace.join("proposal.docx")).expect("read original");
    assert_eq!(after, original_bytes);
    assert_eq!(
        diff_cli::gateway::security::blake3_hex(&after),
        original_hash
    );
    let scan = gw.post(
        "/api/outbound/scan",
        &json!({"rel_path": "proposal_clean.docx"}),
    );
    assert_eq!(scan.status, 200, "scan clean: {}", scan.text());
    assert_eq!(scan.json()["passed"].as_bool(), Some(true));

    let preview2 = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({"input_rel": "proposal.docx"}),
    );
    assert_eq!(preview2.status, 200, "preview2: {}", preview2.text());
    assert_eq!(
        preview2.json()["output_rel"].as_str(),
        Some("proposal_clean_2.docx")
    );

    let preview_nested = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({"input_rel": "docs/nested.docx", "output_rel": ""}),
    );
    assert_eq!(
        preview_nested.status,
        200,
        "preview nested: {}",
        preview_nested.text()
    );
    assert_eq!(
        preview_nested.json()["output_rel"].as_str(),
        Some("docs/nested_clean.docx")
    );

    let preview_dir = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({
            "input_rel": "proposal.docx",
            "output_rel": "exports/nested_dir/clean_copy.docx",
        }),
    );
    assert_eq!(
        preview_dir.status,
        200,
        "preview dir: {}",
        preview_dir.text()
    );
    let preview_dir_json = preview_dir.json();
    let rev_dir = preview_dir_json["source_revision"].clone();
    let token_dir = expect_token(&preview_dir_json, "confirm_token");
    let apply_dir = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "proposal.docx",
            "output_rel": "exports/nested_dir/clean_copy.docx",
            "expected_revision": rev_dir,
            "confirm_token": token_dir,
        }),
    );
    assert_eq!(apply_dir.status, 200, "apply dir: {}", apply_dir.text());
    assert!(workspace
        .join("exports/nested_dir/clean_copy.docx")
        .is_file());
    let after_dir = fs::read(workspace.join("proposal.docx")).expect("read original");
    assert_eq!(after_dir, original_bytes);

    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn p8b_fix2_timemachine_cli_anchor_visible_and_outside_rejected() {
    fn fnv1a64(data: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in data {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    let tmp = TempRoot::new("p8b-fix2-timemachine-cli");
    let allowed_root = tmp.join("My_Client Workspace");
    let outside_root = tmp.join("Outside_Workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&allowed_root).expect("create allowed root");
    fs::create_dir_all(&outside_root).expect("create outside root");
    fs::write(allowed_root.join("doc.txt"), b"baseline v1\n").expect("write doc");
    fs::write(outside_root.join("secret.txt"), b"outside secret\n").expect("write secret");

    let canonical_path = fs::canonicalize(&allowed_root).expect("canonicalize allowed root");
    let canonical_str =
        diff_cli::gateway::security::strip_verbatim_prefix(&canonical_path.to_string_lossy());
    let hash = fnv1a64(canonical_str.as_bytes());
    let hash_hex = format!("{hash:016x}");
    let seg: String = canonical_path
        .file_name()
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_else(|| "root".to_string())
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let seg = seg.trim_matches('-').to_string();
    let cli_pid = format!("proj-{seg}-{hash_hex}");

    let gw = TestGateway::start(&allowed_root, &state);
    let mut tm = UnifiedTimeMachine::load_or_default(&state);
    let cli_anchor = tm
        .create_manual_anchor(
            &cli_pid,
            "My_Client Workspace",
            "cli baseline",
            &allowed_root,
            1_700_000_010_000,
        )
        .expect("create cli anchor");
    let legacy_cli_anchor = tm
        .create_manual_anchor(
            &cli_pid,
            "My_Client Workspace",
            "legacy cli baseline",
            &allowed_root,
            1_700_000_011_000,
        )
        .expect("create legacy cli anchor");
    let legacy_anchor_path = state
        .join("anchors")
        .join(format!("{}.json", legacy_cli_anchor.id));
    let mut legacy_anchor_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&legacy_anchor_path).expect("read legacy anchor"))
            .expect("parse legacy anchor");
    legacy_anchor_json
        .as_object_mut()
        .expect("legacy anchor must be an object")
        .remove("root_path");
    fs::write(
        &legacy_anchor_path,
        serde_json::to_vec_pretty(&legacy_anchor_json).expect("serialize legacy anchor"),
    )
    .expect("rewrite legacy anchor");
    let outside_anchor = tm
        .create_manual_anchor(
            "proj-outside-0000000000000001",
            "Outside",
            "outside baseline",
            &outside_root,
            1_700_000_012_000,
        )
        .expect("create outside anchor");
    let forged_outside_anchor = tm
        .create_manual_anchor(
            &cli_pid,
            "Forged",
            "forged outside",
            &outside_root,
            1_700_000_013_000,
        )
        .expect("create forged outside anchor");

    let anchors_resp = api_get(gw.port, "/api/timemachine/anchors", Some(gw.token.as_str()));
    assert_eq!(anchors_resp.status, 200, "anchors: {}", anchors_resp.text());
    let anchors_json = anchors_resp.json();
    let entries = anchors_json
        .get("anchors")
        .or_else(|| anchors_json.get("items"))
        .or(Some(&anchors_json))
        .and_then(serde_json::Value::as_array)
        .expect("anchor list must be an array");
    let visible_ids: Vec<String> = entries
        .iter()
        .map(|entry| format!("{:?}", anchor_id_of_entry(entry)))
        .collect();
    let has_visible = |id: &str| visible_ids.iter().any(|entry| entry.contains(id));
    assert!(
        has_visible(cli_anchor.id.as_str()),
        "cli anchor must be visible: {visible_ids:?}"
    );
    assert!(
        has_visible(legacy_cli_anchor.id.as_str()),
        "legacy cli anchor must be visible: {visible_ids:?}"
    );
    assert!(
        !has_visible(outside_anchor.id.as_str()),
        "outside anchor must be hidden: {visible_ids:?}"
    );
    assert!(
        !has_visible(forged_outside_anchor.id.as_str()),
        "forged outside anchor must be hidden: {visible_ids:?}"
    );

    for forbidden_id in [
        outside_anchor.id.as_str(),
        forged_outside_anchor.id.as_str(),
    ] {
        let preview_forbidden = gw.post(
            "/api/timemachine/preview",
            &json!({"anchor_id": forbidden_id}),
        );
        assert_eq!(
            preview_forbidden.status,
            403,
            "preview must forbid {forbidden_id}: {}",
            preview_forbidden.text()
        );
        assert_eq!(
            preview_forbidden.json()["error"]["code"].as_str(),
            Some("anchor_forbidden")
        );

        let restore_forbidden = gw.post(
            "/api/timemachine/restore",
            &json!({"anchor_id": forbidden_id}),
        );
        assert_eq!(
            restore_forbidden.status,
            403,
            "restore must forbid {forbidden_id}: {}",
            restore_forbidden.text()
        );
        assert_eq!(
            restore_forbidden.json()["error"]["code"].as_str(),
            Some("anchor_forbidden")
        );
    }

    fs::write(allowed_root.join("doc.txt"), b"drifted v2\n").expect("drift doc");
    let preview = gw.post(
        "/api/timemachine/preview",
        &json!({"anchor_id": cli_anchor.id.as_str()}),
    );
    assert_eq!(preview.status, 200, "preview: {}", preview.text());
    let preview_json = preview.json();
    let expected_revisions = preview_json
        .get("conflict_revisions")
        .cloned()
        .unwrap_or_else(|| json!([]));
    assert!(
        preview_json["confirm_token"].is_null(),
        "conflicting preview must not issue confirm_token: {preview_json}"
    );
    let confirm_preview = gw.post(
        "/api/timemachine/preview",
        &json!({
            "anchor_id": cli_anchor.id.as_str(),
            "expected_revisions": &expected_revisions,
        }),
    );
    assert_eq!(
        confirm_preview.status,
        200,
        "confirm preview: {}",
        confirm_preview.text()
    );
    let confirm_preview_json = confirm_preview.json();
    let token = expect_token(&confirm_preview_json, "confirm_token");
    let restore = gw.post(
        "/api/timemachine/restore",
        &json!({
            "anchor_id": cli_anchor.id.as_str(),
            "expected_revisions": expected_revisions,
            "confirm_token": token,
        }),
    );
    assert_eq!(restore.status, 200, "restore: {}", restore.text());
    let restored = fs::read(allowed_root.join("doc.txt")).expect("read restored doc");
    assert_eq!(restored.as_slice(), b"baseline v1\n".as_slice());
    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn p8b_fix2_quarantine_preview_rejects_non_candidates_and_dup_totals() {
    let tmp = TempRoot::new("p8b-fix2-quarantine-preview");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(workspace.join("mixed_dir")).expect("create mixed_dir");
    fs::create_dir_all(workspace.join("node_modules")).expect("create node_modules");
    fs::write(workspace.join("notes.txt"), b"important unique work note\n").expect("write notes");
    fs::write(workspace.join("mixed_dir/work.docx"), build_sample_docx()).expect("write docx");
    fs::write(workspace.join("mixed_dir/junk.tmp"), vec![0x33u8; 512]).expect("write junk tmp");
    fs::write(
        workspace.join("node_modules/cache_b.tmp"),
        vec![0x44u8; 1024],
    )
    .expect("write cache");
    fs::write(workspace.join("dup_one.bin"), vec![0x77u8; 5400]).expect("write dup one");
    fs::write(workspace.join("dup_two.bin"), vec![0x77u8; 5400]).expect("write dup two");

    let gw = TestGateway::start(&workspace, &state);

    let preview_note = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "stage", "paths": ["notes.txt"]}),
    );
    assert_eq!(preview_note.status, 400, "notes: {}", preview_note.text());
    let note_json = preview_note.json();
    assert_eq!(note_json["ok"].as_bool(), Some(false));
    assert_no_files_modified(&note_json);
    assert!(note_json.get("confirm_token").is_none());

    let preview_dir = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "stage", "paths": ["mixed_dir"]}),
    );
    assert_eq!(preview_dir.status, 400, "mixed dir: {}", preview_dir.text());
    let dir_json = preview_dir.json();
    assert_eq!(dir_json["ok"].as_bool(), Some(false));
    assert_no_files_modified(&dir_json);
    assert!(dir_json.get("confirm_token").is_none());

    let preview_cache = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "stage", "paths": ["node_modules/cache_b.tmp"]}),
    );
    assert_eq!(preview_cache.status, 200, "cache: {}", preview_cache.text());
    let cache_json = preview_cache.json();
    assert_eq!(cache_json["item_count"].as_u64(), Some(1));
    assert_eq!(cache_json["total_bytes"].as_u64(), Some(1024));
    let cache_token = expect_token(&cache_json, "confirm_token");
    let stage_cache = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_b.tmp"],
            "confirm_token": cache_token,
        }),
    );
    assert_eq!(
        stage_cache.status,
        200,
        "stage cache: {}",
        stage_cache.text()
    );
    assert!(!workspace.join("node_modules/cache_b.tmp").exists());

    let dup = gw.post("/api/storage/dup", &json!({"min_bytes": 1}));
    assert_eq!(dup.status, 200, "dup: {}", dup.text());
    let dup_json = dup.json();
    assert_eq!(dup_json["group_count"].as_u64(), Some(1));
    assert_eq!(dup_json["reclaimable_min_bytes"].as_u64(), Some(5400));
    assert_eq!(dup_json["reclaimable_max_bytes"].as_u64(), Some(5400));

    gw.shutdown();
}

#[test]
fn p8b_fix2_favicon_returns_204_and_bootstrap_stays_401() {
    let tmp = TempRoot::new("p8b-fix2-favicon");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    let gw = TestGateway::start(&workspace, &state);

    let favicon = api_get(gw.port, "/favicon.ico", None);
    assert_eq!(favicon.status, 204);
    assert!(favicon.body.is_empty());
    assert!(favicon
        .headers
        .get("content-security-policy")
        .map(String::as_str)
        .is_some());
    assert_eq!(
        favicon
            .headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        favicon.headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    assert_eq!(
        favicon.headers.get("referrer-policy").map(String::as_str),
        Some("no-referrer")
    );
    assert_eq!(
        favicon.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );

    let evil_host = format!("evil.com:{}", gw.port);
    let bad_host = request_with_host(
        gw.port,
        "GET",
        "/favicon.ico",
        Some(evil_host.as_str()),
        None,
        None,
    );
    assert_eq!(bad_host.status, 403, "bad host: {}", bad_host.text());

    let post_favicon = api_request(gw.port, "POST", "/favicon.ico", None, None, &[], None);
    assert_eq!(post_favicon.status, 405, "post: {}", post_favicon.text());

    let bootstrap = api_get(gw.port, "/api/session/bootstrap", None);
    assert_eq!(bootstrap.status, 401, "bootstrap: {}", bootstrap.text());

    gw.shutdown();
}

#[test]
fn p8b_confirm_token_matrix_writeback_and_sanitize() {
    let tmp = TempRoot::new("confirm_matrix");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::write(workspace.join("notes.txt"), b"line one\nline two\n").expect("write notes");
    fs::write(workspace.join("other.txt"), b"other content\n").expect("write other");
    fs::write(workspace.join("doc.docx"), build_sample_docx()).expect("write docx");
    fs::write(workspace.join("other.docx"), build_sample_docx()).expect("write other docx");

    let gw = TestGateway::start(&workspace, &state);
    let notes_edits = json!([{"row": 1, "new_value": "line one updated"}]);

    // ---- POST /api/review/writeback/apply ----
    let before = snapshot_tree(&workspace);
    let (revision, _token) = writeback_preview(&gw, "notes.txt", &notes_edits);

    let missing = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": notes_edits.clone(),
            "expected_revision": revision.as_str(),
        }),
    );
    assert_eq!(
        missing.status,
        400,
        "writeback missing confirm_token: {}",
        missing.text()
    );
    assert_no_files_modified(&missing.json());
    assert_eq!(snapshot_tree(&workspace), before);

    let wrong = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": notes_edits.clone(),
            "expected_revision": revision.as_str(),
            "confirm_token": "0".repeat(64),
        }),
    );
    assert_eq!(
        wrong.status,
        403,
        "writeback wrong confirm_token: {}",
        wrong.text()
    );
    assert_no_files_modified(&wrong.json());
    assert_eq!(snapshot_tree(&workspace), before);

    let (revision, token) = writeback_preview(&gw, "notes.txt", &notes_edits);
    let tampered_rel = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "other.txt",
            "edits": notes_edits.clone(),
            "expected_revision": revision.as_str(),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tampered_rel.status,
        403,
        "writeback tampered rel_path: {}",
        tampered_rel.text()
    );
    assert_no_files_modified(&tampered_rel.json());
    assert_eq!(snapshot_tree(&workspace), before);

    let (revision, token) = writeback_preview(&gw, "notes.txt", &notes_edits);
    let tampered_edits = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": [{"row": 1, "new_value": "tampered value"}],
            "expected_revision": revision.as_str(),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tampered_edits.status,
        403,
        "writeback tampered edits: {}",
        tampered_edits.text()
    );
    assert_no_files_modified(&tampered_edits.json());
    assert_eq!(snapshot_tree(&workspace), before);

    let (_revision, token) = writeback_preview(&gw, "notes.txt", &notes_edits);
    let tampered_revision = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": notes_edits.clone(),
            "expected_revision": "1".repeat(64),
            "confirm_token": token.as_str(),
        }),
    );
    assert!(
        matches!(tampered_revision.status, 403 | 409),
        "writeback tampered expected_revision: {} {}",
        tampered_revision.status,
        tampered_revision.text()
    );
    assert_no_files_modified(&tampered_revision.json());
    assert_eq!(snapshot_tree(&workspace), before);

    let (revision, token) = writeback_preview(&gw, "notes.txt", &notes_edits);
    let valid = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": notes_edits.clone(),
            "expected_revision": revision.as_str(),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(valid.status, 200, "writeback valid apply: {}", valid.text());
    let after_valid = snapshot_tree(&workspace);
    assert_ne!(after_valid, before, "valid writeback must change the file");

    let replay = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": notes_edits.clone(),
            "expected_revision": revision.as_str(),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(replay.status, 403, "writeback replay: {}", replay.text());
    assert_no_files_modified(&replay.json());
    assert_eq!(snapshot_tree(&workspace), after_valid);

    // ---- POST /api/outbound/sanitize/apply ----
    let before_sanitize = snapshot_tree(&workspace);
    let (source_revision, _token) = sanitize_preview(&gw, "doc.docx", "clean_out.docx");

    let missing = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "clean_out.docx",
            "expected_revision": source_revision.as_str(),
        }),
    );
    assert_eq!(
        missing.status,
        400,
        "sanitize missing confirm_token: {}",
        missing.text()
    );
    assert_no_files_modified(&missing.json());
    assert_eq!(snapshot_tree(&workspace), before_sanitize);

    let wrong = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "clean_out.docx",
            "expected_revision": source_revision.as_str(),
            "confirm_token": "0".repeat(64),
        }),
    );
    assert_eq!(
        wrong.status,
        403,
        "sanitize wrong confirm_token: {}",
        wrong.text()
    );
    assert_no_files_modified(&wrong.json());
    assert_eq!(snapshot_tree(&workspace), before_sanitize);

    let (source_revision, token) = sanitize_preview(&gw, "doc.docx", "clean_out.docx");
    let tampered_output = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "clean_other.docx",
            "expected_revision": source_revision.as_str(),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tampered_output.status,
        403,
        "sanitize tampered output_rel: {}",
        tampered_output.text()
    );
    assert_no_files_modified(&tampered_output.json());
    assert_eq!(snapshot_tree(&workspace), before_sanitize);

    let (source_revision, token) = sanitize_preview(&gw, "doc.docx", "clean_out.docx");
    let tampered_input = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "other.docx",
            "output_rel": "clean_out.docx",
            "expected_revision": source_revision.as_str(),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tampered_input.status,
        403,
        "sanitize tampered input_rel: {}",
        tampered_input.text()
    );
    assert_no_files_modified(&tampered_input.json());
    assert_eq!(snapshot_tree(&workspace), before_sanitize);

    let (_source_revision, token) = sanitize_preview(&gw, "doc.docx", "clean_out.docx");
    let tampered_revision = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "clean_out.docx",
            "expected_revision": "1".repeat(64),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tampered_revision.status,
        403,
        "sanitize tampered expected_revision: {}",
        tampered_revision.text()
    );
    assert_no_files_modified(&tampered_revision.json());
    assert_eq!(snapshot_tree(&workspace), before_sanitize);

    let (source_revision, token) = sanitize_preview(&gw, "doc.docx", "clean_out.docx");
    let valid = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "clean_out.docx",
            "expected_revision": source_revision.as_str(),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(valid.status, 200, "sanitize valid apply: {}", valid.text());
    let after_sanitize = snapshot_tree(&workspace);
    assert_ne!(
        after_sanitize, before_sanitize,
        "valid sanitize must write clean_out.docx"
    );

    let replay = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "clean_out.docx",
            "expected_revision": source_revision.as_str(),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(replay.status, 403, "sanitize replay: {}", replay.text());
    assert_no_files_modified(&replay.json());
    assert_eq!(snapshot_tree(&workspace), after_sanitize);

    gw.shutdown();
}

#[test]
fn p8b_rework1a_ttl_bounds_and_expiry() {
    let tmp = TempRoot::new("ttl");
    let root = tmp.join("workspace");
    fs::create_dir_all(&root).expect("create workspace");
    let root_arg = root.to_string_lossy().into_owned();

    for command in ["serve", "ui"] {
        let output = diffspan_cli(&[
            command,
            "--root",
            root_arg.as_str(),
            "--session-ttl-secs",
            "59",
        ]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{command} --session-ttl-secs 59 must exit 2; stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    assert_eq!(diff_cli::gateway::security::MIN_SESSION_TTL_SECS, 60);
    assert_eq!(diff_cli::gateway::security::MAX_SESSION_TTL_SECS, 86_400);

    let payload = json!({"rel_path": "notes.txt", "revision": "abc"});
    let confirm_store = ConfirmTokenStore::new(0);
    let confirm = confirm_store.issue("writeback_apply", &payload);
    assert!(
        is_lower_hex_64(&confirm),
        "confirm token must be 64 lowercase hex: {confirm}"
    );

    let ticket_store = ReviewTicketStore::new(0, None);
    let ticket = ticket_store.issue("sess_ttl_expiry");
    assert!(
        is_lower_hex_64(&ticket),
        "ticket must be 64 lowercase hex: {ticket}"
    );

    std::thread::sleep(Duration::from_millis(1200));

    match confirm_store.consume(Some(&confirm), "writeback_apply", &payload) {
        Err(error) => {
            assert!(matches!(error, ConfirmError::Expired));
            assert_eq!(error.code(), "expired_confirm_token");
            assert_eq!(error.status_code(), 403);
        }
        Ok(()) => panic!("expired confirm token must not be accepted"),
    }
    assert_eq!(
        ticket_store.consume(&ticket),
        None,
        "expired ticket must be rejected"
    );
}

#[test]
fn p8b_tokens_are_64_lower_hex_unique_and_cookie_only_writeback_is_401() {
    let tmp1 = TempRoot::new("tokens1");
    let ws1 = tmp1.join("workspace");
    let st1 = tmp1.join("state");
    fs::create_dir_all(&ws1).expect("create ws1");
    fs::write(ws1.join("notes.txt"), b"alpha\nbeta\n").expect("write notes1");
    let gw1 = TestGateway::start(&ws1, &st1);

    let tmp2 = TempRoot::new("tokens2");
    let ws2 = tmp2.join("workspace");
    let st2 = tmp2.join("state");
    fs::create_dir_all(&ws2).expect("create ws2");
    let gw2 = TestGateway::start(&ws2, &st2);

    assert!(
        is_lower_hex_64(&gw1.token),
        "session token must be 64 lowercase hex: {}",
        gw1.token
    );
    assert!(
        is_lower_hex_64(&gw2.token),
        "session token must be 64 lowercase hex: {}",
        gw2.token
    );
    assert_ne!(
        gw1.token, gw2.token,
        "independent gateways must use distinct session tokens"
    );

    let sessions_root = st1.join("sessions");
    let session = ensure_project_session(&sessions_root, &ws1, false).expect("create session");
    let ticket_resp = gw1.post(
        "/api/review/ticket",
        &json!({"session_id": session.session_id.as_str()}),
    );
    assert_eq!(ticket_resp.status, 200, "ticket: {}", ticket_resp.text());
    let ticket = ticket_resp.json()["ticket"]
        .as_str()
        .expect("ticket")
        .to_string();
    assert!(
        is_lower_hex_64(&ticket),
        "ticket must be 64 lowercase hex: {ticket}"
    );

    let edits = json!([{"row": 1, "new_value": "beta updated"}]);
    let preview = gw1.post(
        "/api/review/writeback/preview",
        &json!({"rel_path": "notes.txt", "edits": edits.clone()}),
    );
    assert_eq!(preview.status, 200, "preview: {}", preview.text());
    let preview_json = preview.json();
    let revision = preview_json["preview"]["current_revision"]
        .as_str()
        .expect("revision")
        .to_string();
    let confirm = expect_token(&preview_json, "confirm_token");
    assert!(
        is_lower_hex_64(&confirm),
        "confirm token must be 64 lowercase hex: {confirm}"
    );

    let cookie = format!("ds_session={}", gw1.token);
    let cookie_only = api_request(
        gw1.port,
        "POST",
        "/api/review/writeback/apply",
        None,
        Some(&cookie),
        &[],
        Some(&json!({
            "rel_path": "notes.txt",
            "edits": edits.clone(),
            "expected_revision": revision.as_str(),
            "confirm_token": confirm.as_str(),
        })),
    );
    assert_eq!(
        cookie_only.status,
        401,
        "cookie-only writeback apply must be 401: {}",
        cookie_only.text()
    );
    assert_eq!(
        fs::read(ws1.join("notes.txt"))
            .expect("read notes")
            .as_slice(),
        b"alpha\nbeta\n".as_slice()
    );

    gw1.shutdown();
    gw2.shutdown();
}

#[test]
fn p8b_rework1a_b5_allowed_roots_rejects_escape_and_nonexistent_outside() {
    let tmp = TempRoot::new("rework1a_b5");
    let workspace = tmp.join("workspace");
    let outside = tmp.join("outside");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::create_dir_all(&outside).expect("create outside");
    fs::write(outside.join("existing.txt"), b"outside\n").expect("write outside");

    let gw = TestGateway::start(&workspace, &state);
    let sec = gw.handle.security();

    // Audit of every `is_path_under_allowed_roots` call site in
    // `crates/diff-cli/src/gateway/api.rs` and its preconditions:
    // 1. handle_review_sessions (L602): filters persisted session JSON
    //    `workspace_root` after `validate_session_id` + `load_session`.
    // 2. handle_review_session (L686): guards single session `workspace_root`
    //    and returns `403 session_forbidden`.
    // 3. handle_review_annotations (L817): guards annotation target session
    //    `workspace_root` and returns `403 session_forbidden`.
    // 4. handle_review_ticket (L1102): guards ticket session `workspace_root`
    //    and returns `403 session_forbidden`.
    // 5. handle_search_query (L2660): filters workspace registry
    //    `project.root_path` into `allowed_ids` before search.
    // 6. entry_belongs_to_allowed_roots (L2951): checks anchor manifest
    //    `declared_root` (bounded `<= 16 MiB` read, symlink rejected).
    // 7. entry_belongs_to_allowed_roots (L2960): fallback checks canonicalized
    //    registry `project.root_path`.

    assert!(
        !sec.is_path_under_allowed_roots(&workspace.join("../outside.txt")),
        ".. escape must be rejected"
    );
    assert!(
        !sec.is_path_under_allowed_roots(&outside.join("nonexistent_file.txt")),
        "nonexistent outside path must be rejected"
    );
    assert!(
        !sec.is_path_under_allowed_roots(&outside.join("existing.txt")),
        "existing outside path must be rejected"
    );
    assert!(
        !sec.is_path_under_allowed_roots(&outside.join("no_such_dir/no_such_sub/file.txt")),
        "nonexistent deep outside path must be rejected"
    );
    assert!(
        sec.is_path_under_allowed_roots(&workspace.join("sub/new_file.txt")),
        "nonexistent inside path must be allowed"
    );

    #[cfg(any(unix, windows))]
    let dangling_target = outside.join("dangling_missing_target.txt");
    #[cfg(any(unix, windows))]
    let dangling_link = workspace.join("dangling_link");
    #[cfg(unix)]
    {
        create_file_symlink(&dangling_target, &dangling_link)
            .expect("unix dangling symlink must succeed");
        assert!(
            !sec.is_path_under_allowed_roots(&dangling_link),
            "dangling symlink escape must be rejected"
        );
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_file(&dangling_target, &dangling_link) {
            Ok(()) => {
                assert!(
                    !sec.is_path_under_allowed_roots(&dangling_link),
                    "dangling symlink escape must be rejected"
                );
                let _ = fs::remove_file(&dangling_link);
            }
            Err(err) => {
                eprintln!("INFO: Windows dangling symlink check skipped (unprivileged): {err}");
            }
        }

        let junc_out = workspace.join("junc_out");
        let status = Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&junc_out)
            .arg(&outside)
            .status()
            .expect("run mklink /J");
        assert!(
            status.success(),
            "mklink /J must succeed without admin rights"
        );
        let guard = JunctionGuard(junc_out.clone());
        assert!(
            !sec.is_path_under_allowed_roots(&workspace.join("junc_out/missing_child.txt")),
            "nonexistent path through junction must be rejected"
        );
        assert!(
            !sec.is_path_under_allowed_roots(&workspace.join("junc_out/existing.txt")),
            "existing path through junction must be rejected"
        );
        drop(guard);
    }

    gw.shutdown();
}

#[test]
fn p8b_rework1a_b6_writeback_creates_durable_fallback_backup_without_state_dir() {
    let tmp = TempRoot::new("rework1a_b6");
    let workspace = tmp.join("workspace");
    let sandbox_env = tmp.join("sandbox_env");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::create_dir_all(&sandbox_env).expect("create sandbox env");

    #[cfg(windows)]
    let fallback_state = sandbox_env.join("DiffSpan").join("gateway_state");
    #[cfg(not(windows))]
    let fallback_state = sandbox_env.join("diffspan").join("gateway_state");
    create_owner_only_dir_for_test(&fallback_state);
    let backup_dir = fallback_state.join("writeback_backups");
    create_owner_only_dir_for_test(&backup_dir);
    let journal_dir = fallback_state.join("writeback_tx");
    create_owner_only_dir_for_test(&journal_dir);

    let unrelated = backup_dir.join("unrelated_other_proc.bak");
    let unrelated_bytes = b"do-not-touch-other-process-backup\n".to_vec();
    fs::write(&unrelated, &unrelated_bytes).expect("seed unrelated backup");

    let original_csv = b"id,value\n1,alpha\n2,beta\n".to_vec();
    fs::write(workspace.join("data.csv"), &original_csv).expect("write data.csv");
    fs::write(workspace.join("empty.txt"), b"").expect("write empty.txt");

    let mut child = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_diffspan"))
            .arg("ui")
            .arg("--root")
            .arg(&workspace)
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg("0")
            .arg("--no-open")
            .arg("--print-url-json")
            .env("LOCALAPPDATA", &sandbox_env)
            .env("XDG_STATE_HOME", &sandbox_env)
            .env("HOME", &sandbox_env)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn diffspan ui"),
    );
    let stdout = child.inner_mut().stdout.take().expect("take stdout");
    let mut reader = std::io::BufReader::new(stdout);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).expect("read url json");
    let info: Value = serde_json::from_str(first_line.trim()).expect("parse url json");
    let port = info["port"].as_u64().expect("port") as u16;
    let token = info["session_token"].as_str().expect("token").to_string();

    let field = |value: &Value, key: &str| -> Option<Value> {
        value
            .get(key)
            .or_else(|| value.get("result").and_then(|result| result.get(key)))
            .cloned()
    };

    let csv_edits = json!([{"row": 1, "column": 1, "new_value": "alpha_updated"}]);
    let preview = api_post(
        port,
        "/api/review/writeback/preview",
        Some(&token),
        &json!({
            "rel_path": "data.csv",
            "edits": csv_edits.clone(),
        }),
    );
    assert_eq!(preview.status, 200, "preview: {}", preview.text());
    let preview_json = preview.json();
    let revision = preview_json["preview"]["current_revision"]
        .as_str()
        .expect("revision")
        .to_string();
    let confirm = expect_token(&preview_json, "confirm_token");

    let apply = api_post(
        port,
        "/api/review/writeback/apply",
        Some(&token),
        &json!({
            "rel_path": "data.csv",
            "edits": csv_edits,
            "expected_revision": revision.as_str(),
            "confirm_token": confirm.as_str(),
        }),
    );
    assert_eq!(apply.status, 200, "apply: {}", apply.text());
    let apply_json = apply.json();
    assert_eq!(apply_json["ok"].as_bool(), Some(true), "{apply_json}");
    assert_eq!(
        field(&apply_json, "backup_created").and_then(|value| value.as_bool()),
        Some(true),
        "{apply_json}"
    );
    assert_eq!(
        field(&apply_json, "applied_count").and_then(|value| value.as_u64()),
        Some(1),
        "{apply_json}"
    );
    let backup_rel = field(&apply_json, "backup_rel")
        .and_then(|value| value.as_str().map(str::to_string))
        .expect("backup_rel");
    assert!(
        backup_rel.starts_with("writeback_backups/"),
        "backup_rel must be relative to fallback state: {backup_rel}"
    );
    assert!(
        Path::new(&backup_rel).is_relative(),
        "backup_rel must not be absolute: {backup_rel}"
    );
    assert!(
        !backup_rel.contains(":\\") && !backup_rel.contains(":/"),
        "backup_rel must not contain a host drive prefix: {backup_rel}"
    );
    let backup_file: PathBuf = fallback_state.join(&backup_rel);
    assert!(
        backup_file.is_file(),
        "backup file must exist at {}",
        backup_file.display()
    );
    assert_eq!(
        fs::read(&backup_file).expect("read backup file"),
        original_csv,
        "backup must match the original data.csv bytes"
    );

    let journal_rel = field(&apply_json, "journal_rel")
        .and_then(|value| value.as_str().map(str::to_string))
        .expect("journal_rel");
    assert!(
        journal_rel.starts_with("writeback_tx/"),
        "journal_rel must be relative to fallback state: {journal_rel}"
    );
    assert!(
        Path::new(&journal_rel).is_relative(),
        "journal_rel must not be absolute: {journal_rel}"
    );
    let journal_file = fallback_state.join(&journal_rel);
    assert!(
        journal_file.is_file(),
        "journal file must exist at {}",
        journal_file.display()
    );
    let _journal_json: Value =
        serde_json::from_slice(&fs::read(&journal_file).expect("read writeback journal"))
            .expect("writeback journal must be valid JSON");

    let empty_edits = json!([{"row": 1, "new_value": "first line"}]);
    let empty_preview = api_post(
        port,
        "/api/review/writeback/preview",
        Some(&token),
        &json!({
            "rel_path": "empty.txt",
            "edits": empty_edits.clone(),
        }),
    );
    assert_eq!(
        empty_preview.status,
        200,
        "empty preview: {}",
        empty_preview.text()
    );
    let empty_preview_json = empty_preview.json();
    let empty_revision = empty_preview_json["preview"]["current_revision"]
        .as_str()
        .expect("empty revision")
        .to_string();
    let empty_confirm = expect_token(&empty_preview_json, "confirm_token");
    let empty_apply = api_post(
        port,
        "/api/review/writeback/apply",
        Some(&token),
        &json!({
            "rel_path": "empty.txt",
            "edits": empty_edits,
            "expected_revision": empty_revision.as_str(),
            "confirm_token": empty_confirm.as_str(),
        }),
    );
    assert_eq!(
        empty_apply.status,
        200,
        "empty apply: {}",
        empty_apply.text()
    );
    let empty_apply_json = empty_apply.json();
    assert_eq!(
        empty_apply_json["ok"].as_bool(),
        Some(true),
        "{empty_apply_json}"
    );
    assert_eq!(
        field(&empty_apply_json, "backup_created").and_then(|value| value.as_bool()),
        Some(true),
        "{empty_apply_json}"
    );
    assert_eq!(
        field(&empty_apply_json, "applied_count").and_then(|value| value.as_u64()),
        Some(1),
        "{empty_apply_json}"
    );
    let empty_backup_rel = field(&empty_apply_json, "backup_rel")
        .and_then(|value| value.as_str().map(str::to_string))
        .expect("empty backup_rel");
    assert!(
        empty_backup_rel.starts_with("writeback_backups/"),
        "empty backup_rel must be relative to fallback state: {empty_backup_rel}"
    );
    let empty_backup_file = fallback_state.join(&empty_backup_rel);
    assert!(
        empty_backup_file.is_file(),
        "empty backup file must exist at {}",
        empty_backup_file.display()
    );
    assert_eq!(
        fs::metadata(&empty_backup_file)
            .expect("metadata for empty backup")
            .len(),
        0,
        "backup of a 0-byte original must remain 0 bytes"
    );

    assert_eq!(
        fs::read(&unrelated).expect("read unrelated backup"),
        unrelated_bytes,
        "unrelated backup file must be untouched"
    );

    let shutdown = api_post(port, "/api/session/shutdown", Some(&token), &json!({}));
    assert_eq!(shutdown.status, 200, "shutdown: {}", shutdown.text());
    let status = wait_for_exit(&mut child, Duration::from_secs(10))
        .expect("ui process must exit after shutdown");
    assert_eq!(status.code(), Some(0));

    assert_eq!(
        fs::read(&backup_file).expect("read data.csv backup after shutdown"),
        original_csv
    );
    assert_eq!(
        fs::metadata(&empty_backup_file)
            .expect("metadata for empty backup after shutdown")
            .len(),
        0
    );
    assert_eq!(
        fs::read(&unrelated).expect("read unrelated backup after shutdown"),
        unrelated_bytes
    );
}

#[test]
fn p8b_rework1a_b7_text_clean_export_preview_rejected() {
    let tmp = TempRoot::new("rework1a_b7");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::write(workspace.join("notes.txt"), b"alpha\nbeta\n").expect("write notes");

    let gw = TestGateway::start(&workspace, &state);
    let response = gw.post(
        "/api/review/writeback/preview",
        &json!({
            "rel_path": "notes.txt",
            "edits": [{"row": 1, "new_value": "beta updated"}],
            "clean_export_rel": "out_clean.txt",
        }),
    );
    assert_eq!(
        response.status,
        400,
        "text clean export preview: {}",
        response.text()
    );
    let json = response.json();
    assert_eq!(json["ok"].as_bool(), Some(false), "{json}");
    assert_eq!(
        json["error"]["code"].as_str(),
        Some("clean_export_not_supported_for_text"),
        "{json}"
    );
    assert_no_files_modified(&json);
    assert!(!workspace.join("out_clean.txt").exists());
    assert_eq!(
        fs::read(workspace.join("notes.txt"))
            .expect("read notes")
            .as_slice(),
        b"alpha\nbeta\n".as_slice()
    );

    gw.shutdown();
}

#[test]
fn p8b_rework1a_b9_cli_host_validation_and_ui_bootstrap() {
    let tmp = TempRoot::new("rework1a_b9");
    let root = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&root).expect("create workspace");
    let root_arg = root.to_string_lossy().into_owned();
    let state_arg = state.to_string_lossy().into_owned();

    for host in ["0.0.0.0", "::", "::1", "localhost", "192.168.1.10"] {
        let output = diffspan_cli(&[
            "serve",
            "--root",
            root_arg.as_str(),
            "--state-dir",
            state_arg.as_str(),
            "--host",
            host,
        ]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "serve --host {host} must exit 2; stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // serve starts cleanly and shuts down cleanly via /api/session/shutdown.
    let mut serve = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_diffspan"))
            .arg("serve")
            .arg("--root")
            .arg(&root)
            .arg("--state-dir")
            .arg(&state)
            .arg("--port")
            .arg("0")
            .arg("--print-url-json")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn diffspan serve"),
    );
    let stdout = serve.inner_mut().stdout.take().expect("take serve stdout");
    let mut reader = std::io::BufReader::new(stdout);
    let mut first_line = String::new();
    reader
        .read_line(&mut first_line)
        .expect("read serve url json");
    let serve_info: Value = serde_json::from_str(first_line.trim()).expect("parse serve url json");
    let serve_port = serve_info["port"].as_u64().expect("serve port") as u16;
    let serve_token = serve_info["session_token"]
        .as_str()
        .expect("serve session_token")
        .to_string();
    assert!(is_lower_hex_64(&serve_token));
    let shutdown = api_post(
        serve_port,
        "/api/session/shutdown",
        Some(&serve_token),
        &json!({}),
    );
    assert_eq!(shutdown.status, 200, "serve shutdown: {}", shutdown.text());
    let status =
        wait_for_exit(&mut serve, Duration::from_secs(10)).expect("serve must exit after shutdown");
    assert_eq!(status.code(), Some(0));

    // Human-readable ui output.
    let human_state = tmp.join("ui_human_state");
    fs::create_dir_all(&human_state).expect("create human ui state");
    let mut human_ui = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_diffspan"))
            .arg("ui")
            .arg("--root")
            .arg(&root)
            .arg("--no-open")
            .env("LOCALAPPDATA", &human_state)
            .env("XDG_STATE_HOME", &human_state)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn human diffspan ui"),
    );
    let human_stdout = human_ui.inner_mut().stdout.take().expect("take ui stdout");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let reader = std::io::BufReader::new(human_stdout);
        for line in reader.lines() {
            let line = line.unwrap_or_default();
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut human_output = String::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while !(human_output.contains("http://127.0.0.1:") && human_output.contains("/review?ticket="))
    {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(line) => {
                human_output.push_str(&line);
                human_output.push('\n');
            }
            Err(_) => break,
        }
    }
    assert!(
        human_output.contains("http://127.0.0.1:"),
        "human-readable ui output missing loopback url: {human_output}"
    );
    assert!(
        human_output.contains("/review?ticket="),
        "human-readable ui output missing review ticket url: {human_output}"
    );
    drop(human_ui);

    // JSON ui bootstrap url.
    let json_state = tmp.join("ui_json_state");
    fs::create_dir_all(&json_state).expect("create json ui state");
    let mut ui = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_diffspan"))
            .arg("ui")
            .arg("--root")
            .arg(&root)
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg("0")
            .arg("--no-open")
            .arg("--print-url-json")
            .env("LOCALAPPDATA", &json_state)
            .env("XDG_STATE_HOME", &json_state)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn json diffspan ui"),
    );
    let ui_stdout = ui.inner_mut().stdout.take().expect("take json ui stdout");
    let mut ui_reader = std::io::BufReader::new(ui_stdout);
    let mut ui_line = String::new();
    ui_reader.read_line(&mut ui_line).expect("read ui url json");
    let ui_info: Value = serde_json::from_str(ui_line.trim()).expect("parse ui url json");
    let bootstrap_url = ui_info["bootstrap_url"]
        .as_str()
        .or_else(|| {
            ui_info
                .get("urls")
                .and_then(|urls| urls.get("bootstrap_url"))
                .and_then(Value::as_str)
        })
        .unwrap_or_else(|| panic!("ui json missing bootstrap_url: {ui_info}"))
        .to_string();
    let ui_port = ui_info["port"]
        .as_u64()
        .map(|port| port as u16)
        .or_else(|| {
            bootstrap_url
                .split("://")
                .nth(1)
                .and_then(|rest| rest.split('/').next())
                .and_then(|host_port| host_port.rsplit_once(':'))
                .and_then(|(_, port)| port.parse::<u16>().ok())
        })
        .expect("ui port");
    let path_index = bootstrap_url
        .find("://")
        .and_then(|scheme| {
            bootstrap_url[scheme + 3..]
                .find('/')
                .map(|idx| scheme + 3 + idx)
        })
        .unwrap_or_else(|| panic!("bootstrap_url missing path: {bootstrap_url}"));
    let bootstrap_path = bootstrap_url[path_index..].to_string();
    let first = api_request(ui_port, "GET", &bootstrap_path, None, None, &[], None);
    assert_eq!(first.status, 303, "bootstrap first GET: {}", first.text());
    assert_eq!(first.header("location"), Some("/"), "bootstrap Location");
    let set_cookie = first.header("set-cookie").unwrap_or("");
    assert!(
        set_cookie.to_ascii_lowercase().starts_with("ds_session="),
        "bootstrap Set-Cookie: {set_cookie}"
    );
    let cookies = first.headers_all("set-cookie");
    assert_eq!(cookies.len(), 2, "bootstrap Set-Cookie count: {cookies:?}");
    let session_cookie = cookies[0];
    assert!(session_cookie
        .to_ascii_lowercase()
        .starts_with("ds_session="));
    assert!(session_cookie.contains("HttpOnly"));
    assert!(session_cookie.contains("SameSite=Strict"));
    assert!(session_cookie.contains("Path=/"));
    let boot_cookie = cookies[1];
    assert!(boot_cookie.starts_with("ds_boot=1"));
    assert!(boot_cookie.contains("Path=/"));
    assert!(boot_cookie.contains("SameSite=Strict"));
    assert!(boot_cookie.contains("Max-Age=60"));
    assert!(!boot_cookie.contains("HttpOnly"));
    assert!(!boot_cookie.contains("session_token"));
    let replay = api_request(ui_port, "GET", &bootstrap_path, None, None, &[], None);
    assert_eq!(replay.status, 403, "bootstrap replay: {}", replay.text());
    assert!(replay.headers_all("set-cookie").is_empty());

    if let Some(ui_token) = ui_info["session_token"].as_str() {
        let _ = api_post(ui_port, "/api/session/shutdown", Some(ui_token), &json!({}));
        let _ = wait_for_exit(&mut ui, Duration::from_secs(5));
    }
}

#[test]
fn p8b_rework1a_b10_graceful_inflight_drain_and_runtime_cleanup() {
    let tmp = TempRoot::new("rework1a_b10");
    let root = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&root).expect("create workspace");
    let original_notes = b"line one\nline two\n".to_vec();
    fs::write(root.join("notes.txt"), &original_notes).expect("write notes");

    let mut child = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_diffspan"))
            .arg("serve")
            .arg("--root")
            .arg(&root)
            .arg("--state-dir")
            .arg(&state)
            .arg("--port")
            .arg("0")
            .arg("--print-url-json")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn diffspan serve"),
    );
    let stdout = child.inner_mut().stdout.take().expect("take stdout");
    let mut reader = std::io::BufReader::new(stdout);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).expect("read url json");
    let info: Value = serde_json::from_str(first_line.trim()).expect("parse url json");
    let port = info["port"].as_u64().expect("port") as u16;
    let token = info["session_token"].as_str().expect("token").to_string();
    let runtime_path = state.join(GATEWAY_RUNTIME_FILE_NAME);
    assert!(
        runtime_path.is_file(),
        "runtime file must exist before shutdown"
    );

    let edits = json!([{"row": 2, "new_value": "line two updated"}]);
    let preview = api_post(
        port,
        "/api/review/writeback/preview",
        Some(&token),
        &json!({
            "rel_path": "notes.txt",
            "edits": edits.clone(),
        }),
    );
    assert_eq!(preview.status, 200, "preview: {}", preview.text());
    let preview_json = preview.json();
    let revision = preview_json["preview"]["current_revision"]
        .as_str()
        .expect("revision")
        .to_string();
    let confirm = expect_token(&preview_json, "confirm_token");

    let body = serde_json::to_vec(&json!({
        "rel_path": "notes.txt",
        "edits": edits,
        "expected_revision": revision.as_str(),
        "confirm_token": confirm.as_str(),
    }))
    .expect("serialize writeback apply body");
    let addr: SocketAddr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut in_flight =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect in-flight");
    in_flight
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    in_flight
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("write timeout");
    let headers = format!(
        "POST /api/review/writeback/apply HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nX-DiffSpan-Token: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    in_flight
        .write_all(headers.as_bytes())
        .expect("write headers");
    in_flight.flush().expect("flush headers");
    std::thread::sleep(Duration::from_millis(150));

    let shutdown = api_post(port, "/api/session/shutdown", Some(&token), &json!({}));
    assert_eq!(shutdown.status, 200, "shutdown: {}", shutdown.text());
    assert_eq!(shutdown.json()["shutting_down"].as_bool(), Some(true));

    in_flight.write_all(&body).expect("write in-flight body");
    in_flight.flush().expect("flush in-flight body");
    let mut raw = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match in_flight.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                raw.extend_from_slice(&buffer[..count]);
                if response_complete(&raw) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let response = parse_response(&raw);
    assert_eq!(
        response.status,
        200,
        "in-flight writeback apply: {}",
        response.text()
    );
    let response_json = response.json();
    assert_eq!(response_json["ok"].as_bool(), Some(true), "{response_json}");
    let backup_created = response_json
        .get("backup_created")
        .or_else(|| {
            response_json
                .get("result")
                .and_then(|result| result.get("backup_created"))
        })
        .and_then(Value::as_bool);
    assert_eq!(backup_created, Some(true), "{response_json}");

    let status = wait_for_exit(&mut child, Duration::from_secs(10))
        .expect("serve must exit after in-flight request drains");
    assert_eq!(status.code(), Some(0));

    let notes_text = fs::read_to_string(root.join("notes.txt")).expect("read notes after apply");
    assert!(
        notes_text.contains("line two updated"),
        "writeback did not update notes.txt: {notes_text}"
    );
    let backup_rel = response_json
        .get("backup_rel")
        .or_else(|| {
            response_json
                .get("result")
                .and_then(|result| result.get("backup_rel"))
        })
        .and_then(Value::as_str)
        .expect("backup_rel in writeback apply response")
        .to_string();
    let backup_path = state.join(&backup_rel);
    assert!(
        backup_path.is_file(),
        "backup file must exist at {}",
        backup_path.display()
    );
    assert_eq!(
        fs::read(&backup_path).expect("read writeback backup"),
        original_notes,
        "backup must preserve the original notes.txt bytes"
    );
    assert!(
        !runtime_path.exists(),
        "runtime file must be removed on shutdown"
    );
}

#[test]
fn p8b_rework1a_b13_oversized_files_return_413_and_gateway_stays_healthy() {
    let tmp = TempRoot::new("rework1a_b13");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");

    let big_txt = workspace.join("big.txt");
    let file = fs::File::create(&big_txt).expect("create big.txt");
    file.set_len(33 * 1024 * 1024).expect("set big.txt len");
    let big_docx = workspace.join("big.docx");
    let file = fs::File::create(&big_docx).expect("create big.docx");
    file.set_len(33 * 1024 * 1024).expect("set big.docx len");

    let gw = TestGateway::start(&workspace, &state);

    let writeback = gw.post(
        "/api/review/writeback/preview",
        &json!({
            "rel_path": "big.txt",
            "edits": [{"row": 1, "new_value": "x"}],
        }),
    );
    assert_eq!(
        writeback.status,
        413,
        "oversized writeback preview: {}",
        writeback.text()
    );
    let writeback_json = writeback.json();
    assert_eq!(
        writeback_json["error"]["code"].as_str(),
        Some("file_too_large"),
        "{writeback_json}"
    );
    assert_no_files_modified(&writeback_json);

    let sanitize = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({
            "input_rel": "big.docx",
            "output_rel": "big_clean.docx",
        }),
    );
    assert_eq!(
        sanitize.status,
        413,
        "oversized sanitize preview: {}",
        sanitize.text()
    );
    let sanitize_json = sanitize.json();
    assert_eq!(
        sanitize_json["error"]["code"].as_str(),
        Some("file_too_large"),
        "{sanitize_json}"
    );
    assert_no_files_modified(&sanitize_json);

    let health = gw.get("/api/health");
    assert_eq!(
        health.status,
        200,
        "gateway health after 413: {}",
        health.text()
    );
    assert_eq!(health.json()["ok"].as_bool(), Some(true));

    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn p8b_confirm_token_matrix_timemachine_restore() {
    let tmp = TempRoot::new("confirm_tm");
    let root = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&root).expect("create workspace");
    let gw = TestGateway::start(&root, &state);
    fs::write(root.join("doc.txt"), b"baseline\n").expect("write baseline");
    fs::write(root.join("keep.txt"), b"keep\n").expect("write keep");

    let mut hub = WorkspaceSearchHub::open(&state).expect("open hub");
    let project = hub
        .register_project("proj-tm-sec", "TM Security", &root)
        .expect("register project");
    let project_id = project.id.clone();
    hub.sync_project(&project_id, FtsSyncMode::IncrementalStamp)
        .expect("sync project");

    let mut machine = UnifiedTimeMachine::load_or_default(&state);
    let anchor_one = machine
        .create_manual_anchor(
            &project_id,
            "TM Security",
            "baseline one",
            &root,
            1_700_000_000_000,
        )
        .expect("create anchor one");
    let anchor_two = machine
        .create_manual_anchor(
            &project_id,
            "TM Security",
            "baseline two",
            &root,
            1_700_000_001_000,
        )
        .expect("create anchor two");
    let anchor_one_id = anchor_one.id.clone();
    let anchor_two_id = anchor_two.id.clone();

    fs::write(root.join("doc.txt"), b"modified\n").expect("modify doc");

    let blocked = gw.post(
        "/api/timemachine/preview",
        &json!({"anchor_id": anchor_one_id.as_str()}),
    );
    assert_eq!(blocked.status, 200, "blocked preview: {}", blocked.text());
    let blocked_json = blocked.json();
    assert_eq!(
        blocked_json["blocked"].as_bool(),
        Some(true),
        "{blocked_json}"
    );
    let conflicts = blocked_json["conflict_revisions"]
        .as_object()
        .unwrap_or_else(|| panic!("conflict_revisions missing: {blocked_json}"))
        .clone();
    assert!(!conflicts.is_empty(), "expected conflicts: {blocked_json}");
    let conflict_value = Value::Object(conflicts.clone());
    let drifted = snapshot_tree(&root);

    let make_token = |anchor_id: &str, revisions: &Value| -> String {
        let response = gw.post(
            "/api/timemachine/preview",
            &json!({"anchor_id": anchor_id, "expected_revisions": revisions}),
        );
        assert_eq!(response.status, 200, "confirm preview: {}", response.text());
        let json = response.json();
        assert_eq!(
            json["blocked"].as_bool(),
            Some(false),
            "confirm preview blocked: {json}"
        );
        expect_token(&json, "confirm_token")
    };

    let missing = gw.post(
        "/api/timemachine/restore",
        &json!({
            "anchor_id": anchor_one_id.as_str(),
            "expected_revisions": &conflict_value,
        }),
    );
    assert_eq!(
        missing.status,
        400,
        "tm missing confirm_token: {}",
        missing.text()
    );
    assert_no_files_modified(&missing.json());
    assert_eq!(snapshot_tree(&root), drifted);

    let wrong = gw.post(
        "/api/timemachine/restore",
        &json!({
            "anchor_id": anchor_one_id.as_str(),
            "expected_revisions": &conflict_value,
            "confirm_token": "0".repeat(64),
        }),
    );
    assert_eq!(
        wrong.status,
        403,
        "tm wrong confirm_token: {}",
        wrong.text()
    );
    assert_no_files_modified(&wrong.json());
    assert_eq!(snapshot_tree(&root), drifted);

    let token = make_token(anchor_one_id.as_str(), &conflict_value);
    let mut modified = conflicts.clone();
    let conflict_key = modified.keys().next().expect("conflict key").clone();
    modified.insert(conflict_key, json!("f".repeat(64)));
    let tampered_value = gw.post(
        "/api/timemachine/restore",
        &json!({
            "anchor_id": anchor_one_id.as_str(),
            "expected_revisions": Value::Object(modified),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tampered_value.status,
        403,
        "tm tampered revision value: {}",
        tampered_value.text()
    );
    assert_no_files_modified(&tampered_value.json());
    assert_eq!(snapshot_tree(&root), drifted);

    let mut extra = conflicts.clone();
    extra.insert("not_a_conflict.txt".to_string(), json!("1234"));
    let extra_preview = gw.post(
        "/api/timemachine/preview",
        &json!({
            "anchor_id": anchor_one_id.as_str(),
            "expected_revisions": Value::Object(extra.clone()),
        }),
    );
    assert_eq!(
        extra_preview.status,
        403,
        "tm preview extra revision: {}",
        extra_preview.text()
    );
    assert_eq!(
        extra_preview.json()["error"]["code"].as_str(),
        Some("overwrite_not_in_conflict_set"),
        "tm preview extra revision code: {}",
        extra_preview.text()
    );

    let token = make_token(anchor_one_id.as_str(), &conflict_value);
    let extra_restore = gw.post(
        "/api/timemachine/restore",
        &json!({
            "anchor_id": anchor_one_id.as_str(),
            "expected_revisions": Value::Object(extra),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        extra_restore.status,
        403,
        "tm restore extra revision: {}",
        extra_restore.text()
    );
    assert_no_files_modified(&extra_restore.json());
    assert_eq!(snapshot_tree(&root), drifted);

    let token = make_token(anchor_one_id.as_str(), &conflict_value);
    let tampered_anchor = gw.post(
        "/api/timemachine/restore",
        &json!({
            "anchor_id": anchor_two_id.as_str(),
            "expected_revisions": &conflict_value,
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tampered_anchor.status,
        403,
        "tm tampered anchor_id: {}",
        tampered_anchor.text()
    );
    assert_no_files_modified(&tampered_anchor.json());
    assert_eq!(snapshot_tree(&root), drifted);

    let token = make_token(anchor_one_id.as_str(), &conflict_value);
    let valid = gw.post(
        "/api/timemachine/restore",
        &json!({
            "anchor_id": anchor_one_id.as_str(),
            "expected_revisions": &conflict_value,
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(valid.status, 200, "tm valid restore: {}", valid.text());
    assert_eq!(valid.json()["no_files_modified"].as_bool(), Some(false));
    let restored = snapshot_tree(&root);
    assert_eq!(
        fs::read(root.join("doc.txt"))
            .expect("read restored")
            .as_slice(),
        b"baseline\n".as_slice()
    );

    let replay = gw.post(
        "/api/timemachine/restore",
        &json!({
            "anchor_id": anchor_one_id.as_str(),
            "expected_revisions": &conflict_value,
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(replay.status, 403, "tm replay: {}", replay.text());
    assert_no_files_modified(&replay.json());
    assert_eq!(snapshot_tree(&root), restored);

    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn p8b_confirm_token_matrix_quarantine_stage() {
    let tmp = TempRoot::new("confirm_qstage");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(workspace.join("node_modules")).expect("create node_modules");
    let cache_a = workspace.join("node_modules/cache_a.tmp");
    let cache_b = workspace.join("node_modules/cache_b.tmp");
    fs::write(&cache_a, vec![0x11u8; 1024]).expect("write cache_a");
    fs::write(&cache_b, vec![0x22u8; 2048]).expect("write cache_b");

    let gw = TestGateway::start(&workspace, &state);
    let baseline = snapshot_tree(&workspace);

    let stage_preview = |paths: &[&str]| -> Value {
        let response = gw.post(
            "/api/quarantine/preview",
            &json!({"action": "stage", "paths": paths}),
        );
        assert_eq!(response.status, 200, "stage preview: {}", response.text());
        response.json()
    };

    let missing = gw.post(
        "/api/quarantine/stage",
        &json!({"action": "stage", "paths": ["node_modules/cache_a.tmp"]}),
    );
    assert_eq!(
        missing.status,
        400,
        "qstage missing confirm_token: {}",
        missing.text()
    );
    assert_no_files_modified(&missing.json());
    assert_eq!(snapshot_tree(&workspace), baseline);

    let wrong = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": "0".repeat(64),
        }),
    );
    assert_eq!(
        wrong.status,
        403,
        "qstage wrong confirm_token: {}",
        wrong.text()
    );
    assert_no_files_modified(&wrong.json());
    assert_eq!(snapshot_tree(&workspace), baseline);

    let preview = stage_preview(&["node_modules/cache_a.tmp"]);
    let token = expect_token(&preview, "confirm_token");
    let tamper_add = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp", "node_modules/cache_b.tmp"],
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tamper_add.status,
        403,
        "qstage tampered paths add: {}",
        tamper_add.text()
    );
    assert_no_files_modified(&tamper_add.json());
    assert_eq!(snapshot_tree(&workspace), baseline);

    let preview = stage_preview(&["node_modules/cache_a.tmp"]);
    let token = expect_token(&preview, "confirm_token");
    let tamper_substitute = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_b.tmp"],
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tamper_substitute.status,
        403,
        "qstage tampered paths substitute: {}",
        tamper_substitute.text()
    );
    assert_no_files_modified(&tamper_substitute.json());
    assert_eq!(snapshot_tree(&workspace), baseline);

    let preview = stage_preview(&["node_modules/cache_a.tmp"]);
    let token = expect_token(&preview, "confirm_token");
    let tamper_digest = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp"],
            "manifest_digest": "0".repeat(64),
            "confirm_token": token.as_str(),
        }),
    );
    assert!(
        matches!(tamper_digest.status, 403 | 409),
        "qstage tampered manifest_digest: {} {}",
        tamper_digest.status,
        tamper_digest.text()
    );
    assert_no_files_modified(&tamper_digest.json());
    assert_eq!(snapshot_tree(&workspace), baseline);

    let preview = stage_preview(&["node_modules/cache_a.tmp"]);
    let token = expect_token(&preview, "confirm_token");
    let valid = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(valid.status, 200, "qstage valid: {}", valid.text());
    assert!(!cache_a.exists(), "staged file must leave workspace");

    fs::write(&cache_a, vec![0x11u8; 1024]).expect("recreate cache_a for replay");
    let staged_with_recreated = snapshot_tree(&workspace);
    let replay = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(replay.status, 403, "qstage replay: {}", replay.text());
    assert_no_files_modified(&replay.json());
    assert_eq!(snapshot_tree(&workspace), staged_with_recreated);

    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn p8b_confirm_token_matrix_quarantine_restore() {
    let tmp = TempRoot::new("confirm_qrestore");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(workspace.join("node_modules")).expect("create node_modules");
    let cache_a = workspace.join("node_modules/cache_a.tmp");
    let original = vec![0x33u8; 1024];
    fs::write(&cache_a, &original).expect("write cache_a");
    fs::write(
        workspace.join("node_modules/cache_b.tmp"),
        vec![0x66u8; 1024],
    )
    .expect("write cache_b");

    let gw = TestGateway::start(&workspace, &state);

    let stage_preview = gw.post(
        "/api/quarantine/preview",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp", "node_modules/cache_b.tmp"],
        }),
    );
    assert_eq!(
        stage_preview.status,
        200,
        "stage preview: {}",
        stage_preview.text()
    );
    let stage_token = expect_token(&stage_preview.json(), "confirm_token");
    let stage = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp", "node_modules/cache_b.tmp"],
            "confirm_token": stage_token.as_str(),
        }),
    );
    assert_eq!(stage.status, 200, "stage: {}", stage.text());
    assert!(!cache_a.exists());
    let staged_snapshot = snapshot_tree(&workspace);

    let restore_preview = |paths: &[&str]| -> Value {
        let response = gw.post(
            "/api/quarantine/preview",
            &json!({"action": "restore", "paths": paths}),
        );
        assert_eq!(response.status, 200, "restore preview: {}", response.text());
        response.json()
    };

    let missing = gw.post(
        "/api/quarantine/restore",
        &json!({"action": "restore", "paths": ["node_modules/cache_a.tmp"]}),
    );
    assert_eq!(
        missing.status,
        400,
        "qrestore missing confirm_token: {}",
        missing.text()
    );
    assert_no_files_modified(&missing.json());
    assert_eq!(snapshot_tree(&workspace), staged_snapshot);

    let wrong = gw.post(
        "/api/quarantine/restore",
        &json!({
            "action": "restore",
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": "0".repeat(64),
        }),
    );
    assert_eq!(
        wrong.status,
        403,
        "qrestore wrong confirm_token: {}",
        wrong.text()
    );
    assert_no_files_modified(&wrong.json());
    assert_eq!(snapshot_tree(&workspace), staged_snapshot);

    let preview = restore_preview(&["node_modules/cache_a.tmp"]);
    let token = expect_token(&preview, "confirm_token");
    let tamper_paths = gw.post(
        "/api/quarantine/restore",
        &json!({
            "action": "restore",
            "paths": ["node_modules/cache_a.tmp", "node_modules/cache_b.tmp"],
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tamper_paths.status,
        403,
        "qrestore tampered paths: {}",
        tamper_paths.text()
    );
    assert_no_files_modified(&tamper_paths.json());
    assert_eq!(snapshot_tree(&workspace), staged_snapshot);

    let preview = restore_preview(&["node_modules/cache_a.tmp"]);
    let token = expect_token(&preview, "confirm_token");
    let tamper_revisions_value = gw.post(
        "/api/quarantine/restore",
        &json!({
            "action": "restore",
            "paths": ["node_modules/cache_a.tmp"],
            "expected_revisions": {"node_modules/cache_a.tmp": "0".repeat(64)},
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tamper_revisions_value.status,
        403,
        "qrestore tampered revision value: {}",
        tamper_revisions_value.text()
    );
    assert_no_files_modified(&tamper_revisions_value.json());
    assert_eq!(snapshot_tree(&workspace), staged_snapshot);

    let preview = restore_preview(&["node_modules/cache_a.tmp"]);
    let token = expect_token(&preview, "confirm_token");
    let tamper_revisions_extra = gw.post(
        "/api/quarantine/restore",
        &json!({
            "action": "restore",
            "paths": ["node_modules/cache_a.tmp"],
            "expected_revisions": {"unrelated_outside_conflict.txt": "0".repeat(64)},
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(
        tamper_revisions_extra.status,
        403,
        "qrestore tampered revision extra: {}",
        tamper_revisions_extra.text()
    );
    assert_no_files_modified(&tamper_revisions_extra.json());
    assert_eq!(snapshot_tree(&workspace), staged_snapshot);

    let preview = restore_preview(&["node_modules/cache_a.tmp"]);
    let token = expect_token(&preview, "confirm_token");
    let valid = gw.post(
        "/api/quarantine/restore",
        &json!({
            "action": "restore",
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(valid.status, 200, "qrestore valid: {}", valid.text());
    assert_eq!(fs::read(&cache_a).expect("read restored cache_a"), original);

    let restage_preview = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "stage", "paths": ["node_modules/cache_a.tmp"]}),
    );
    assert_eq!(
        restage_preview.status,
        200,
        "restage preview: {}",
        restage_preview.text()
    );
    let restage_token = expect_token(&restage_preview.json(), "confirm_token");
    let restage = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": restage_token.as_str(),
        }),
    );
    assert_eq!(restage.status, 200, "restage: {}", restage.text());
    assert!(!cache_a.exists());
    let restaged_snapshot = snapshot_tree(&workspace);

    let replay = gw.post(
        "/api/quarantine/restore",
        &json!({
            "action": "restore",
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(replay.status, 403, "qrestore replay: {}", replay.text());
    assert_no_files_modified(&replay.json());
    assert_eq!(snapshot_tree(&workspace), restaged_snapshot);

    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn p8b_confirm_token_matrix_quarantine_purge() {
    let tmp = TempRoot::new("confirm_qpurge");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(workspace.join("node_modules")).expect("create node_modules");
    fs::write(
        workspace.join("node_modules/cache_a.tmp"),
        vec![0x44u8; 1024],
    )
    .expect("write cache_a");
    fs::write(
        workspace.join("node_modules/cache_b.tmp"),
        vec![0x55u8; 2048],
    )
    .expect("write cache_b");

    let gw = TestGateway::start(&workspace, &state);

    let stage_preview = gw.post(
        "/api/quarantine/preview",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp", "node_modules/cache_b.tmp"],
        }),
    );
    assert_eq!(
        stage_preview.status,
        200,
        "stage preview: {}",
        stage_preview.text()
    );
    let stage_token = expect_token(&stage_preview.json(), "confirm_token");
    let stage = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp", "node_modules/cache_b.tmp"],
            "confirm_token": stage_token.as_str(),
        }),
    );
    assert_eq!(stage.status, 200, "stage: {}", stage.text());

    let workspace_snapshot = snapshot_tree(&workspace);
    let quarantine_store = state.join("quarantine");
    let q_snapshot = snapshot_tree(&quarantine_store);
    assert!(
        !q_snapshot.is_empty(),
        "quarantine store must contain staged entries"
    );
    let purge_preview = |paths: &[&str]| -> Value {
        let response = gw.post(
            "/api/quarantine/preview",
            &json!({"action": "purge", "paths": paths}),
        );
        assert_eq!(response.status, 200, "purge preview: {}", response.text());
        response.json()
    };
    let active_count = |gateway: &TestGateway| -> u64 {
        let response = gateway.get("/api/quarantine/list");
        assert_eq!(response.status, 200, "quarantine list: {}", response.text());
        response.json()["active_count"].as_u64().unwrap_or(0)
    };
    assert_eq!(active_count(&gw), 2);

    let preview = purge_preview(&["node_modules/cache_a.tmp"]);
    let plan_token = preview["plan_token"]
        .as_str()
        .expect("purge plan_token")
        .to_string();
    let missing = gw.post(
        "/api/quarantine/purge",
        &json!({
            "plan_token": plan_token.as_str(),
            "paths": ["node_modules/cache_a.tmp"],
        }),
    );
    assert_eq!(
        missing.status,
        400,
        "qpurge missing confirm_token: {}",
        missing.text()
    );
    assert_no_files_modified(&missing.json());
    assert_eq!(snapshot_tree(&workspace), workspace_snapshot);
    assert_eq!(snapshot_tree(&quarantine_store), q_snapshot);
    assert_eq!(active_count(&gw), 2);

    let preview = purge_preview(&["node_modules/cache_a.tmp"]);
    let plan_token = preview["plan_token"]
        .as_str()
        .expect("purge plan_token")
        .to_string();
    let wrong = gw.post(
        "/api/quarantine/purge",
        &json!({
            "plan_token": plan_token.as_str(),
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": "0".repeat(64),
        }),
    );
    assert_eq!(
        wrong.status,
        403,
        "qpurge wrong confirm_token: {}",
        wrong.text()
    );
    assert_no_files_modified(&wrong.json());
    assert_eq!(snapshot_tree(&quarantine_store), q_snapshot);
    assert_eq!(active_count(&gw), 2);

    let preview = purge_preview(&["node_modules/cache_a.tmp"]);
    let plan_token = preview["plan_token"]
        .as_str()
        .expect("purge plan_token")
        .to_string();
    let confirm = expect_token(&preview, "confirm_token");
    let tamper_paths = gw.post(
        "/api/quarantine/purge",
        &json!({
            "plan_token": plan_token.as_str(),
            "paths": ["node_modules/cache_a.tmp", "node_modules/cache_b.tmp"],
            "confirm_token": confirm.as_str(),
        }),
    );
    assert_eq!(
        tamper_paths.status,
        403,
        "qpurge tampered paths: {}",
        tamper_paths.text()
    );
    assert_no_files_modified(&tamper_paths.json());
    assert_eq!(snapshot_tree(&quarantine_store), q_snapshot);
    assert_eq!(active_count(&gw), 2);

    let preview = purge_preview(&["node_modules/cache_a.tmp"]);
    let confirm = expect_token(&preview, "confirm_token");
    let empty_plan = gw.post(
        "/api/quarantine/purge",
        &json!({
            "plan_token": "",
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": confirm.as_str(),
        }),
    );
    assert!(
        matches!(empty_plan.status, 400 | 403),
        "qpurge empty plan_token: {} {}",
        empty_plan.status,
        empty_plan.text()
    );
    assert_no_files_modified(&empty_plan.json());
    assert_eq!(snapshot_tree(&quarantine_store), q_snapshot);
    assert_eq!(active_count(&gw), 2);

    let omitted_preview = purge_preview(&["node_modules/cache_a.tmp"]);
    let omitted_confirm = expect_token(&omitted_preview, "confirm_token");
    let omitted_plan = gw.post(
        "/api/quarantine/purge",
        &json!({
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": omitted_confirm.as_str(),
        }),
    );
    assert!(
        matches!(omitted_plan.status, 400 | 403),
        "qpurge omitted plan_token: {} {}",
        omitted_plan.status,
        omitted_plan.text()
    );
    assert_no_files_modified(&omitted_plan.json());
    assert_eq!(snapshot_tree(&quarantine_store), q_snapshot);
    assert_eq!(active_count(&gw), 2);

    let preview = purge_preview(&["node_modules/cache_a.tmp"]);
    let confirm = expect_token(&preview, "confirm_token");
    let wrong_plan = gw.post(
        "/api/quarantine/purge",
        &json!({
            "plan_token": "0".repeat(64),
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": confirm.as_str(),
        }),
    );
    assert!(
        matches!(wrong_plan.status, 400 | 403),
        "qpurge wrong plan_token: {} {}",
        wrong_plan.status,
        wrong_plan.text()
    );
    assert_no_files_modified(&wrong_plan.json());
    assert_eq!(snapshot_tree(&quarantine_store), q_snapshot);
    assert_eq!(active_count(&gw), 2);

    let preview_a = purge_preview(&["node_modules/cache_a.tmp"]);
    let confirm_a = expect_token(&preview_a, "confirm_token");
    let preview_b = purge_preview(&["node_modules/cache_b.tmp"]);
    let plan_b = preview_b["plan_token"]
        .as_str()
        .expect("purge plan_token for cache_b")
        .to_string();
    let cross_plan = gw.post(
        "/api/quarantine/purge",
        &json!({
            "plan_token": plan_b.as_str(),
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": confirm_a.as_str(),
        }),
    );
    assert_eq!(
        cross_plan.status,
        403,
        "qpurge cross-plan mismatch: {}",
        cross_plan.text()
    );
    assert_no_files_modified(&cross_plan.json());
    assert_eq!(snapshot_tree(&quarantine_store), q_snapshot);
    assert_eq!(active_count(&gw), 2);

    let preview = purge_preview(&["node_modules/cache_a.tmp"]);
    let plan_token = preview["plan_token"]
        .as_str()
        .expect("purge plan_token")
        .to_string();
    let confirm = expect_token(&preview, "confirm_token");
    let valid = gw.post(
        "/api/quarantine/purge",
        &json!({
            "plan_token": plan_token.as_str(),
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": confirm.as_str(),
        }),
    );
    assert_eq!(valid.status, 200, "qpurge valid: {}", valid.text());
    assert_eq!(active_count(&gw), 1);

    fs::write(
        workspace.join("node_modules/cache_a.tmp"),
        vec![0x44u8; 1024],
    )
    .expect("recreate cache_a for replay");
    let restage_preview = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "stage", "paths": ["node_modules/cache_a.tmp"]}),
    );
    assert_eq!(
        restage_preview.status,
        200,
        "restage preview: {}",
        restage_preview.text()
    );
    let restage_token = expect_token(&restage_preview.json(), "confirm_token");
    let restage = gw.post(
        "/api/quarantine/stage",
        &json!({
            "action": "stage",
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": restage_token.as_str(),
        }),
    );
    assert_eq!(restage.status, 200, "restage: {}", restage.text());
    assert_eq!(active_count(&gw), 2);
    let restaged_snapshot = snapshot_tree(&workspace);
    let restaged_q_snapshot = snapshot_tree(&quarantine_store);

    let replay = gw.post(
        "/api/quarantine/purge",
        &json!({
            "plan_token": plan_token.as_str(),
            "paths": ["node_modules/cache_a.tmp"],
            "confirm_token": confirm.as_str(),
        }),
    );
    assert_eq!(replay.status, 403, "qpurge replay: {}", replay.text());
    assert_no_files_modified(&replay.json());
    assert_eq!(active_count(&gw), 2);
    assert_eq!(snapshot_tree(&workspace), restaged_snapshot);
    assert_eq!(snapshot_tree(&quarantine_store), restaged_q_snapshot);

    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn p8b_rework1a_b14_storage_dup_reports_complete_walk() {
    let tmp = TempRoot::new("rework1a_b14");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::write(workspace.join("unique.txt"), b"unique content\n").expect("write unique");

    let gw = TestGateway::start(&workspace, &state);
    let response = gw.post("/api/storage/dup", &json!({"min_bytes": 1}));
    assert_eq!(response.status, 200, "storage dup: {}", response.text());
    let json = response.json();
    assert!(json["walk_complete"].is_boolean(), "{json}");
    assert!(json["complete"].is_boolean(), "{json}");
    assert!(json["coverage_incomplete"].is_boolean(), "{json}");
    assert_eq!(json["walk_complete"].as_bool(), Some(true), "{json}");
    assert_eq!(json["complete"].as_bool(), Some(true), "{json}");
    assert_eq!(json["coverage_incomplete"].as_bool(), Some(false), "{json}");

    gw.shutdown();
}

#[cfg(unix)]
#[test]
fn p8b_rework1a_b12_writeback_preserves_0600_permissions() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = TempRoot::new("rework1a_b12");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    let secret = workspace.join("secret.txt");
    fs::write(&secret, b"alpha\nbeta\n").expect("write secret");
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let before_meta = fs::metadata(&secret).expect("metadata before apply");
    assert_eq!(
        before_meta.permissions().mode() & 0o777,
        0o600,
        "secret.txt must start at mode 0600"
    );
    let before_uid = before_meta.uid();
    let before_gid = before_meta.gid();

    let gw = TestGateway::start(&workspace, &state);
    let edits = json!([{"row": 1, "new_value": "beta updated"}]);
    let (revision, token) = writeback_preview(&gw, "secret.txt", &edits);
    let apply = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "secret.txt",
            "edits": edits,
            "expected_revision": revision.as_str(),
            "confirm_token": token.as_str(),
        }),
    );
    assert_eq!(apply.status, 200, "apply: {}", apply.text());
    let after_meta = fs::metadata(&secret).expect("metadata after apply");
    let mode = after_meta.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "writeback must preserve 0600 permissions");
    assert_eq!(
        after_meta.uid(),
        before_uid,
        "writeback must preserve file owner uid"
    );
    assert_eq!(
        after_meta.gid(),
        before_gid,
        "writeback must preserve file owner gid"
    );

    gw.shutdown();
}

fn p8b_rework2d_config(workspace: &Path, state: &Path) -> GatewayConfig {
    let mut config = GatewayConfig::new(vec![workspace.to_path_buf()]);
    config.host = "127.0.0.1".to_string();
    config.port = 0;
    config.state_dir = Some(state.to_path_buf());
    config.no_open = true;
    config
}

fn p8b_rework2d_assert_expired(label: &str, resp: HttpResp) {
    let status = resp.status;
    let body = resp.json();
    assert_eq!(
        status, 403,
        "{label} must reject expired confirm token: {body}"
    );
    assert_eq!(
        body["error"]["code"], "expired_confirm_token",
        "{label} must report expired_confirm_token: {body}"
    );
    assert_no_files_modified(&body);
}

#[cfg(windows)]
fn p8b_rework2d_run_powershell(script: &str, extra_env: &[(&str, &str)]) -> String {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    for (key, value) in extra_env {
        cmd.env(*key, *value);
    }
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd.output().expect("run powershell");
    assert!(
        out.status.success(),
        "powershell failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[cfg(windows)]
fn p8b_rework2d_read_dir_sddl(path: &Path) -> String {
    let script = "[System.IO.Directory]::GetAccessControl($env:DIFFSPAN_TEST_PATH).GetSecurityDescriptorSddlForm('Access')";
    let path_str = path.to_string_lossy().into_owned();
    p8b_rework2d_run_powershell(script, &[("DIFFSPAN_TEST_PATH", path_str.as_str())])
}

#[cfg(windows)]
fn p8b_rework2d_read_file_sddl(path: &Path) -> String {
    let script = "[System.IO.File]::GetAccessControl($env:DIFFSPAN_TEST_PATH).GetSecurityDescriptorSddlForm('Access')";
    let path_str = path.to_string_lossy().into_owned();
    p8b_rework2d_run_powershell(script, &[("DIFFSPAN_TEST_PATH", path_str.as_str())])
}

#[cfg(windows)]
fn p8b_rework2d_apply_file_sddl(path: &Path, sddl: &str) {
    let script = "$s = New-Object System.Security.AccessControl.FileSecurity; $s.SetSecurityDescriptorSddlForm($env:DIFFSPAN_TEST_SDDL, [System.Security.AccessControl.AccessControlSections]::Access); [System.IO.File]::SetAccessControl($env:DIFFSPAN_TEST_PATH, $s)";
    let path_str = path.to_string_lossy().into_owned();
    let _ = p8b_rework2d_run_powershell(
        script,
        &[
            ("DIFFSPAN_TEST_PATH", path_str.as_str()),
            ("DIFFSPAN_TEST_SDDL", sddl),
        ],
    );
}

#[test]
fn p8b_rework2d_b1_long_line_501_truncation_and_no_raw_compare() {
    let tmp = TempRoot::new("rework2d_b1");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    let left = format!("{}X\n", "a".repeat(500));
    let right = format!("{}Y\n", "a".repeat(500));
    fs::write(workspace.join("left.txt"), left.as_bytes()).expect("write left");
    fs::write(workspace.join("right.txt"), right.as_bytes()).expect("write right");

    let gw = TestGateway::start(&workspace, &state);
    let resp = gw.post(
        "/api/review/compare",
        &json!({
            "left_rel": "left.txt",
            "right_rel": "right.txt",
            "mode": "semantic",
        }),
    );
    let status = resp.status;
    let body = resp.json();
    assert_eq!(status, 200, "compare must succeed: {body}");
    assert_eq!(body["verdict"], "different", "compare verdict: {body}");
    assert_eq!(body["truncated"], true, "compare must be truncated: {body}");
    assert!(
        body.get("compare").is_none(),
        "default compare response must omit raw compare: {body}"
    );

    let raw_resp = gw.post(
        "/api/review/compare",
        &json!({
            "left_rel": "left.txt",
            "right_rel": "right.txt",
            "mode": "semantic",
            "include_raw_compare": true,
        }),
    );
    let raw_status = raw_resp.status;
    let raw_body = raw_resp.json();
    assert_eq!(raw_status, 200, "raw compare must succeed: {raw_body}");
    assert!(
        raw_body.get("compare").is_some(),
        "include_raw_compare must include compare: {raw_body}"
    );
    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn p8b_rework2d_b4_multibatch_quarantine_restore_isolates_earlier_conflict() {
    let tmp = TempRoot::new("rework2d_b4_multi");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    let pkg_dir = workspace.join("node_modules/pkg");
    fs::create_dir_all(&pkg_dir).expect("create pkg dir");
    fs::write(pkg_dir.join("batch_a.tmp"), b"batch a original bytes\n").expect("write batch_a");
    fs::write(pkg_dir.join("batch_b.tmp"), b"batch b original bytes\n").expect("write batch_b");

    let gw = TestGateway::start(&workspace, &state);

    let stage_a_prev = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "stage", "paths": ["node_modules/pkg/batch_a.tmp"]}),
    );
    let sa_status = stage_a_prev.status;
    let sa_json = stage_a_prev.json();
    assert_eq!(sa_status, 200, "stage batch_a preview: {sa_json}");
    let sa_tok = sa_json["confirm_token"]
        .as_str()
        .expect("stage batch_a confirm token")
        .to_string();
    let stage_a = gw.post(
        "/api/quarantine/stage",
        &json!({
            "confirm_token": sa_tok.as_str(),
            "paths": ["node_modules/pkg/batch_a.tmp"],
        }),
    );
    let sa_apply_status = stage_a.status;
    let sa_apply_json = stage_a.json();
    assert_eq!(sa_apply_status, 200, "stage batch_a apply: {sa_apply_json}");

    let stage_b_prev = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "stage", "paths": ["node_modules/pkg/batch_b.tmp"]}),
    );
    let sb_status = stage_b_prev.status;
    let sb_json = stage_b_prev.json();
    assert_eq!(sb_status, 200, "stage batch_b preview: {sb_json}");
    let sb_tok = sb_json["confirm_token"]
        .as_str()
        .expect("stage batch_b confirm token")
        .to_string();
    let stage_b = gw.post(
        "/api/quarantine/stage",
        &json!({
            "confirm_token": sb_tok.as_str(),
            "paths": ["node_modules/pkg/batch_b.tmp"],
        }),
    );
    let sb_apply_status = stage_b.status;
    let sb_apply_json = stage_b.json();
    assert_eq!(sb_apply_status, 200, "stage batch_b apply: {sb_apply_json}");

    fs::write(
        workspace.join("node_modules/pkg/batch_a.tmp"),
        b"newer conflict bytes for a\n",
    )
    .expect("write newer conflict batch_a");

    let last_batch = gw.post("/api/quarantine/preview", &json!({"action": "restore"}));
    let lb_status = last_batch.status;
    let lb_json = last_batch.json();
    assert_eq!(lb_status, 200, "last_batch preview: {lb_json}");
    assert_eq!(lb_json["mode"], "last_batch", "last_batch mode: {lb_json}");
    assert_eq!(
        lb_json["blocked"], false,
        "last_batch must not be blocked: {lb_json}"
    );
    assert_eq!(
        lb_json["targets"],
        json!(["node_modules/pkg/batch_b.tmp"]),
        "last_batch targets: {lb_json}"
    );
    let last_batch_tok = lb_json["confirm_token"]
        .as_str()
        .expect("last_batch confirm token")
        .to_string();
    assert_eq!(
        last_batch_tok.len(),
        64,
        "confirm token must be 64 chars: {last_batch_tok}"
    );
    assert!(
        last_batch_tok.chars().all(|c| c.is_ascii_hexdigit()),
        "confirm token must be hex: {last_batch_tok}"
    );

    let ws_before = snapshot_tree(&workspace);
    let q_dir = state.join("quarantine");
    let q_before = snapshot_tree(&q_dir);
    let tampered = gw.post(
        "/api/quarantine/restore",
        &json!({
            "confirm_token": last_batch_tok.as_str(),
            "paths": [
                "node_modules/pkg/batch_a.tmp",
                "node_modules/pkg/batch_b.tmp",
            ],
        }),
    );
    let tampered_status = tampered.status;
    let tampered_json = tampered.json();
    assert_eq!(
        tampered_status, 403,
        "tampered restore must be rejected: {tampered_json}"
    );
    assert_no_files_modified(&tampered_json);
    assert_eq!(
        snapshot_tree(&workspace),
        ws_before,
        "workspace must be untouched after rejected tampered restore"
    );
    assert_eq!(
        snapshot_tree(&q_dir),
        q_before,
        "quarantine must be untouched after rejected tampered restore"
    );

    let reprev = gw.post("/api/quarantine/preview", &json!({"action": "restore"}));
    let rp_status = reprev.status;
    let rp_json = reprev.json();
    assert_eq!(rp_status, 200, "re-preview last_batch: {rp_json}");
    let fresh_tok = rp_json["confirm_token"]
        .as_str()
        .expect("fresh last_batch confirm token")
        .to_string();
    let restored = gw.post(
        "/api/quarantine/restore",
        &json!({"confirm_token": fresh_tok.as_str()}),
    );
    let r_status = restored.status;
    let r_json = restored.json();
    assert_eq!(r_status, 200, "restore last_batch: {r_json}");
    assert_eq!(r_json["restored_count"], 1, "restore count: {r_json}");
    assert_eq!(r_json["skipped_count"], 0, "skipped count: {r_json}");
    assert_eq!(r_json["status"], "restored", "restore status: {r_json}");
    assert_eq!(
        fs::read(workspace.join("node_modules/pkg/batch_b.tmp"))
            .expect("read restored batch_b")
            .as_slice(),
        b"batch b original bytes\n".as_slice()
    );
    assert_eq!(
        fs::read(workspace.join("node_modules/pkg/batch_a.tmp"))
            .expect("read preserved batch_a")
            .as_slice(),
        b"newer conflict bytes for a\n".as_slice()
    );

    let list = gw.get("/api/quarantine/list");
    let list_status = list.status;
    let list_json = list.json();
    assert_eq!(list_status, 200, "quarantine list: {list_json}");
    assert_eq!(
        list_json["active_count"], 1,
        "earlier batch must remain safely quarantined: {list_json}"
    );
    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn p8b_rework2d_b4_6_engine_restore_authorization_bool_narrowing() {
    let tmp = TempRoot::new("rework2d_b4_6");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::write(workspace.join("a.txt"), b"a original v1\n").expect("write a v1");
    fs::write(workspace.join("b.txt"), b"b original v1\n").expect("write b v1");

    let gw = TestGateway::start(&workspace, &state);
    let mut machine = UnifiedTimeMachine::load_or_default(&state);
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_millis() as _;
    let anchor = machine
        .create_manual_anchor(
            "p8b-rework2d-b4-6",
            "p8b rework2d b4-6",
            "b4-6 anchor",
            &workspace,
            timestamp_ms,
        )
        .expect("create manual anchor");

    fs::write(workspace.join("a.txt"), b"a edited v2\n").expect("write a v2");
    fs::write(workspace.join("b.txt"), b"b edited v2\n").expect("write b v2");

    let mut authorized = std::collections::BTreeMap::new();
    authorized.insert(
        "a.txt".to_string(),
        diff_sdk::ContentRevision::of_bytes(b"a edited v2\n"),
    );
    let auth = diff_sdk::tree_restore_engine::RestoreAuthorization {
        overwrite_newer_edits: true,
        authorized_overwrites: authorized,
    };
    let result = machine.restore_checkpoint_with_scope(
        &anchor.id,
        &workspace,
        &diff_sdk::tree_restore_engine::RestoreScope::FullTree,
        Some(&auth),
    );
    if let Ok(outcome) = result {
        assert!(
            !outcome
                .verified_entries
                .iter()
                .any(|entry| entry == "b.txt"),
            "unauthorized b.txt must never be verified: {:?}",
            outcome.verified_entries
        );
    }
    assert_eq!(
        fs::read(workspace.join("b.txt"))
            .expect("read b.txt")
            .as_slice(),
        b"b edited v2\n".as_slice(),
        "global overwrite_newer_edits must never overwrite unauthorized b.txt"
    );
    gw.shutdown();
}

#[test]
fn p8b_rework2d_b10_shutdown_checked_timeout_preserves_runtime_then_drains() {
    let tmp = TempRoot::new("rework2d_b10");
    let workspace = tmp.join("workspace");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::write(workspace.join("a.txt"), b"alpha\n").expect("write a");
    fs::write(workspace.join("b.txt"), b"beta\n").expect("write b");

    let state1 = tmp.join("state1");
    let config1 = p8b_rework2d_config(&workspace, &state1).with_shutdown_drain_timeout_ms(120);
    let handle1 = bind_gateway(config1).expect("bind gateway 1");
    let port1 = handle1.bound_port();
    let runtime1 = state1.join(GATEWAY_RUNTIME_FILE_NAME);
    assert!(
        runtime1.is_file(),
        "runtime descriptor must exist after bind: {}",
        runtime1.display()
    );

    let mut held = TcpStream::connect(("127.0.0.1", port1)).expect("connect held stream");
    let partial1 = format!(
        "POST /api/review/compare HTTP/1.1\r\nHost: 127.0.0.1:{port1}\r\nContent-Length: 64\r\n\r\n"
    );
    held.write_all(partial1.as_bytes())
        .expect("write partial request 1");
    held.flush().expect("flush partial request 1");
    std::thread::sleep(Duration::from_millis(80));

    let res1 = handle1.shutdown_checked();
    assert!(
        matches!(res1, Err(remaining) if remaining >= 1),
        "shutdown must report remaining active connection(s) on drain timeout"
    );
    assert!(
        runtime1.is_file(),
        "runtime descriptor must remain when drain times out: {}",
        runtime1.display()
    );
    drop(held);

    let state2 = tmp.join("state2");
    let config2 = p8b_rework2d_config(&workspace, &state2).with_shutdown_drain_timeout_ms(2000);
    let handle2 = bind_gateway(config2).expect("bind gateway 2");
    let port2 = handle2.bound_port();
    let runtime2 = state2.join(GATEWAY_RUNTIME_FILE_NAME);
    assert!(
        runtime2.is_file(),
        "runtime descriptor must exist after bind 2: {}",
        runtime2.display()
    );

    let client = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(("127.0.0.1", port2)).expect("connect delayed stream");
        let partial2 = format!(
            "POST /api/review/compare HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\nContent-Length: 64\r\n\r\n"
        );
        stream
            .write_all(partial2.as_bytes())
            .expect("write partial request 2");
        stream.flush().expect("flush partial request 2");
        std::thread::sleep(Duration::from_millis(120));
        drop(stream);
    });
    std::thread::sleep(Duration::from_millis(50));
    let res2 = handle2.shutdown_checked();
    assert_eq!(
        res2,
        Ok(()),
        "clean drain must return Ok after connection release"
    );
    assert!(
        !runtime2.exists(),
        "runtime descriptor must be removed after clean drain: {}",
        runtime2.display()
    );
    client
        .join()
        .expect("delayed client thread must finish cleanly");
}

#[test]
fn p8b_rework2d_b11_s1r1_existing_noncompliant_state_dir_fail_closed_unchanged() {
    let tmp = TempRoot::new("rework2d_b11");
    let workspace = tmp.join("workspace");
    fs::create_dir_all(&workspace).expect("create workspace");
    let bad_state = tmp.join("bad_state");
    fs::create_dir_all(&bad_state).expect("create pre-existing bad state dir");

    #[cfg(windows)]
    {
        let bad_state_lossy = bad_state.to_string_lossy();
        let bad_state_arg = diff_cli::gateway::security::strip_verbatim_prefix(&bad_state_lossy);
        let grant = Command::new("icacls")
            .arg(&bad_state_arg)
            .arg("/grant")
            .arg("*S-1-1-0:(R)")
            .status()
            .expect("run icacls grant");
        assert!(grant.success(), "icacls grant on bad_state must succeed");
        let before_sddl = p8b_rework2d_read_dir_sddl(&bad_state);

        let config = p8b_rework2d_config(&workspace, &bad_state);
        let err = match bind_gateway(config) {
            Ok(_) => panic!("pre-existing non-compliant state dir must fail closed"),
            Err(err) => err,
        };
        assert_eq!(
            err.exit_code, 2,
            "non-compliant existing state dir must fail with exit code 2: {err:?}"
        );
        let after_sddl = p8b_rework2d_read_dir_sddl(&bad_state);
        assert_eq!(
            after_sddl, before_sddl,
            "failed bind must leave existing ACL untouched"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_state, fs::Permissions::from_mode(0o755))
            .expect("chmod bad_state 0755");

        let config = p8b_rework2d_config(&workspace, &bad_state);
        let err = match bind_gateway(config) {
            Ok(_) => panic!("pre-existing non-compliant state dir must fail closed"),
            Err(err) => err,
        };
        assert_eq!(
            err.exit_code, 2,
            "non-compliant existing state dir must fail with exit code 2: {err:?}"
        );
        let mode = fs::metadata(&bad_state)
            .expect("bad_state metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o755,
            "failed bind must leave existing mode untouched"
        );
    }
}

#[cfg(windows)]
#[test]
fn p8b_rework2d_b12_windows_writeback_preserves_explicit_protected_acl_and_crlf() {
    let tmp = TempRoot::new("rework2d_b12");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    let target = workspace.join("acl_target.txt");
    fs::write(&target, b"line one\r\nline two\r\n").expect("write acl target");

    let whoami = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("run whoami /user");
    assert!(
        whoami.status.success(),
        "whoami failed: {}",
        String::from_utf8_lossy(&whoami.stderr)
    );
    let whoami_out = String::from_utf8_lossy(&whoami.stdout);
    let sid = whoami_out
        .trim()
        .rsplit(',')
        .next()
        .expect("whoami sid column")
        .trim()
        .trim_matches('"')
        .to_string();
    assert!(!sid.is_empty(), "current user SID must not be empty");

    let sddl = format!("D:PAI(A;;FR;;;SY)(A;;FA;;;{sid})");
    p8b_rework2d_apply_file_sddl(&target, &sddl);
    let before_sddl = p8b_rework2d_read_file_sddl(&target);
    assert!(
        before_sddl.contains("D:PAI"),
        "explicit protected DACL must be applied: {before_sddl}"
    );

    let gw = TestGateway::start(&workspace, &state);
    let edits = json!([{"row": 2, "new_value": "line two updated"}]);
    let (revision, token) = writeback_preview(&gw, "acl_target.txt", &edits);
    let apply = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "acl_target.txt",
            "edits": edits,
            "expected_revision": revision.as_str(),
            "confirm_token": token.as_str(),
        }),
    );
    let status = apply.status;
    let body = apply.json();
    assert_eq!(status, 200, "writeback apply must succeed: {body}");
    assert_eq!(body["ok"], true, "writeback ok: {body}");
    assert_eq!(body["backup_created"], true, "backup_created: {body}");
    assert_eq!(body["applied_count"], 1, "applied_count: {body}");
    assert_eq!(
        fs::read(&target).expect("read updated target").as_slice(),
        b"line one\r\nline two updated\r\n".as_slice(),
        "writeback must preserve exact CRLF line endings"
    );
    let after_sddl = p8b_rework2d_read_file_sddl(&target);
    assert_eq!(
        after_sddl, before_sddl,
        "writeback must preserve explicit protected DACL exactly"
    );
    gw.shutdown();
}

#[test]
fn p8b_rework2d_b13_1gib_sparse_file_413_and_health_200() {
    let tmp = TempRoot::new("rework2d_b13_1gib");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::write(workspace.join("small.txt"), b"small\n").expect("write small");
    const ONE_GIB: u64 = 1024 * 1024 * 1024;
    let huge_txt = fs::File::create(workspace.join("huge.txt")).expect("create huge.txt");
    huge_txt.set_len(ONE_GIB).expect("set huge.txt length");
    drop(huge_txt);
    let huge_docx = fs::File::create(workspace.join("huge.docx")).expect("create huge.docx");
    huge_docx.set_len(ONE_GIB).expect("set huge.docx length");
    drop(huge_docx);

    let gw = TestGateway::start(&workspace, &state);

    let compare = gw.post(
        "/api/review/compare",
        &json!({
            "left_rel": "huge.txt",
            "right_rel": "small.txt",
            "mode": "semantic",
        }),
    );
    let compare_status = compare.status;
    let compare_json = compare.json();
    assert_eq!(
        compare_status, 413,
        "compare huge.txt must be 413: {compare_json}"
    );
    assert_eq!(
        compare_json["error"]["code"], "file_too_large",
        "compare huge.txt error: {compare_json}"
    );
    assert_no_files_modified(&compare_json);

    let writeback = gw.post(
        "/api/review/writeback/preview",
        &json!({
            "rel_path": "huge.txt",
            "edits": [{"row": 1, "new_value": "x"}],
        }),
    );
    let writeback_status = writeback.status;
    let writeback_json = writeback.json();
    assert_eq!(
        writeback_status, 413,
        "writeback preview huge.txt must be 413: {writeback_json}"
    );
    assert_eq!(
        writeback_json["error"]["code"], "file_too_large",
        "writeback preview huge.txt error: {writeback_json}"
    );
    assert_no_files_modified(&writeback_json);

    let sanitize = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({
            "input_rel": "huge.docx",
            "output_rel": "huge_clean.docx",
        }),
    );
    let sanitize_status = sanitize.status;
    let sanitize_json = sanitize.json();
    assert_eq!(
        sanitize_status, 413,
        "sanitize preview huge.docx must be 413: {sanitize_json}"
    );
    assert_eq!(
        sanitize_json["error"]["code"], "file_too_large",
        "sanitize preview huge.docx error: {sanitize_json}"
    );
    assert_no_files_modified(&sanitize_json);

    let health = gw.get("/api/health");
    let health_status = health.status;
    let health_json = health.json();
    assert_eq!(health_status, 200, "health after 413s: {health_json}");
    assert_eq!(health_json["ok"], true, "health ok: {health_json}");
    gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn p8b_rework2d_b13_1000_level_deep_dir_graceful_and_health_200() {
    fn extended(path: &Path) -> PathBuf {
        #[cfg(windows)]
        {
            let raw = path.to_string_lossy();
            if raw.starts_with(r"\\?\") {
                path.to_path_buf()
            } else {
                PathBuf::from(format!(r"\\?\{}", raw))
            }
        }
        #[cfg(not(windows))]
        {
            path.to_path_buf()
        }
    }

    struct DeepDirGuard {
        base: PathBuf,
        depth: usize,
    }

    impl Drop for DeepDirGuard {
        fn drop(&mut self) {
            let mut path = self.base.clone();
            for _ in 0..self.depth {
                path.push("d");
            }
            for _ in 0..self.depth {
                let target = extended(&path);
                let _ = fs::remove_dir(&target);
                path.pop();
            }
        }
    }

    const DEPTH: usize = 1000;
    let tmp = TempRoot::new("rework2d_b13_deep");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    let node_modules = workspace.join("node_modules");
    fs::create_dir_all(&node_modules).expect("create node_modules");
    fs::write(node_modules.join("junk.tmp"), b"junk\n").expect("write junk.tmp");

    let mut deep = node_modules.clone();
    let mut created_depth = 0usize;
    for _ in 0..DEPTH {
        deep.push("d");
        let target = extended(&deep);
        match fs::create_dir(&target) {
            Ok(()) => created_depth += 1,
            Err(err) if cfg!(target_os = "macos") && created_depth >= 128 => {
                // macOS enforces PATH_MAX = 1024 bytes (~440 levels); >128 levels
                // already far exceeds the gateway walk depth cap (64).
                let _ = err;
                deep.pop();
                break;
            }
            Err(err) => panic!("create nested deep dir at depth {created_depth}: {err:?}"),
        }
    }
    let guard = DeepDirGuard {
        base: node_modules,
        depth: created_depth,
    };

    let gw = TestGateway::start(&workspace, &state);

    let stage_preview = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "stage", "paths": ["node_modules"]}),
    );
    let sp_status = stage_preview.status;
    let sp_json = stage_preview.json();
    let graceful_truncated =
        sp_status == 200 && sp_json["truncated"] == true && sp_json["coverage_incomplete"] == true;
    let graceful_blocked = sp_status == 400 && sp_json["ok"] == false;
    assert!(
        graceful_truncated || graceful_blocked,
        "deep-dir stage preview must respond gracefully: status={sp_status} body={sp_json}"
    );
    if graceful_blocked {
        assert_no_files_modified(&sp_json);
    }

    let dup = gw.post("/api/storage/dup", &json!({"min_bytes": 1024}));
    let dup_status = dup.status;
    let dup_json = dup.json();
    assert_eq!(dup_status, 200, "storage dup on deep tree: {dup_json}");
    assert_eq!(
        dup_json["walk_complete"], false,
        "deep tree walk must be incomplete: {dup_json}"
    );
    assert_eq!(
        dup_json["complete"], false,
        "deep tree result must be incomplete: {dup_json}"
    );
    assert_eq!(
        dup_json["coverage_incomplete"], true,
        "deep tree coverage must be incomplete: {dup_json}"
    );

    let health = gw.get("/api/health");
    let health_status = health.status;
    let health_json = health.json();
    assert_eq!(health_status, 200, "health after deep tree: {health_json}");
    assert_eq!(health_json["ok"], true, "health ok: {health_json}");

    gw.shutdown();
    drop(guard);
}

#[cfg(feature = "directory")]
#[test]
fn p8b_rework2d_b14_storage_dup_report_complete_walk_incomplete_counterexample() {
    let tmp = TempRoot::new("rework2d_b14");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::write(workspace.join("a.bin"), vec![0xABu8; 2048]).expect("write a.bin");
    fs::write(workspace.join("b.bin"), vec![0xABu8; 2048]).expect("write b.bin");

    let mut deep = workspace.join("deep");
    for _ in 0..70 {
        deep.push("d");
    }
    fs::create_dir_all(&deep).expect("create 70-level deep directory");

    let gw = TestGateway::start(&workspace, &state);
    let dup = gw.post("/api/storage/dup", &json!({"min_bytes": 1024}));
    let status = dup.status;
    let body = dup.json();
    assert_eq!(status, 200, "storage dup must succeed: {body}");
    assert_eq!(body["walk_complete"], false, "walk_complete: {body}");
    assert_eq!(body["complete"], false, "complete: {body}");
    assert_eq!(
        body["coverage_incomplete"], true,
        "coverage_incomplete: {body}"
    );
    assert!(
        body["coverage_notice"]
            .as_str()
            .is_some_and(|notice| !notice.is_empty()),
        "coverage_notice must be non-empty: {body}"
    );
    gw.shutdown();
}

#[test]
fn p8b_rework2d_b17_all_6_write_endpoints_http_confirm_ttl_expiry() {
    let tmp = TempRoot::new("rework2d_b17");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::write(workspace.join("notes.txt"), b"line one\nline two\n").expect("write notes");
    fs::write(workspace.join("doc.docx"), build_sample_docx()).expect("write doc.docx");

    #[cfg(feature = "directory")]
    let project_id = "p8b-rework2d-b17";
    #[cfg(feature = "directory")]
    let tm_checkpoint_id: String;
    #[cfg(feature = "directory")]
    {
        let pkg_dir = workspace.join("node_modules/pkg");
        fs::create_dir_all(&pkg_dir).expect("create pkg dir");
        fs::write(pkg_dir.join("stage_me.tmp"), vec![0x11u8; 512]).expect("write stage_me.tmp");
        fs::write(pkg_dir.join("already_staged.tmp"), vec![0x22u8; 512])
            .expect("write already_staged.tmp");
        fs::write(workspace.join("tm_doc.txt"), b"tm baseline\n").expect("write tm baseline");

        let setup_gw = TestGateway::start(&workspace, &state);
        let mut hub = WorkspaceSearchHub::open(&state).expect("open workspace search hub");
        hub.register_project(project_id, "p8b rework2d b17", &workspace)
            .expect("register project");
        hub.sync_project(project_id, FtsSyncMode::IncrementalStamp)
            .expect("sync project");
        let mut machine = UnifiedTimeMachine::load_or_default(&state);
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time after unix epoch")
            .as_millis() as _;
        let anchor = machine
            .create_manual_anchor(
                project_id,
                "p8b rework2d b17",
                "b17 anchor",
                &workspace,
                timestamp_ms,
            )
            .expect("create manual anchor");
        tm_checkpoint_id = anchor.id.clone();

        let stage_prev = setup_gw.post(
            "/api/quarantine/preview",
            &json!({
                "action": "stage",
                "paths": ["node_modules/pkg/already_staged.tmp"],
            }),
        );
        let sp_status = stage_prev.status;
        let sp_json = stage_prev.json();
        assert_eq!(sp_status, 200, "setup stage preview: {sp_json}");
        let stage_tok = sp_json["confirm_token"]
            .as_str()
            .expect("setup stage confirm token")
            .to_string();
        let stage_apply = setup_gw.post(
            "/api/quarantine/stage",
            &json!({
                "confirm_token": stage_tok.as_str(),
                "paths": ["node_modules/pkg/already_staged.tmp"],
            }),
        );
        let sa_status = stage_apply.status;
        let sa_json = stage_apply.json();
        assert_eq!(sa_status, 200, "setup stage apply: {sa_json}");

        fs::write(workspace.join("tm_doc.txt"), b"tm modified\n").expect("mutate tm_doc.txt");
        setup_gw.shutdown();
    }

    let gw = TestGateway::start_with_confirm_ttl(&workspace, &state, 1);

    let wb_edits = json!([{"row": 1, "new_value": "line one updated"}]);
    let (wb_rev, wb_tok) = writeback_preview(&gw, "notes.txt", &wb_edits);
    let (san_rev, san_tok) = sanitize_preview(&gw, "doc.docx", "clean_ttl.docx");

    #[cfg(feature = "directory")]
    let tm_tok: String;
    #[cfg(feature = "directory")]
    let tm_conflicts: Value;
    #[cfg(feature = "directory")]
    let qstage_tok: String;
    #[cfg(feature = "directory")]
    let qrestore_tok: String;
    #[cfg(feature = "directory")]
    let qpurge_tok: String;
    #[cfg(feature = "directory")]
    let qpurge_plan_token: String;
    #[cfg(feature = "directory")]
    {
        let tm_prev = gw.post(
            "/api/timemachine/preview",
            &json!({
                "anchor_id": tm_checkpoint_id,
            }),
        );
        let tm_prev_status = tm_prev.status;
        let tm_prev_json = tm_prev.json();
        assert_eq!(tm_prev_status, 200, "timemachine preview: {tm_prev_json}");
        let conflicts = tm_prev_json["conflict_revisions"].clone();
        let tm_prev2 = gw.post(
            "/api/timemachine/preview",
            &json!({
                "anchor_id": tm_checkpoint_id,
                "expected_revisions": conflicts,
            }),
        );
        let tm_prev2_status = tm_prev2.status;
        let tm_prev2_json = tm_prev2.json();
        assert_eq!(
            tm_prev2_status, 200,
            "timemachine re-preview: {tm_prev2_json}"
        );
        tm_conflicts = conflicts;
        tm_tok = tm_prev2_json["confirm_token"]
            .as_str()
            .expect("timemachine confirm token")
            .to_string();

        let qs_prev = gw.post(
            "/api/quarantine/preview",
            &json!({
                "action": "stage",
                "paths": ["node_modules/pkg/stage_me.tmp"],
            }),
        );
        let qs_status = qs_prev.status;
        let qs_json = qs_prev.json();
        assert_eq!(qs_status, 200, "quarantine stage preview: {qs_json}");
        let qs_tok = qs_json["confirm_token"]
            .as_str()
            .expect("quarantine stage confirm token")
            .to_string();

        let qr_prev = gw.post(
            "/api/quarantine/preview",
            &json!({
                "action": "restore",
                "paths": ["node_modules/pkg/already_staged.tmp"],
            }),
        );
        let qr_status = qr_prev.status;
        let qr_json = qr_prev.json();
        assert_eq!(qr_status, 200, "quarantine restore preview: {qr_json}");
        let qr_tok = qr_json["confirm_token"]
            .as_str()
            .expect("quarantine restore confirm token")
            .to_string();

        let qp_prev = gw.post(
            "/api/quarantine/preview",
            &json!({
                "action": "purge",
                "paths": ["node_modules/pkg/already_staged.tmp"],
            }),
        );
        let qp_status = qp_prev.status;
        let qp_json = qp_prev.json();
        assert_eq!(qp_status, 200, "quarantine purge preview: {qp_json}");
        let qp_tok = qp_json["confirm_token"]
            .as_str()
            .expect("quarantine purge confirm token")
            .to_string();
        let qp_plan_token = qp_json["plan_token"]
            .as_str()
            .expect("quarantine purge plan_token")
            .to_string();

        qstage_tok = qs_tok;
        qrestore_tok = qr_tok;
        qpurge_tok = qp_tok;
        qpurge_plan_token = qp_plan_token;
    }

    let ws_before = snapshot_tree(&workspace);
    #[cfg(feature = "directory")]
    let q_before = snapshot_tree(&state.join("quarantine"));

    std::thread::sleep(Duration::from_millis(2200));

    let wb_resp = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": wb_edits,
            "expected_revision": wb_rev.as_str(),
            "confirm_token": wb_tok.as_str(),
        }),
    );
    p8b_rework2d_assert_expired("writeback/apply", wb_resp);

    let san_resp = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "clean_ttl.docx",
            "expected_revision": san_rev.as_str(),
            "confirm_token": san_tok.as_str(),
        }),
    );
    p8b_rework2d_assert_expired("outbound/sanitize/apply", san_resp);

    #[cfg(feature = "directory")]
    {
        let tm_resp = gw.post(
            "/api/timemachine/restore",
            &json!({
                "anchor_id": tm_checkpoint_id,
                "expected_revisions": tm_conflicts,
                "confirm_token": tm_tok.as_str(),
            }),
        );
        p8b_rework2d_assert_expired("timemachine/restore", tm_resp);

        let qstage_resp = gw.post(
            "/api/quarantine/stage",
            &json!({
                "confirm_token": qstage_tok.as_str(),
                "paths": ["node_modules/pkg/stage_me.tmp"],
            }),
        );
        p8b_rework2d_assert_expired("quarantine/stage", qstage_resp);

        let qrestore_resp = gw.post(
            "/api/quarantine/restore",
            &json!({
                "confirm_token": qrestore_tok.as_str(),
                "paths": ["node_modules/pkg/already_staged.tmp"],
            }),
        );
        p8b_rework2d_assert_expired("quarantine/restore", qrestore_resp);

        let qpurge_resp = gw.post(
            "/api/quarantine/purge",
            &json!({
                "confirm_token": qpurge_tok.as_str(),
                "plan_token": qpurge_plan_token.as_str(),
                "paths": ["node_modules/pkg/already_staged.tmp"],
            }),
        );
        p8b_rework2d_assert_expired("quarantine/purge", qpurge_resp);
    }

    assert_eq!(
        snapshot_tree(&workspace),
        ws_before,
        "workspace must be unchanged after expired confirm tokens"
    );
    #[cfg(feature = "directory")]
    assert_eq!(
        snapshot_tree(&state.join("quarantine")),
        q_before,
        "quarantine must be unchanged after expired confirm tokens"
    );
    gw.shutdown();
}

fn p8b_microfix_temp_dir(label: &str) -> std::path::PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "diff-cli-p8b-microfix-{}-{}-{}",
        std::process::id(),
        label,
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

#[cfg(feature = "directory")]
#[test]
fn p8b_microfix_r2_s2_r1_legacy_unrecorded_quarantine_fail_closed() {
    let root = p8b_microfix_temp_dir("r2s2r1");
    let workspace = root.join("workspace");
    let state = root.join("state");
    std::fs::create_dir_all(&workspace).expect("create workspace");
    let junk_dir = workspace.join("node_modules").join("pkg");
    std::fs::create_dir_all(&junk_dir).expect("create junk dir");
    std::fs::write(junk_dir.join("legacy_a.tmp"), b"legacy a\n").expect("write legacy a");
    std::fs::write(junk_dir.join("legacy_b.tmp"), b"legacy b\n").expect("write legacy b");

    let gw = TestGateway::start(&workspace, &state);
    let stage = |rel_path: &str| {
        let preview = gw.post(
            "/api/quarantine/preview",
            &json!({"action": "stage", "paths": [rel_path]}),
        );
        assert_eq!(
            preview.status,
            200,
            "quarantine preview failed: {}",
            preview.text()
        );
        let preview_json: serde_json::Value =
            serde_json::from_str(&preview.text()).expect("parse quarantine preview");
        let confirm_token = preview_json["confirm_token"]
            .as_str()
            .expect("quarantine preview confirm_token");
        let stage_response = gw.post(
            "/api/quarantine/stage",
            &json!({"confirm_token": confirm_token, "paths": [rel_path]}),
        );
        assert_eq!(
            stage_response.status,
            200,
            "quarantine stage failed: {}",
            stage_response.text()
        );
    };

    stage("node_modules/pkg/legacy_a.tmp");
    std::fs::remove_file(state.join("gateway_quarantine_batches.json"))
        .expect("remove quarantine batches file");

    let single = gw.post("/api/quarantine/preview", &json!({"action": "restore"}));
    assert_eq!(
        single.status,
        200,
        "restore preview failed: {}",
        single.text()
    );
    let single_json: serde_json::Value =
        serde_json::from_str(&single.text()).expect("parse single restore preview");
    assert_eq!(single_json["mode"], "last_batch");
    assert_eq!(
        single_json["targets"],
        json!(["node_modules/pkg/legacy_a.tmp"])
    );

    stage("node_modules/pkg/legacy_b.tmp");
    std::fs::remove_file(state.join("gateway_quarantine_batches.json"))
        .expect("remove quarantine batches file");

    let ambiguous = gw.post("/api/quarantine/preview", &json!({"action": "restore"}));
    assert_eq!(
        ambiguous.status,
        409,
        "ambiguous restore preview failed: {}",
        ambiguous.text()
    );
    let ambiguous_json: serde_json::Value =
        serde_json::from_str(&ambiguous.text()).expect("parse ambiguous restore preview");
    assert_eq!(ambiguous_json["ok"], false);
    assert_eq!(
        ambiguous_json["error"]["code"],
        "legacy_quarantine_batch_ambiguous"
    );
    assert_eq!(ambiguous_json["no_files_modified"], true);

    let explicit = gw.post(
        "/api/quarantine/preview",
        &json!({"action": "restore", "paths": ["node_modules/pkg/legacy_a.tmp"]}),
    );
    assert_eq!(
        explicit.status,
        200,
        "explicit restore preview failed: {}",
        explicit.text()
    );
    let explicit_json: serde_json::Value =
        serde_json::from_str(&explicit.text()).expect("parse explicit restore preview");
    assert_eq!(explicit_json["mode"], "explicit_targets");

    gw.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn p8b_microfix_r2_s1_r5_same_value_text_writeback_skips_replace() {
    let root = p8b_microfix_temp_dir("r2s1r5");
    let workspace = root.join("workspace");
    let state = root.join("state");
    std::fs::create_dir_all(&workspace).expect("create workspace");
    let notes_path = workspace.join("notes.txt");
    std::fs::write(&notes_path, b"alpha\nbeta\n").expect("write notes");

    let before_meta = std::fs::metadata(&notes_path).expect("notes metadata");
    let before_modified = before_meta.modified().ok();
    #[cfg(unix)]
    let before_ino = {
        use std::os::unix::fs::MetadataExt;
        before_meta.ino()
    };
    std::thread::sleep(std::time::Duration::from_millis(50));

    let gw = TestGateway::start(&workspace, &state);
    let preview = gw.post(
        "/api/review/writeback/preview",
        &json!({
            "rel_path": "notes.txt",
            "edits": [{"row": 1, "new_value": "alpha"}],
        }),
    );
    assert_eq!(
        preview.status,
        200,
        "writeback preview failed: {}",
        preview.text()
    );
    let preview_json: serde_json::Value =
        serde_json::from_str(&preview.text()).expect("parse writeback preview");
    let revision = preview_json["preview"]["current_revision"]
        .as_str()
        .expect("writeback current_revision")
        .to_owned();
    let token = preview_json["confirm_token"]
        .as_str()
        .expect("writeback confirm_token")
        .to_owned();

    let apply = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": [{"row": 1, "new_value": "alpha"}],
            "expected_revision": revision,
            "confirm_token": token,
        }),
    );
    assert_eq!(
        apply.status,
        200,
        "writeback apply failed: {}",
        apply.text()
    );
    let apply_json: serde_json::Value =
        serde_json::from_str(&apply.text()).expect("parse writeback apply");
    assert_eq!(apply_json["ok"], true);
    assert_eq!(apply_json["no_files_modified"], true);
    assert_eq!(apply_json["applied_count"], 0);

    assert_eq!(
        std::fs::read(&notes_path).expect("read notes after apply"),
        b"alpha\nbeta\n"
    );
    let after_meta = std::fs::metadata(&notes_path).expect("notes metadata after");
    assert_eq!(after_meta.modified().ok(), before_modified);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(after_meta.ino(), before_ino);
    }
    let leftover_tmp = std::fs::read_dir(&workspace)
        .expect("read workspace")
        .filter_map(|entry| entry.ok())
        .any(|entry| entry.file_name().to_string_lossy().starts_with(".gw_tmp_"));
    assert!(!leftover_tmp, "temporary writeback files must be removed");

    gw.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}
