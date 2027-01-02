//! Gateway HTTP contract & embedded SPA static consistency tests.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use diff_cli::gateway::assets::{serve_asset, APP_CSS, APP_JS, INDEX_HTML};
use diff_cli::gateway::{bind_gateway, GatewayConfig, GatewayHandle};
use diff_mcp::canvas_session::{ensure_project_session, write_scene};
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
        let count = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "diffspan_p8b_views_{tag}_{}_{}_{}",
            std::process::id(),
            nanos,
            count
        ));
        fs::create_dir_all(&root).expect("create temp root");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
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
    body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|err| {
            panic!("response body is not valid JSON ({err}): {}", self.text())
        })
    }
}

fn send_raw(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> HttpResp {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("set write timeout");

    let mut req = Vec::new();
    let _ = write!(req, "{method} {path} HTTP/1.1\r\n");
    let mut has_conn = false;
    let mut has_len = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            has_conn = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            has_len = true;
        }
        let _ = write!(req, "{name}: {value}\r\n");
    }
    if !has_conn {
        req.extend_from_slice(b"Connection: close\r\n");
    }
    if let Some(payload) = body {
        if !has_len {
            let _ = write!(req, "Content-Length: {}\r\n", payload.len());
        }
    }
    req.extend_from_slice(b"\r\n");
    if let Some(payload) = body {
        req.extend_from_slice(payload);
    }

    stream.write_all(&req).expect("write HTTP request");
    stream.flush().expect("flush HTTP request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "missing HTTP header separator in response: {}",
                String::from_utf8_lossy(&raw)
            )
        });
    let head = String::from_utf8_lossy(&raw[..split]);
    let body_bytes = raw[split + 4..].to_vec();

    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("invalid HTTP status line: {status_line}"));

    let mut resp_headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    HttpResp {
        status,
        headers: resp_headers,
        body: body_bytes,
    }
}

fn api_request(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<&Value>,
) -> HttpResp {
    let host = format!("127.0.0.1:{port}");
    let payload = body.map(|v| serde_json::to_vec(v).expect("serialize request body"));
    let mut owned: Vec<(&str, String)> = vec![("Host", host)];
    if let Some(tok) = token {
        owned.push(("X-DiffSpan-Token", tok.to_string()));
    }
    if let Some(ck) = cookie {
        owned.push(("Cookie", ck.to_string()));
    }
    if payload.is_some() {
        owned.push(("Content-Type", "application/json".to_string()));
    }
    for (k, v) in extra {
        owned.push((k, (*v).to_string()));
    }
    let refs: Vec<(&str, &str)> = owned
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    send_raw(port, method, path, &refs, payload.as_deref())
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
        let handle = bind_gateway(config).expect("bind gateway");
        let port = handle.bound_port();
        let token = handle.session_token().to_string();
        Self {
            handle,
            port,
            token,
        }
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn get(&self, path: &str) -> HttpResp {
        api_request(self.port, "GET", path, Some(&self.token), None, &[], None)
    }

    fn post(&self, path: &str, body: &Value) -> HttpResp {
        api_request(
            self.port,
            "POST",
            path,
            Some(&self.token),
            None,
            &[],
            Some(body),
        )
    }

    fn shutdown(self) {
        self.handle.shutdown();
    }
}

fn assert_security_headers(resp: &HttpResp, label: &str) {
    let csp = resp.header("content-security-policy").unwrap_or_default();
    assert!(
        csp.contains("default-src 'none'"),
        "{label}: CSP missing default-src 'none': {csp}"
    );
    assert!(
        csp.contains("script-src 'self'"),
        "{label}: CSP missing script-src 'self': {csp}"
    );
    assert!(
        csp.contains("style-src 'self'"),
        "{label}: CSP missing style-src 'self': {csp}"
    );
    assert!(
        csp.contains("connect-src 'self'"),
        "{label}: CSP missing connect-src 'self': {csp}"
    );
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "{label}: CSP missing frame-ancestors 'none': {csp}"
    );
    assert!(
        csp.contains("form-action 'none'"),
        "{label}: CSP missing form-action 'none': {csp}"
    );
    assert_eq!(
        resp.header("x-content-type-options"),
        Some("nosniff"),
        "{label}: x-content-type-options"
    );
    assert_eq!(
        resp.header("x-frame-options"),
        Some("DENY"),
        "{label}: x-frame-options"
    );
    assert_eq!(
        resp.header("referrer-policy"),
        Some("no-referrer"),
        "{label}: referrer-policy"
    );
    let cache = resp.header("cache-control").unwrap_or_default();
    assert!(
        cache.contains("no-store"),
        "{label}: cache-control missing no-store: {cache}"
    );
    assert_eq!(
        resp.header("access-control-allow-origin"),
        None,
        "{label}: unexpected access-control-allow-origin"
    );
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        let size = data.len() as u32;
        let offset = out.len() as u32;

        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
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
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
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

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_sample_docx() -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>
</Types>"#;

    let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;

    let doc_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>
</Relationships>"#;

    let document = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>Public summary text.</w:t></w:r>
      <w:commentReference w:id="0"/>
    </w:p>
    <w:p>
      <w:del w:id="1" w:author="Reviewer" w:date="2026-01-01T00:00:00Z">
        <w:r><w:delText>Deleted internal note.</w:delText></w:r>
      </w:del>
    </w:p>
  </w:body>
</w:document>"#;

    let comments = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:comment w:id="0" w:author="Reviewer" w:date="2026-01-01T00:00:00Z">
    <w:p><w:r><w:t>Confidential internal review comment.</w:t></w:r></w:p>
  </w:comment>
</w:comments>"#;

    stored_zip(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("word/document.xml", document.as_bytes()),
        ("word/_rels/document.xml.rels", doc_rels.as_bytes()),
        ("word/comments.xml", comments.as_bytes()),
    ])
}

#[test]
fn static_assets_serve_security_headers_and_block_traversal() {
    let tmp = TempRoot::new("static_assets");
    let workspace = tmp.join("workspace");
    let state = tmp.join("state");
    fs::create_dir_all(workspace.join("secret_view_marker_4421")).expect("marker dir");
    let gateway = TestGateway::start(&workspace, &state);
    let port = gateway.port;
    let host = format!("127.0.0.1:{port}");

    let index = send_raw(port, "GET", "/", &[("Host", host.as_str())], None);
    assert_eq!(index.status, 200);
    assert_eq!(
        index.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(index.text(), INDEX_HTML);
    assert!(INDEX_HTML.contains("data-view=\"review\""));
    assert!(INDEX_HTML.contains("data-view=\"outbound\""));
    assert!(INDEX_HTML.contains("data-view=\"search\""));
    assert!(INDEX_HTML.contains("data-view=\"storage\""));
    assert!(INDEX_HTML.contains("/assets/app.css"));
    assert!(INDEX_HTML.contains("/assets/app.js"));
    assert_security_headers(&index, "GET /");

    let css = send_raw(
        port,
        "GET",
        "/assets/app.css",
        &[("Host", host.as_str())],
        None,
    );
    assert_eq!(css.status, 200);
    assert_eq!(css.header("content-type"), Some("text/css; charset=utf-8"));
    assert_eq!(css.text(), APP_CSS);
    assert_security_headers(&css, "GET /assets/app.css");

    let js = send_raw(
        port,
        "GET",
        "/assets/app.js",
        &[("Host", host.as_str())],
        None,
    );
    assert_eq!(js.status, 200);
    assert_eq!(
        js.header("content-type"),
        Some("application/javascript; charset=utf-8")
    );
    assert_eq!(js.text(), APP_JS);
    assert_security_headers(&js, "GET /assets/app.js");

    for path in ["/", "/assets/app.js"] {
        let resp = send_raw(port, "POST", path, &[("Host", host.as_str())], Some(b""));
        assert_eq!(resp.status, 405, "POST {path} must be rejected");
    }

    for path in ["/", "/assets/app.js"] {
        let bad_host = format!("evil.example:{port}");
        let resp = send_raw(port, "GET", path, &[("Host", bad_host.as_str())], None);
        assert_eq!(resp.status, 403, "evil host on {path} must be rejected");
    }

    let bad_origin = send_raw(
        port,
        "GET",
        "/assets/app.js",
        &[("Host", host.as_str()), ("Origin", "https://evil.example")],
        None,
    );
    assert_eq!(bad_origin.status, 403);

    let bad_site = send_raw(
        port,
        "GET",
        "/assets/app.js",
        &[("Host", host.as_str()), ("Sec-Fetch-Site", "cross-site")],
        None,
    );
    assert_eq!(bad_site.status, 403);

    for path in [
        "/assets/../Cargo.toml",
        "/assets/%2e%2e/Cargo.toml",
        "/assets/..%2fCargo.toml",
        "/assets/nonexistent.js",
    ] {
        let resp = send_raw(port, "GET", path, &[("Host", host.as_str())], None);
        assert_eq!(resp.status, 404, "{path} must not resolve");
        let body = resp.text();
        assert!(
            !body.contains("secret_view_marker_4421"),
            "{path} leaked marker"
        );
        assert!(!body.contains("\\?"), "{path} leaked suspicious escape");
    }

    let long_traversal = format!("/assets/{}Cargo.toml", "../".repeat(200));
    let long_resp = send_raw(
        port,
        "GET",
        &long_traversal,
        &[("Host", host.as_str())],
        None,
    );
    assert_eq!(long_resp.status, 404, "deep traversal must not resolve");
    let long_body = long_resp.text();
    assert!(
        !long_body.contains("secret_view_marker_4421"),
        "deep traversal leaked marker"
    );
    assert!(
        !long_body.contains("[package]") && !long_body.contains("[workspace]"),
        "deep traversal leaked Cargo.toml contents"
    );
    assert!(
        !long_body.contains("\\?"),
        "deep traversal leaked suspicious escape"
    );

    assert!(serve_asset("/assets/../Cargo.toml").is_none());
    assert!(serve_asset(&long_traversal).is_none());
    assert!(serve_asset("/assets/app.js").is_some());

    gateway.shutdown();
}

fn has_inline_script(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find("<script") {
        let after = &rest[pos + 7..];
        let tag_end = after.find('>').unwrap_or(after.len());
        let attrs = &after[..tag_end];
        if !attrs.contains("src=") {
            return true;
        }
        rest = &after[tag_end..];
    }
    false
}

const FORBIDDEN_JARGON: [&str; 24] = [
    "第一步",
    "第二步",
    "Step-1",
    "Step-2",
    "Step 1",
    "Step 2",
    "context_pack",
    "diff_sdk",
    "untrusted_data_only",
    "annotations_committed.json",
    "FastCDC",
    "BLAKE3",
    "blake3:",
    "FTS5",
    "fts5_active",
    "Ed25519",
    "五口径互斥",
    "遥测",
    "is not a space candidate",
    "LASTRETAINEDORIGINAL",
    "BYTEVERIFIEDDUPLICATERECLAIMABLE",
    "todo",
    "fixme",
    "lorem ipsum",
];

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

fn assert_no_forbidden_jargon(text: &str, label: &str) {
    let lower = text.to_ascii_lowercase();
    for jargon in FORBIDDEN_JARGON {
        assert!(
            !lower.contains(jargon.to_ascii_lowercase().as_str()),
            "{label}: response contains forbidden jargon {jargon}: {text}"
        );
    }
}

#[test]
fn static_assets_have_zero_external_links_inline_scripts_or_forbidden_jargon() {
    let sources = [
        ("index", INDEX_HTML),
        ("app.js", APP_JS),
        ("app.css", APP_CSS),
    ];
    for (name, src) in sources {
        let lower = src.to_ascii_lowercase();
        for needle in ["http://", "https://", "javascript:", "data:text/html"] {
            assert!(
                !lower.contains(needle),
                "{name} must not contain external reference {needle}"
            );
        }
        for jargon in FORBIDDEN_JARGON {
            let enum_key = matches!(
                jargon,
                "LASTRETAINEDORIGINAL" | "BYTEVERIFIEDDUPLICATERECLAIMABLE"
            );
            let hit = if name == "app.js" && enum_key {
                src.contains(jargon)
            } else {
                lower.contains(jargon.to_ascii_lowercase().as_str())
            };
            assert!(!hit, "{name} must not contain forbidden jargon {jargon}");
        }
        for handler in [
            "onclick=",
            "onload=",
            "onerror=",
            "onmouseover=",
            "onsubmit=",
            "oninput=",
        ] {
            assert!(
                !lower.contains(handler),
                "{name} must not contain inline event handler {handler}"
            );
        }
    }

    let stringify_count = APP_JS.matches("JSON.stringify").count();
    assert!(
        stringify_count <= 1,
        "app.js must contain at most one JSON.stringify call, found {stringify_count}"
    );
    for line in APP_JS
        .lines()
        .filter(|line| line.contains("JSON.stringify"))
    {
        assert!(
            line.contains("init.body = JSON.stringify") || line.contains("JSON.stringify(body)"),
            "app.js must not expose a user-visible JSON.stringify fallback: {line}"
        );
    }

    let badge_pos = APP_CSS
        .find(".badge")
        .expect("app.css must define a .badge rule");
    let badge_rest = &APP_CSS[badge_pos..];
    let badge_end = badge_rest
        .find('}')
        .expect("app.css .badge rule must terminate");
    let badge_rule = &badge_rest[..badge_end];
    assert!(
        !badge_rule.to_ascii_lowercase().contains("uppercase"),
        "app.css .badge must not force uppercase: {badge_rule}"
    );

    assert!(
        !has_inline_script(INDEX_HTML),
        "index must not contain inline scripts"
    );
}

const ALLOWED_ROUTES: [&str; 24] = [
    "/api/health",
    "/api/session/bootstrap",
    "/api/workspace/summary",
    "/api/review/compare",
    "/api/review/sessions",
    "/api/review/session",
    "/api/review/annotations",
    "/api/review/writeback/preview",
    "/api/review/writeback/apply",
    "/api/review/ticket",
    "/api/outbound/scan",
    "/api/outbound/sanitize/preview",
    "/api/outbound/sanitize/apply",
    "/api/search/query",
    "/api/timemachine/anchors",
    "/api/timemachine/preview",
    "/api/timemachine/restore",
    "/api/storage/scan",
    "/api/storage/dup",
    "/api/quarantine/list",
    "/api/quarantine/preview",
    "/api/quarantine/stage",
    "/api/quarantine/restore",
    "/api/quarantine/purge",
];

const REQUIRED_ROUTES: [&str; 24] = [
    "/api/health",
    "/api/session/bootstrap",
    "/api/workspace/summary",
    "/api/review/compare",
    "/api/review/sessions",
    "/api/review/session",
    "/api/review/annotations",
    "/api/review/writeback/preview",
    "/api/review/writeback/apply",
    "/api/review/ticket",
    "/api/outbound/scan",
    "/api/outbound/sanitize/preview",
    "/api/outbound/sanitize/apply",
    "/api/search/query",
    "/api/timemachine/anchors",
    "/api/timemachine/preview",
    "/api/timemachine/restore",
    "/api/storage/scan",
    "/api/storage/dup",
    "/api/quarantine/list",
    "/api/quarantine/preview",
    "/api/quarantine/stage",
    "/api/quarantine/restore",
    "/api/quarantine/purge",
];

const API_RS: &str = include_str!("../src/gateway/api.rs");

fn extract_backend_api_routes(api_rs: &str) -> BTreeSet<&str> {
    let bytes = api_rs.as_bytes();
    let mut routes = BTreeSet::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                if bytes[end] == b'\\' {
                    end += 1;
                }
                end += 1;
            }
            if end >= bytes.len() {
                break;
            }
            let raw = &api_rs[start..end];
            let mut arrow = end + 1;
            while arrow < bytes.len() && bytes[arrow].is_ascii_whitespace() {
                arrow += 1;
            }
            if raw.starts_with("/api/")
                && bytes.get(arrow) == Some(&b'=')
                && bytes.get(arrow + 1) == Some(&b'>')
            {
                routes.insert(raw);
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    routes
}

fn extract_api_routes(js: &str) -> BTreeSet<&str> {
    let bytes = js.as_bytes();
    let mut routes = BTreeSet::new();
    let quote_kinds = *b"'\"`";
    let mut i = 0;
    while i < bytes.len() {
        let q = bytes[i];
        if quote_kinds.contains(&q) {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != q {
                if bytes[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            if start < js.len() && j <= js.len() {
                let raw = &js[start..j.min(js.len())];
                if let Some(rest) = raw.strip_prefix("/api/") {
                    let end = rest
                        .find(['?', '$'])
                        .map(|p| start + "/api/".len() + p)
                        .unwrap_or(j.min(js.len()));
                    let path = &js[start..end];
                    routes.insert(path);
                }
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    routes
}

fn extract_dom_ids(js: &str) -> BTreeSet<&str> {
    let mut ids = BTreeSet::new();
    let helpers = [
        "byId",
        "val",
        "checked",
        "setLines",
        "bindClick",
        "bindInput",
        "getElementById",
    ];
    for helper in helpers {
        let mut rest = js;
        while let Some(pos) = rest.find(helper) {
            let boundary_ok = pos == 0 || !is_ident_byte(rest.as_bytes()[pos - 1]);
            if !boundary_ok {
                rest = &rest[pos + helper.len()..];
                continue;
            }
            let after = rest[pos + helper.len()..].trim_start();
            let Some(after) = after.strip_prefix('(') else {
                rest = &rest[pos + helper.len()..];
                continue;
            };
            let after = after.trim_start();
            let quote = match after.as_bytes().first() {
                Some(&b'\'') => '\'',
                Some(&b'"') => '"',
                _ => {
                    rest = &rest[pos + helper.len()..];
                    continue;
                }
            };
            let content = &after[1..];
            if let Some(end) = content.find(quote) {
                let id = &content[..end];
                if !id.is_empty() {
                    ids.insert(id);
                }
                rest = &content[end + 1..];
            } else {
                break;
            }
        }
    }
    ids
}

fn strip_css_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("*/") {
            rest = &after[end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn collect_dot_classes(selector: &str, out: &mut BTreeSet<String>) {
    let bytes = selector.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'.' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
            {
                j += 1;
            }
            if j > start && !bytes[start].is_ascii_digit() {
                out.insert(selector[start..j].to_string());
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

fn extract_css_classes(css: &str) -> BTreeSet<String> {
    let stripped = strip_css_comments(css);
    let mut classes = BTreeSet::new();
    let mut prelude_start = 0;
    for (index, byte) in stripped.bytes().enumerate() {
        if byte == b'{' {
            collect_dot_classes(&stripped[prelude_start..index], &mut classes);
            prelude_start = index + 1;
        } else if byte == b'}' {
            prelude_start = index + 1;
        }
    }
    classes
}

fn extract_html_classes(html: &str) -> BTreeSet<String> {
    let mut classes = BTreeSet::new();
    for marker in ["class=\"", "class='"] {
        let quote = marker.as_bytes()[marker.len() - 1];
        let mut rest = html;
        while let Some(pos) = rest.find(marker) {
            let after = &rest[pos + marker.len()..];
            if let Some(end) = after.bytes().position(|b| b == quote) {
                for token in after[..end].split_whitespace() {
                    classes.insert(token.to_string());
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    classes
}

fn quoted_strings(src: &str) -> Vec<&str> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let quote = bytes[i];
        if quote == b'\'' || quote == b'"' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != quote {
                if bytes[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            let end = j.min(bytes.len());
            out.push(&src[start..end]);
            i = end + 1;
        } else {
            i += 1;
        }
    }
    out
}

fn add_class_tokens(raw: &str, out: &mut BTreeSet<String>) {
    for token in raw.split_whitespace() {
        if token.ends_with('-') {
            continue;
        }
        let mut chars = token.chars();
        let Some(first) = chars.next() else {
            continue;
        };
        let first_ok = first.is_ascii_alphabetic() || first == '_';
        let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if first_ok && rest_ok {
            out.insert(token.to_string());
        }
    }
}

fn find_matching_paren(src: &str) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b'\'' || byte == b'"' || byte == b'`' {
            i += 1;
            while i < bytes.len() && bytes[i] != byte {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            if i >= bytes.len() {
                return None;
            }
        } else if byte == b'(' {
            depth += 1;
        } else if byte == b')' {
            if depth == 0 {
                return Some(i);
            }
            depth -= 1;
        }
        i += 1;
    }
    None
}

fn extract_js_classes(js: &str) -> BTreeSet<String> {
    let mut classes = BTreeSet::new();

    for marker in [
        ".classList.add(",
        ".classList.remove(",
        ".classList.toggle(",
        ".classList.contains(",
    ] {
        let mut rest = js;
        while let Some(pos) = rest.find(marker) {
            let after = &rest[pos + marker.len()..];
            if let Some(end) = find_matching_paren(after) {
                let first_arg = after[..end].split(',').next().unwrap_or("");
                for literal in quoted_strings(first_arg) {
                    add_class_tokens(literal, &mut classes);
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }

    for marker in [".className =", ".className="] {
        let mut rest = js;
        while let Some(pos) = rest.find(marker) {
            let after = &rest[pos + marker.len()..];
            let end = after.find([';', '\n']).unwrap_or(after.len());
            for literal in quoted_strings(&after[..end]) {
                add_class_tokens(literal, &mut classes);
            }
            if end >= after.len() {
                break;
            }
            rest = &after[end + 1..];
        }
    }

    for marker in ["querySelectorAll(", "querySelector("] {
        let mut rest = js;
        while let Some(pos) = rest.find(marker) {
            let after = &rest[pos + marker.len()..];
            if let Some(end) = find_matching_paren(after) {
                for literal in quoted_strings(&after[..end]) {
                    collect_dot_classes(literal, &mut classes);
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }

    extract_el_classes(js, &mut classes);
    classes
}

fn extract_el_classes(js: &str, classes: &mut BTreeSet<String>) {
    let bytes = js.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        let is_el_call = bytes[i] == b'e' && bytes[i + 1] == b'l' && bytes[i + 2] == b'(';
        let boundary_ok = i == 0 || (!is_ident_byte(bytes[i - 1]) && bytes[i - 1] != b'.');
        if !is_el_call || !boundary_ok {
            i += 1;
            continue;
        }

        let mut depth = 0usize;
        let mut j = i + 3;
        let mut arg_index = 0usize;
        let mut arg_start = j;
        let mut second_arg: Option<&str> = None;
        while j < bytes.len() {
            let byte = bytes[j];
            if byte == b'\'' || byte == b'"' || byte == b'`' {
                j += 1;
                while j < bytes.len() && bytes[j] != byte {
                    if bytes[j] == b'\\' {
                        j += 1;
                    }
                    j += 1;
                }
                if j >= bytes.len() {
                    break;
                }
            } else if byte == b'(' || byte == b'[' || byte == b'{' {
                depth += 1;
            } else if byte == b')' || byte == b']' || byte == b'}' {
                if depth == 0 && byte == b')' {
                    if arg_index == 1 {
                        second_arg = Some(&js[arg_start..j]);
                    }
                    break;
                }
                depth = depth.saturating_sub(1);
            } else if byte == b',' && depth == 0 {
                if arg_index == 1 {
                    second_arg = Some(&js[arg_start..j]);
                    break;
                }
                arg_index += 1;
                arg_start = j + 1;
            }
            j += 1;
        }

        if let Some(arg) = second_arg {
            for literal in quoted_strings(arg) {
                add_class_tokens(literal, classes);
            }
        }
        i = j + 1;
    }
}

#[test]
fn app_js_routes_and_dom_ids_match_backend_and_html() {
    let api_routes = extract_api_routes(APP_JS);
    assert!(!api_routes.is_empty(), "app.js must reference API routes");

    let backend_routes = extract_backend_api_routes(API_RS);
    assert!(!backend_routes.is_empty(), "api.rs must define /api routes");
    assert_eq!(
        backend_routes.len(),
        ALLOWED_ROUTES.len() + 1,
        "api.rs route count drifted from SPA routes plus CLI-only shutdown"
    );
    let expected_backend: BTreeSet<&str> = ALLOWED_ROUTES
        .iter()
        .copied()
        .chain(std::iter::once("/api/session/shutdown"))
        .collect();
    assert_eq!(
        backend_routes, expected_backend,
        "ALLOWED_ROUTES drifted from real api.rs routes"
    );
    assert!(
        api_routes.is_subset(&backend_routes),
        "app.js references routes absent from api.rs"
    );
    assert!(
        api_routes.len() < backend_routes.len(),
        "app.js routes must be a strict subset of api.rs routes"
    );
    assert!(
        !api_routes.contains("/api/session/shutdown"),
        "app.js must not call the CLI-only shutdown route"
    );
    let required_set: BTreeSet<&str> = BTreeSet::from(REQUIRED_ROUTES);
    assert_eq!(
        api_routes, required_set,
        "app.js routes drifted from REQUIRED_ROUTES"
    );

    for route in &api_routes {
        assert!(
            ALLOWED_ROUTES.contains(route),
            "app.js references route outside the 24-route allowlist: {route}"
        );
    }

    for route in REQUIRED_ROUTES {
        assert!(
            ALLOWED_ROUTES.contains(&route),
            "required route {route} missing from allowlist"
        );
        assert!(
            api_routes.contains(route),
            "required route {route} missing from app.js"
        );
    }

    let ids = extract_dom_ids(APP_JS);
    assert!(!ids.is_empty(), "app.js must look up DOM elements by id");
    for id in &ids {
        let needle = format!("id=\"{id}\"");
        assert!(
            INDEX_HTML.contains(&needle),
            "app.js references DOM id {id} that is absent from index.html"
        );
    }

    let css_classes = extract_css_classes(APP_CSS);
    assert!(!css_classes.is_empty(), "app.css must define CSS classes");
    let js_classes = extract_js_classes(APP_JS);
    let html_classes = extract_html_classes(INDEX_HTML);

    let missing_js: Vec<&String> = js_classes.difference(&css_classes).collect();
    assert!(
        missing_js.is_empty(),
        "app.js references CSS classes missing from app.css: {missing_js:?}"
    );
    let missing_html: Vec<&String> = html_classes.difference(&css_classes).collect();
    assert!(
        missing_html.is_empty(),
        "index.html references CSS classes missing from app.css: {missing_html:?}"
    );
}

#[test]
fn view1_and_view2_spa_flows_four_controls() {
    let tmp = TempRoot::new("view12");
    let workspace = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    fs::create_dir_all(&workspace).expect("workspace dir");
    fs::write(workspace.join("a.txt"), "alpha\nbeta\n").expect("write a.txt");
    fs::write(workspace.join("b.txt"), "alpha\nbeta\n").expect("write b.txt");
    fs::write(workspace.join("notes.txt"), "line 1\nline 2\nline 3\n").expect("write notes.txt");
    let original_docx = build_sample_docx();
    fs::write(workspace.join("doc.docx"), &original_docx).expect("write doc.docx");

    // Start the gateway before creating the session tree so `bind_gateway`
    // creates the owner-only state directory first and `sessions/` inherits
    // those permissions. Review handlers resolve `state/sessions` per request.
    let gw = TestGateway::start(&workspace, &state);
    let port = gw.port();

    let sessions_root = state.join("sessions");
    let canon_root = fs::canonicalize(&workspace).expect("canon");
    let session = ensure_project_session(&sessions_root, &canon_root, false).expect("session");
    write_scene(
        &sessions_root,
        &session.session_id,
        Some("View Test".to_string()),
        Vec::new(),
        true,
        None,
    )
    .expect("scene");

    // Ticket + cookie bootstrap.
    let ticket_resp = gw.post(
        "/api/review/ticket",
        &json!({ "session_id": &session.session_id }),
    );
    assert_eq!(ticket_resp.status, 200);
    let ticket_json = ticket_resp.json();
    let ticket = ticket_json["ticket"].as_str().expect("ticket").to_string();
    let review_resp = api_request(
        port,
        "GET",
        &format!("/review?ticket={ticket}"),
        None,
        None,
        &[],
        None,
    );
    assert_eq!(review_resp.status, 303);
    let location = review_resp.header("location").expect("location header");
    assert!(
        location.starts_with("/#/review/"),
        "location was {location}"
    );
    let set_cookie = review_resp.header("set-cookie").expect("set-cookie header");
    let cookie = set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .trim()
        .to_string();
    assert!(cookie.starts_with("ds_session="), "cookie was {cookie}");

    let bootstrap_resp = api_request(
        port,
        "GET",
        "/api/session/bootstrap",
        None,
        Some(cookie.as_str()),
        &[],
        None,
    );
    assert_eq!(bootstrap_resp.status, 200);
    let bootstrap = bootstrap_resp.json();
    let token = bootstrap["session_token"]
        .as_str()
        .expect("session_token")
        .to_string();
    assert!(!token.is_empty(), "session token empty");
    let expect_directory = cfg!(feature = "directory");
    assert_eq!(
        bootstrap["directory_enabled"],
        json!(expect_directory),
        "directory_enabled mismatch: {bootstrap}"
    );

    let health_resp = gw.get("/api/health");
    assert_eq!(health_resp.status, 200);
    let health_json = health_resp.json();
    assert_eq!(
        health_json["ok"],
        json!(true),
        "health response: {health_json}"
    );

    let summary_resp = gw.get("/api/workspace/summary");
    assert_eq!(summary_resp.status, 200);
    let summary_json = summary_resp.json();
    assert_eq!(
        summary_json["ok"],
        json!(true),
        "summary response: {summary_json}"
    );
    assert_eq!(
        summary_json["directory_enabled"],
        json!(expect_directory),
        "workspace summary directory_enabled mismatch: {summary_json}"
    );

    // View 1: compare plus mutation re-compare.
    let first_cmp_resp = gw.post(
        "/api/review/compare",
        &json!({ "left_rel": "a.txt", "right_rel": "b.txt", "mode": "semantic" }),
    );
    assert_eq!(first_cmp_resp.status, 200);
    let first_cmp = first_cmp_resp.json();
    let first_rev = first_cmp["right_revision"].clone();

    fs::write(workspace.join("b.txt"), "alpha\ngamma\n").expect("mutate b.txt");
    let second_cmp_resp = gw.post(
        "/api/review/compare",
        &json!({ "left_rel": "a.txt", "right_rel": "b.txt", "mode": "semantic" }),
    );
    assert_eq!(second_cmp_resp.status, 200);
    let second_cmp = second_cmp_resp.json();
    assert_ne!(
        first_rev, second_cmp["right_revision"],
        "right_revision did not change after mutation"
    );
    assert_eq!(
        second_cmp["verdict"],
        json!("different"),
        "compare verdict mismatch: {second_cmp}"
    );
    let readable_changes = second_cmp["readable_changes"]
        .as_array()
        .unwrap_or_else(|| panic!("readable_changes must be an array: {second_cmp}"));
    assert!(
        !readable_changes.is_empty(),
        "readable_changes must not be empty: {second_cmp}"
    );
    let serialized_changes = serde_json::to_string(readable_changes).expect("serialize changes");
    assert!(
        serialized_changes.contains("beta") && serialized_changes.contains("gamma"),
        "readable_changes must contain beta and gamma: {serialized_changes}"
    );
    assert!(
        readable_changes.iter().any(|change| {
            change["left_text"].as_str() == Some("beta")
                && change["right_text"].as_str() == Some("gamma")
        }),
        "readable_changes must pair left_text=beta with right_text=gamma: {serialized_changes}"
    );

    // View 1: sessions list, detail, annotation.
    let sessions_resp = gw.get("/api/review/sessions");
    assert_eq!(sessions_resp.status, 200);
    let sessions_json = sessions_resp.json();
    let sessions = sessions_json["sessions"]
        .as_array()
        .unwrap_or_else(|| panic!("sessions must be an array: {sessions_json}"));
    assert!(!sessions.is_empty(), "sessions list empty: {sessions_json}");
    let sid = sessions
        .iter()
        .filter_map(|entry| entry["session_id"].as_str())
        .find(|found| *found == session.session_id.as_str())
        .unwrap_or_else(|| {
            panic!(
                "sessions list must contain {}: {sessions_json}",
                session.session_id
            )
        })
        .to_string();

    let detail_resp = gw.get(&format!("/api/review/session?id={sid}"));
    assert_eq!(detail_resp.status, 200);

    let annotation_resp = gw.post(
        "/api/review/annotations",
        &json!({
            "session_id": &sid,
            "tool": "pin",
            "anchor": { "line": 1 },
            "decision": "keep",
            "note": "ok",
            "commit": true
        }),
    );
    assert_eq!(annotation_resp.status, 200);

    // View 1: writeback preview -> apply -> replay.
    let edits = json!([{ "row": 2, "new_value": "line 2 updated" }]);
    let wb_preview_resp = gw.post(
        "/api/review/writeback/preview",
        &json!({ "rel_path": "notes.txt", "edits": edits }),
    );
    assert_eq!(wb_preview_resp.status, 200);
    let wb_preview = wb_preview_resp.json();
    let rev = wb_preview["preview"]["current_revision"].clone();
    let wb_tok = wb_preview["confirm_token"].clone();
    let wb_apply_resp = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": edits,
            "expected_revision": &rev,
            "confirm_token": &wb_tok
        }),
    );
    assert_eq!(wb_apply_resp.status, 200);
    let notes_after = fs::read_to_string(workspace.join("notes.txt")).expect("read notes.txt");
    assert!(
        notes_after.contains("line 2 updated"),
        "notes.txt was {notes_after}"
    );

    let wb_replay_resp = gw.post(
        "/api/review/writeback/apply",
        &json!({
            "rel_path": "notes.txt",
            "edits": edits,
            "expected_revision": &rev,
            "confirm_token": &wb_tok
        }),
    );
    assert_eq!(wb_replay_resp.status, 403);
    let wb_replay = wb_replay_resp.json();
    let no_mod = wb_replay["no_files_modified"]
        .as_bool()
        .or_else(|| wb_replay["error"]["no_files_modified"].as_bool());
    assert_eq!(no_mod, Some(true), "replay response was {wb_replay}");

    // View 2: outbound scan, error, sanitize preview -> apply.
    let scan_doc_resp = gw.post("/api/outbound/scan", &json!({ "rel_path": "doc.docx" }));
    assert_eq!(scan_doc_resp.status, 200);
    assert_eq!(
        scan_doc_resp.json()["passed"],
        json!(false),
        "sample docx should fail outbound scan"
    );

    let same_resp = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({ "input_rel": "doc.docx", "output_rel": "doc.docx" }),
    );
    assert_eq!(same_resp.status, 400);
    let same_text = same_resp.text();
    assert!(
        !same_text.contains("is not a space candidate"),
        "same-path sanitize preview leaked jargon: {same_text}"
    );
    assert_no_forbidden_jargon(&same_text, "same-path sanitize preview");

    let san_preview_resp = gw.post(
        "/api/outbound/sanitize/preview",
        &json!({ "input_rel": "doc.docx", "output_rel": "clean.docx" }),
    );
    assert_eq!(san_preview_resp.status, 200);
    let san_preview = san_preview_resp.json();
    let source_revision = san_preview["source_revision"].clone();
    let san_tok = san_preview["confirm_token"].clone();
    let san_apply_resp = gw.post(
        "/api/outbound/sanitize/apply",
        &json!({
            "input_rel": "doc.docx",
            "output_rel": "clean.docx",
            "expected_revision": &source_revision,
            "source_revision": &source_revision,
            "confirm_token": &san_tok
        }),
    );
    assert_eq!(san_apply_resp.status, 200);
    let doc_after = fs::read(workspace.join("doc.docx")).expect("read doc.docx");
    assert_eq!(doc_after, original_docx, "source docx was modified");
    let scan_clean_resp = gw.post("/api/outbound/scan", &json!({ "rel_path": "clean.docx" }));
    assert_eq!(scan_clean_resp.status, 200);
    assert_eq!(
        scan_clean_resp.json()["passed"],
        json!(true),
        "sanitized docx should pass outbound scan"
    );

    let notes_preview_resp = gw.post(
        "/api/quarantine/preview",
        &json!({ "action": "stage", "paths": ["notes.txt"] }),
    );
    let notes_preview_text = notes_preview_resp.text();
    assert!(
        notes_preview_resp.status >= 400,
        "non-candidate quarantine preview on notes.txt must fail: {notes_preview_text}"
    );
    if expect_directory {
        assert_eq!(
            notes_preview_resp.status, 400,
            "non-candidate quarantine preview status: {notes_preview_text}"
        );
        assert!(
            !notes_preview_text.contains("is not a space candidate"),
            "non-candidate quarantine preview leaked jargon: {notes_preview_text}"
        );
    }
    assert_no_forbidden_jargon(&notes_preview_text, "non-candidate quarantine preview");

    gw.shutdown();

    // Empty and unauthenticated control gateway.
    let empty_tmp = TempRoot::new("view12-empty");
    let empty_workspace = empty_tmp.path().join("workspace");
    let empty_state = empty_tmp.path().join("state");
    fs::create_dir_all(&empty_workspace).expect("empty workspace dir");
    let empty_gw = TestGateway::start(&empty_workspace, &empty_state);
    let empty_port = empty_gw.port();

    let unauth = api_request(
        empty_port,
        "GET",
        "/api/session/bootstrap",
        None,
        None,
        &[],
        None,
    );
    assert_eq!(unauth.status, 401);
    assert_no_forbidden_jargon(&unauth.text(), "unauthorized bootstrap");

    let empty_sessions = empty_gw.get("/api/review/sessions");
    assert_eq!(empty_sessions.status, 200);
    assert_eq!(empty_sessions.json()["sessions"], json!([]));

    empty_gw.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn view3_and_view4_spa_flows_four_controls() {
    let tmp = TempRoot::new("view34");
    let workspace = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    fs::create_dir_all(&workspace).expect("workspace dir");
    fs::write(workspace.join("needle.txt"), "needle in workspace\n").expect("write needle.txt");
    fs::write(workspace.join("doc.txt"), "original doc bytes\n").expect("write doc.txt");

    let gw = TestGateway::start(&workspace, &state);

    // Empty controls before registering/syncing anything.
    let empty_search = gw.post("/api/search/query", &json!({ "query": "missing_term" }));
    assert_eq!(empty_search.status, 200);
    assert_eq!(empty_search.json()["hit_count"], json!(0));

    let empty_anchors = gw.get("/api/timemachine/anchors");
    assert_eq!(empty_anchors.status, 200);
    let anchors_json = empty_anchors.json();
    assert!(
        anchors_json["anchors"]
            .as_array()
            .is_some_and(|a| a.is_empty()),
        "anchors not empty: {anchors_json}"
    );

    let empty_quarantine = gw.get("/api/quarantine/list");
    assert_eq!(empty_quarantine.status, 200);
    assert_eq!(empty_quarantine.json()["active_count"], json!(0));

    // Register and sync the project, then create a manual anchor.
    let mut hub = WorkspaceSearchHub::open(&state).expect("open search hub");
    let project = hub
        .register_project("p8b-proj", "P8b Project", &workspace)
        .expect("register project");
    let _synced = hub
        .sync_project(&project.id, FtsSyncMode::IncrementalStamp)
        .expect("sync project");

    let mut time_machine = UnifiedTimeMachine::load_or_default(&state);
    let anchor = time_machine
        .create_manual_anchor(
            &project.id,
            "P8b Project",
            "baseline",
            &workspace,
            1_700_000_000_000,
        )
        .expect("create anchor");

    // Search finds the needle file.
    let search_resp = gw.post("/api/search/query", &json!({ "query": "needle" }));
    assert_eq!(search_resp.status, 200);
    let search_json = search_resp.json();
    assert!(
        search_json["hit_count"].as_u64().unwrap_or(0) >= 1,
        "search missed needle: {search_json}"
    );

    // Time machine preview -> restore.
    fs::write(workspace.join("doc.txt"), "mutated doc bytes\n").expect("mutate doc.txt");
    let tm_preview_resp = gw.post(
        "/api/timemachine/preview",
        &json!({ "anchor_id": &anchor.id }),
    );
    assert_eq!(tm_preview_resp.status, 200);
    let tm_preview = tm_preview_resp.json();
    assert!(
        tm_preview["confirm_token"].is_null(),
        "conflicting preview must not issue confirm_token: {tm_preview}"
    );
    let conflicts = tm_preview["conflict_revisions"].clone();
    assert!(
        conflicts.as_object().is_some_and(|m| !m.is_empty()),
        "conflict_revisions empty: {tm_preview}"
    );
    let tm_preview2_resp = gw.post(
        "/api/timemachine/preview",
        &json!({
            "anchor_id": &anchor.id,
            "expected_revisions": &conflicts
        }),
    );
    assert_eq!(tm_preview2_resp.status, 200);
    let tm_preview2 = tm_preview2_resp.json();
    let tm_token = tm_preview2["confirm_token"].clone();
    let restore_resp = gw.post(
        "/api/timemachine/restore",
        &json!({
            "anchor_id": &anchor.id,
            "expected_revisions": &conflicts,
            "confirm_token": &tm_token
        }),
    );
    assert_eq!(restore_resp.status, 200);
    let restore_json = restore_resp.json();
    assert_eq!(
        restore_json["ok"],
        json!(true),
        "timemachine restore response: {restore_json}"
    );
    assert!(
        restore_json["restored_count"].as_u64().unwrap_or(0) >= 1,
        "timemachine restored_count: {restore_json}"
    );
    let restored_total = restore_json["total_bytes"].as_u64().unwrap_or(0);
    assert!(
        restored_total > 0,
        "timemachine total_bytes: {restore_json}"
    );
    assert_eq!(
        restored_total,
        "original doc bytes\n".len() as u64,
        "timemachine total_bytes must match restored file length: {restore_json}"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("doc.txt")).expect("read restored doc.txt"),
        "original doc bytes\n"
    );

    // Storage scan is read-only and reports buckets.
    let scan_resp = gw.post("/api/storage/scan", &json!({}));
    assert_eq!(scan_resp.status, 200);
    let scan_json = scan_resp.json();
    assert_eq!(scan_json["read_only"], json!(true));
    assert!(
        scan_json["report"]["buckets"].is_object(),
        "buckets missing: {scan_json}"
    );

    // Duplicate detection detects identical files, then misses after mutation.
    let dup_bytes = vec![0x5Au8; 64];
    fs::write(workspace.join("dup1.bin"), &dup_bytes).expect("write dup1.bin");
    fs::write(workspace.join("dup2.bin"), &dup_bytes).expect("write dup2.bin");
    let dup_resp = gw.post("/api/storage/dup", &json!({ "min_bytes": 1 }));
    assert_eq!(dup_resp.status, 200);
    let dup_json = dup_resp.json();
    assert!(
        dup_json["group_count"].as_u64().unwrap_or(0) >= 1,
        "expected at least one duplicate group: {dup_json}"
    );

    let mut changed = vec![0x5Au8; 64];
    changed[0] = 0x00;
    fs::write(workspace.join("dup2.bin"), &changed).expect("mutate dup2.bin");
    let dup_resp2 = gw.post("/api/storage/dup", &json!({ "min_bytes": 1 }));
    assert_eq!(dup_resp2.status, 200);
    assert_eq!(dup_resp2.json()["group_count"], json!(0));

    // Quarantine non-candidate rejection, then stage -> restore -> re-stage -> purge.
    let non_candidate_resp = gw.post(
        "/api/quarantine/preview",
        &json!({ "action": "stage", "paths": ["doc.txt"] }),
    );
    let non_candidate_text = non_candidate_resp.text();
    assert_eq!(
        non_candidate_resp.status, 400,
        "non-candidate quarantine preview must be rejected: {non_candidate_text}"
    );
    assert!(
        !non_candidate_text.contains("is not a space candidate"),
        "non-candidate quarantine preview leaked jargon: {non_candidate_text}"
    );
    assert_no_forbidden_jargon(&non_candidate_text, "non-candidate quarantine preview");

    let cache_dir = workspace.join("node_modules");
    fs::create_dir_all(&cache_dir).expect("node_modules dir");
    fs::write(cache_dir.join("cache_view.tmp"), vec![0x11u8; 1024]).expect("write cache file");
    let rel_cache = "node_modules/cache_view.tmp";

    let stage_preview_resp = gw.post(
        "/api/quarantine/preview",
        &json!({ "action": "stage", "paths": [rel_cache] }),
    );
    assert_eq!(stage_preview_resp.status, 200);
    let stage_token = stage_preview_resp.json()["confirm_token"].clone();
    let stage_resp = gw.post(
        "/api/quarantine/stage",
        &json!({ "paths": [rel_cache], "confirm_token": &stage_token }),
    );
    assert_eq!(stage_resp.status, 200);

    let listed = gw.get("/api/quarantine/list");
    assert_eq!(listed.status, 200);
    assert_eq!(listed.json()["active_count"], json!(1));

    let restore_preview_resp = gw.post(
        "/api/quarantine/preview",
        &json!({ "action": "restore", "paths": [rel_cache] }),
    );
    assert_eq!(restore_preview_resp.status, 200);
    let q_restore_token = restore_preview_resp.json()["confirm_token"].clone();
    let q_restore_resp = gw.post(
        "/api/quarantine/restore",
        &json!({ "paths": [rel_cache], "confirm_token": &q_restore_token }),
    );
    assert_eq!(q_restore_resp.status, 200);
    let q_restore_json = q_restore_resp.json();
    assert_eq!(
        q_restore_json["ok"],
        json!(true),
        "quarantine restore response: {q_restore_json}"
    );
    assert!(
        q_restore_json["restored_count"].as_u64().unwrap_or(0) >= 1,
        "quarantine restored_count: {q_restore_json}"
    );
    assert_eq!(
        q_restore_json["total_bytes"],
        json!(1024),
        "quarantine total_bytes: {q_restore_json}"
    );
    assert_eq!(
        fs::read(workspace.join(rel_cache)).expect("read restored cache file"),
        vec![0x11u8; 1024],
        "cache file must be restored byte-for-byte"
    );
    let listed_after_restore = gw.get("/api/quarantine/list");
    assert_eq!(listed_after_restore.status, 200);
    assert_eq!(listed_after_restore.json()["active_count"], json!(0));

    // Re-stage for the purge flow below.
    let stage_preview_resp2 = gw.post(
        "/api/quarantine/preview",
        &json!({ "action": "stage", "paths": [rel_cache] }),
    );
    assert_eq!(stage_preview_resp2.status, 200);
    let stage_token2 = stage_preview_resp2.json()["confirm_token"].clone();
    let stage_resp2 = gw.post(
        "/api/quarantine/stage",
        &json!({ "paths": [rel_cache], "confirm_token": &stage_token2 }),
    );
    assert_eq!(stage_resp2.status, 200);
    let listed2 = gw.get("/api/quarantine/list");
    assert_eq!(listed2.status, 200);
    assert_eq!(listed2.json()["active_count"], json!(1));

    let purge_preview_resp = gw.post(
        "/api/quarantine/preview",
        &json!({ "action": "purge", "paths": [rel_cache] }),
    );
    assert_eq!(purge_preview_resp.status, 200);
    let purge_preview = purge_preview_resp.json();
    let plan_token = purge_preview["plan_token"].clone();
    let purge_token = purge_preview["confirm_token"].clone();
    let purge_resp = gw.post(
        "/api/quarantine/purge",
        &json!({
            "paths": [rel_cache],
            "plan_token": &plan_token,
            "confirm_token": &purge_token
        }),
    );
    assert_eq!(purge_resp.status, 200);
    let purge_json = purge_resp.json();
    let receipt = if purge_json.get("receipt").is_some() {
        &purge_json["receipt"]
    } else {
        &purge_json
    };
    let metrics = &receipt["space_release_metrics"];
    assert!(
        metrics["deleted_logical_bytes"].is_number(),
        "deleted_logical_bytes missing: {purge_json}"
    );
    assert!(
        metrics["freed_allocated_bytes"].is_number(),
        "freed_allocated_bytes missing: {purge_json}"
    );
    assert!(
        metrics["volume_free_delta_bytes"].is_number(),
        "volume_free_delta_bytes missing: {purge_json}"
    );

    let listed_after = gw.get("/api/quarantine/list");
    assert_eq!(listed_after.status, 200);
    assert_eq!(listed_after.json()["active_count"], json!(0));

    gw.shutdown();
}

#[cfg(not(feature = "directory"))]
#[test]
fn slim_build_spa_serves_and_disables_directory_views() {
    let tmp = TempRoot::new("view34-slim");
    let workspace = tmp.path().join("workspace");
    let state = tmp.path().join("state");
    fs::create_dir_all(&workspace).expect("workspace dir");

    let gw = TestGateway::start(&workspace, &state);
    let port = gw.port();

    for path in ["/", "/assets/app.css", "/assets/app.js"] {
        let resp = api_request(port, "GET", path, None, None, &[], None);
        assert_eq!(resp.status, 200, "GET {path} failed");
        assert_security_headers(&resp, path);
    }

    // Obtain a review session cookie so bootstrap is authorized.
    let sessions_root = state.join("sessions");
    let canon_root = fs::canonicalize(&workspace).expect("canon");
    let session = ensure_project_session(&sessions_root, &canon_root, false).expect("session");
    let ticket_resp = gw.post(
        "/api/review/ticket",
        &json!({ "session_id": &session.session_id }),
    );
    assert_eq!(ticket_resp.status, 200);
    let ticket = ticket_resp.json()["ticket"]
        .as_str()
        .expect("ticket")
        .to_string();
    let review_resp = api_request(
        port,
        "GET",
        &format!("/review?ticket={ticket}"),
        None,
        None,
        &[],
        None,
    );
    assert_eq!(review_resp.status, 303);
    let set_cookie = review_resp.header("set-cookie").expect("set-cookie header");
    let cookie = set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .trim()
        .to_string();

    let bootstrap_resp = api_request(
        port,
        "GET",
        "/api/session/bootstrap",
        None,
        Some(cookie.as_str()),
        &[],
        None,
    );
    assert_eq!(bootstrap_resp.status, 200);
    assert_eq!(bootstrap_resp.json()["directory_enabled"], json!(false));

    let search = gw.post("/api/search/query", &json!({ "query": "x" }));
    assert_eq!(search.status, 501);
    assert_eq!(search.json()["error"]["code"], json!("feature_disabled"));

    let storage = gw.post("/api/storage/scan", &json!({}));
    assert_eq!(storage.status, 501);
    assert_eq!(storage.json()["error"]["code"], json!("feature_disabled"));

    let anchors = gw.get("/api/timemachine/anchors");
    assert_eq!(anchors.status, 501);
    assert_eq!(anchors.json()["error"]["code"], json!("feature_disabled"));

    let quarantine = gw.get("/api/quarantine/list");
    assert_eq!(quarantine.status, 501);
    assert_eq!(
        quarantine.json()["error"]["code"],
        json!("feature_disabled")
    );

    gw.shutdown();
}
