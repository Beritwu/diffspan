//! Minimal zero-dependency HTTP/1.1 parsing and response writing over `TcpStream`.

use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Socket read timeout in seconds.
pub const SOCKET_READ_TIMEOUT_SECS: u64 = 5;
/// Socket write timeout in seconds.
pub const SOCKET_WRITE_TIMEOUT_SECS: u64 = 5;
/// Maximum total HTTP request-line and header bytes accepted.
pub const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
/// Maximum HTTP request body bytes accepted.
pub const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Strict Content-Security-Policy applied to every response.
pub const STRICT_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// A parsed HTTP request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// Request method.
    pub method: String,
    /// Request path without the query string.
    pub path: String,
    /// Decoded query parameters.
    pub query: BTreeMap<String, String>,
    /// Header names lowercased to their trimmed values.
    pub headers: BTreeMap<String, String>,
    /// Raw request body bytes.
    pub body: Vec<u8>,
}

/// An HTTP response ready to be written to a socket.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// Numeric HTTP status code.
    pub status: u16,
    /// HTTP reason phrase.
    pub reason: &'static str,
    /// Content-Type header value.
    pub content_type: &'static str,
    /// Additional response headers.
    pub extra_headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Builds a JSON response with the given status and reason.
    pub fn json(status: u16, reason: &'static str, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"null".to_vec());
        Self {
            status,
            reason,
            content_type: "application/json",
            extra_headers: Vec::new(),
            body,
        }
    }

    /// Builds a `200 OK` JSON response.
    pub fn ok_json(value: &Value) -> Self {
        Self::json(200, "OK", value)
    }

    /// Builds a JSON error response with optional `no_files_modified` flags.
    pub fn error_json(
        status: u16,
        code: &str,
        message: &str,
        no_files_modified: Option<bool>,
    ) -> Self {
        let mut error = Map::new();
        error.insert("code".to_string(), Value::String(code.to_string()));
        error.insert("message".to_string(), Value::String(message.to_string()));
        if let Some(flag) = no_files_modified {
            error.insert("no_files_modified".to_string(), Value::Bool(flag));
        }
        let mut root = Map::new();
        root.insert("ok".to_string(), Value::Bool(false));
        root.insert("error".to_string(), Value::Object(error));
        if let Some(flag) = no_files_modified {
            root.insert("no_files_modified".to_string(), Value::Bool(flag));
        }
        Self::json(status, reason_phrase(status), &Value::Object(root))
    }

    /// Builds an HTML response.
    pub fn html(status: u16, reason: &'static str, html_body: impl Into<String>) -> Self {
        Self::text(status, reason, "text/html; charset=utf-8", html_body)
    }

    /// Builds a text response with a caller-supplied content type.
    pub fn text(
        status: u16,
        reason: &'static str,
        content_type: &'static str,
        body: impl Into<String>,
    ) -> Self {
        Self {
            status,
            reason,
            content_type,
            extra_headers: Vec::new(),
            body: body.into().into_bytes(),
        }
    }

    /// Builds a `303 See Other` redirect response.
    pub fn redirect_303(location: &str, set_cookie: Option<String>) -> Self {
        let mut response = Self {
            status: 303,
            reason: "See Other",
            content_type: "text/plain; charset=utf-8",
            extra_headers: Vec::new(),
            body: Vec::new(),
        };
        response
            .extra_headers
            .push(("Location".to_string(), location.to_string()));
        if let Some(cookie) = set_cookie {
            response
                .extra_headers
                .push(("Set-Cookie".to_string(), cookie));
        }
        response
    }

    /// Adds an extra response header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }
}

/// Returns the standard HTTP reason phrase for a status code.
pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "Error",
    }
}

enum LineOutcome {
    Line(Vec<u8>),
    Eof,
    TooLong,
}

fn read_line_bounded<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<LineOutcome> {
    let mut buffer = Vec::new();
    let cap = limit.saturating_add(1);
    let read = {
        let mut limited = reader.by_ref().take(cap as u64);
        limited.read_until(b'\n', &mut buffer)?
    };
    if read == 0 {
        return Ok(LineOutcome::Eof);
    }
    if buffer.len() > limit {
        return Ok(LineOutcome::TooLong);
    }
    Ok(LineOutcome::Line(buffer))
}

fn decode_line(mut line: Vec<u8>) -> Result<String, ()> {
    if line.last() != Some(&b'\n') {
        return Err(());
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| ())
}

fn bad_request() -> HttpResponse {
    HttpResponse::error_json(400, "bad_request", "malformed HTTP request", None)
}

fn headers_too_large() -> HttpResponse {
    HttpResponse::error_json(
        431,
        "headers_too_large",
        "HTTP headers exceed size limit",
        None,
    )
}

fn payload_too_large() -> HttpResponse {
    HttpResponse::error_json(
        413,
        "payload_too_large",
        "HTTP request body exceeds size limit",
        None,
    )
}

fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|&byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | 0x60
                        | b'|'
                        | b'~'
                )
        })
}

/// Reads and parses one HTTP request from `stream`.
pub fn read_http_request(stream: &TcpStream) -> Result<Option<HttpRequest>, HttpResponse> {
    stream
        .set_read_timeout(Some(Duration::from_secs(SOCKET_READ_TIMEOUT_SECS)))
        .map_err(|_| {
            HttpResponse::error_json(500, "io_error", "failed to configure connection", None)
        })?;
    stream
        .set_write_timeout(Some(Duration::from_secs(SOCKET_WRITE_TIMEOUT_SECS)))
        .map_err(|_| {
            HttpResponse::error_json(500, "io_error", "failed to configure connection", None)
        })?;
    let mut reader = BufReader::new(stream);

    let first_line = match read_line_bounded(&mut reader, MAX_HTTP_HEADER_BYTES) {
        Ok(LineOutcome::Line(line)) => line,
        Ok(LineOutcome::Eof) => return Ok(None),
        Ok(LineOutcome::TooLong) => return Err(headers_too_large()),
        Err(_) => return Err(bad_request()),
    };
    let mut header_bytes = first_line.len();
    if header_bytes > MAX_HTTP_HEADER_BYTES {
        return Err(headers_too_large());
    }
    let request_line = decode_line(first_line).map_err(|_| bad_request())?;
    let mut parts = request_line.split_ascii_whitespace();
    let (method_raw, target, version) =
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(method), Some(target), Some(version), None) => (method, target, version),
            _ => return Err(bad_request()),
        };
    if !is_token(method_raw.as_bytes()) {
        return Err(bad_request());
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(bad_request());
    }
    if !target.starts_with('/') || target.bytes().any(|byte| byte < 0x21 || byte == 0x7f) {
        return Err(bad_request());
    }
    let method = method_raw.to_string();
    let (path_raw, query_raw) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };
    let path = path_raw.to_string();
    let query = parse_query_string(query_raw);

    let mut headers = BTreeMap::new();
    loop {
        let remaining = MAX_HTTP_HEADER_BYTES.saturating_sub(header_bytes);
        if remaining == 0 {
            return Err(headers_too_large());
        }
        let line = match read_line_bounded(&mut reader, remaining) {
            Ok(LineOutcome::Line(line)) => line,
            Ok(LineOutcome::Eof) => return Err(bad_request()),
            Ok(LineOutcome::TooLong) => return Err(headers_too_large()),
            Err(_) => return Err(bad_request()),
        };
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(headers_too_large());
        }
        let text = decode_line(line).map_err(|_| bad_request())?;
        if text.is_empty() {
            break;
        }
        if text.starts_with(' ') || text.starts_with('\t') {
            return Err(bad_request());
        }
        let (name_raw, value_raw) = match text.split_once(':') {
            Some(pair) => pair,
            None => return Err(bad_request()),
        };
        if !is_token(name_raw.as_bytes()) {
            return Err(bad_request());
        }
        let name = name_raw.to_ascii_lowercase();
        let value = value_raw.trim_matches(|c| c == ' ' || c == '\t');
        if value.bytes().any(|byte| {
            byte == 0
                || byte == b'\r'
                || byte == b'\n'
                || byte == 0x7f
                || (byte < 0x20 && byte != b'\t')
        }) {
            return Err(bad_request());
        }
        if matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "origin"
                | "sec-fetch-site"
                | "cookie"
                | "x-diffspan-token"
        ) && headers.contains_key(&name)
        {
            return Err(bad_request());
        }
        headers.insert(name, value.to_string());
    }

    let has_transfer_encoding = headers.contains_key("transfer-encoding");
    let has_content_length = headers.contains_key("content-length");
    if has_transfer_encoding && has_content_length {
        return Err(bad_request());
    }

    let body = if let Some(transfer_encoding) = headers.get("transfer-encoding") {
        let trimmed = transfer_encoding.trim();
        if trimmed.is_empty() {
            return Err(bad_request());
        }
        if !trimmed.eq_ignore_ascii_case("chunked") {
            return Err(HttpResponse::error_json(
                501,
                "not_implemented",
                "unsupported Transfer-Encoding",
                None,
            ));
        }
        read_chunked_body(&mut reader)?
    } else if let Some(content_length) = headers.get("content-length") {
        let trimmed = content_length.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad_request());
        }
        let length = match trimmed.parse::<u64>() {
            Ok(value) => value,
            Err(_) => return Err(payload_too_large()),
        };
        if length > MAX_HTTP_BODY_BYTES as u64 {
            return Err(payload_too_large());
        }
        let mut body = vec![0u8; length as usize];
        reader.read_exact(&mut body).map_err(|_| bad_request())?;
        body
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, HttpResponse> {
    let mut body = Vec::new();
    let mut trailer_bytes = 0usize;
    loop {
        let line = match read_line_bounded(reader, 4096) {
            Ok(LineOutcome::Line(line)) => line,
            Ok(LineOutcome::Eof) => return Err(bad_request()),
            Ok(LineOutcome::TooLong) => return Err(bad_request()),
            Err(_) => return Err(bad_request()),
        };
        let line_text = decode_line(line).map_err(|_| bad_request())?;
        let size_part = line_text.split(';').next().map(str::trim).unwrap_or("");
        if size_part.is_empty() || !size_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(bad_request());
        }
        let size = match u64::from_str_radix(size_part, 16) {
            Ok(value) => value,
            Err(_) => return Err(bad_request()),
        };
        if size == 0 {
            loop {
                let remaining = MAX_HTTP_HEADER_BYTES.saturating_sub(trailer_bytes);
                if remaining == 0 {
                    return Err(headers_too_large());
                }
                let trailer_line = match read_line_bounded(reader, remaining) {
                    Ok(LineOutcome::Line(line)) => line,
                    Ok(LineOutcome::TooLong) => return Err(headers_too_large()),
                    Ok(LineOutcome::Eof) | Err(_) => return Err(bad_request()),
                };
                trailer_bytes = trailer_bytes.saturating_add(trailer_line.len());
                if trailer_bytes > MAX_HTTP_HEADER_BYTES {
                    return Err(headers_too_large());
                }
                let trailer_text = decode_line(trailer_line).map_err(|_| bad_request())?;
                if trailer_text.is_empty() {
                    break;
                }
            }
            return Ok(body);
        }
        let remaining_body = MAX_HTTP_BODY_BYTES.saturating_sub(body.len());
        if size > remaining_body as u64 {
            return Err(payload_too_large());
        }
        if size as usize > remaining_body {
            return Err(payload_too_large());
        }
        let chunk_length = size as usize;
        let start = body.len();
        body.resize(start + chunk_length, 0);
        reader
            .read_exact(&mut body[start..])
            .map_err(|_| bad_request())?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|_| bad_request())?;
        if crlf != *b"\r\n" {
            return Err(bad_request());
        }
    }
}

/// Parses an application/x-www-form-urlencoded query string.
pub fn parse_query_string(query: &str) -> BTreeMap<String, String> {
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        let key_plus = raw_key.replace('+', " ");
        let value_plus = raw_value.replace('+', " ");
        let key = percent_decode(&key_plus);
        let value = percent_decode(&value_plus);
        params.insert(key, value);
    }
    params
}

/// Decodes percent-encoded UTF-8 bytes, leaving malformed escapes unchanged.
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                out.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Writes an HTTP/1.1 response with mandatory security headers.
pub fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(SOCKET_WRITE_TIMEOUT_SECS)));
    let status = resp.status;
    let reason = resp.reason;
    let content_type = resp.content_type;
    let content_length = resp.body.len();
    let mut head = String::with_capacity(512 + resp.extra_headers.len() * 64);
    head.push_str(&format!("HTTP/1.1 {status} {reason}\r\n"));
    head.push_str(&format!("Content-Type: {content_type}\r\n"));
    head.push_str(&format!("Content-Length: {content_length}\r\n"));
    head.push_str("Connection: close\r\n");
    head.push_str("Content-Security-Policy: ");
    head.push_str(STRICT_CSP);
    head.push_str(
        "\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nCross-Origin-Resource-Policy: same-origin\r\n",
    );
    for (name, value) in &resp.extra_headers {
        if !is_token(name.as_bytes()) || has_header_control(value) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if is_reserved_response_header(&lower) {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    if stream.write_all(&resp.body).is_err() {
        return;
    }
    let _ = stream.flush();
}

fn has_header_control(value: &str) -> bool {
    value.bytes().any(|byte| {
        byte == 0
            || byte == b'\r'
            || byte == b'\n'
            || byte == 0x7f
            || (byte < 0x20 && byte != b'\t')
    })
}

fn is_reserved_response_header(name: &str) -> bool {
    name.starts_with("access-control-")
        || matches!(
            name,
            "content-length"
                | "connection"
                | "transfer-encoding"
                | "content-type"
                | "content-security-policy"
                | "x-content-type-options"
                | "x-frame-options"
                | "referrer-policy"
                | "cache-control"
                | "cross-origin-resource-policy"
        )
}
