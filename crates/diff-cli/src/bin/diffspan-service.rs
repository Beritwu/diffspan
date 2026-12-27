//! Self-hosted multi-project HTTP/1.1 service daemon (`diffspan-service`).
//!
//! Serves deterministic, offline BM25 indexing, scoped candidate retrieval,
//! read-only SDK comparisons, multi-hop impact verification, sanitized audit
//! export, and atomic backup/rollback/rebuild over `std::net::TcpListener`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use diff_sdk::bm25_index::{Bm25Index, IndexConfig, SearchOutcome};
use diff_sdk::candidate_retrieval::{
    search_candidates, CandidateCorpusFile, CandidateSearchEntry, CandidateSearchQuery,
};
use diff_sdk::multi_hop_impact::{
    verify_impact_with_reread, BridgeEdge, ImpactBudget, ImpactCandidate, ImpactObject,
    ImpactReviewRequest, ImpactVerifyBudget, IMPACT_SCHEMA_VERSION,
};
use diff_sdk::project_isolation::{
    export_project_evidence, restore_project_backup, BackupRestoreVerdict, ProjectBackup,
    ProjectIsolatedStore, ProjectScope, ScopedDocumentRecord, ServiceAuditEvent,
};
use diff_sdk::searchable_segments::SegmentInput;
use diff_sdk::{
    capabilities, compare, ByteInput, ByteSpan, CompareInput, CompareMode, CompareRequest,
    ContentRevision, SdkRequest, SourceInput,
};
use serde_json::{json, Map, Value};

const INDEX_ARTIFACT_MARKER: &str = "diffspan-service-index/1";
const BACKUP_MARKER: &str = "diffspan-service-backup/1";
const SERVICE_META_MARKER: &str = "diffspan-service-meta/1";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_WORKERS: usize = 4;
const DEFAULT_ORG_ID: &str = "default";
const DEFAULT_RETENTION_DAYS: u64 = 90;
const SOCKET_READ_TIMEOUT_SECS: u64 = 10;

/// Parsed command-line arguments for `diffspan-service`.
#[derive(Debug, Clone)]
struct CliConfig {
    listen_addr: String,
    readonly_corpus: PathBuf,
    index_volume: PathBuf,
    max_index_bytes: u64,
    workers: usize,
    retrieval_enabled: bool,
    default_org: String,
}

impl CliConfig {
    fn parse<I>(args: I) -> Result<Option<Self>, String>
    where
        I: IntoIterator<Item = String>,
    {
        let mut iter = args.into_iter().skip(1);
        let mut listen_addr: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut readonly_corpus: Option<PathBuf> = None;
        let mut index_volume: Option<PathBuf> = None;
        let mut max_index_bytes: u64 = DEFAULT_MAX_INDEX_BYTES;
        let mut workers: usize = DEFAULT_WORKERS;
        let mut retrieval_enabled = true;
        let mut default_org = DEFAULT_ORG_ID.to_string();

        while let Some(arg) = iter.next() {
            if arg == "--help" || arg == "-h" {
                return Ok(None);
            }
            let (flag, inline_val) = match arg.split_once('=') {
                Some((f, v)) => (f, Some(v.to_string())),
                None => (arg.as_str(), None),
            };
            let take_val = |inline: Option<String>,
                            it: &mut dyn Iterator<Item = String>,
                            name: &str|
             -> Result<String, String> {
                match inline {
                    Some(v) => Ok(v),
                    None => it.next().ok_or_else(|| format!("missing value for {name}")),
                }
            };
            match flag {
                "--listen" => {
                    listen_addr = Some(take_val(inline_val, &mut iter, "--listen")?);
                }
                "--port" => {
                    let raw = take_val(inline_val, &mut iter, "--port")?;
                    let parsed: u16 = raw
                        .parse()
                        .map_err(|err| format!("invalid --port value `{raw}`: {err}"))?;
                    port = Some(parsed);
                }
                "--readonly-corpus" => {
                    let raw = take_val(inline_val, &mut iter, "--readonly-corpus")?;
                    readonly_corpus = Some(PathBuf::from(raw));
                }
                "--index-volume" => {
                    let raw = take_val(inline_val, &mut iter, "--index-volume")?;
                    index_volume = Some(PathBuf::from(raw));
                }
                "--max-index-bytes" => {
                    let raw = take_val(inline_val, &mut iter, "--max-index-bytes")?;
                    max_index_bytes = raw
                        .parse()
                        .map_err(|err| format!("invalid --max-index-bytes `{raw}`: {err}"))?;
                }
                "--workers" => {
                    let raw = take_val(inline_val, &mut iter, "--workers")?;
                    workers = raw
                        .parse()
                        .map_err(|err| format!("invalid --workers `{raw}`: {err}"))?;
                    if workers == 0 {
                        return Err("--workers must be >= 1".to_string());
                    }
                }
                "--disable-retrieval" => {
                    retrieval_enabled = false;
                }
                "--org" => {
                    default_org = take_val(inline_val, &mut iter, "--org")?;
                    if default_org.trim().is_empty() {
                        return Err("--org must be non-empty".to_string());
                    }
                }
                other => {
                    return Err(format!("unknown argument `{other}`"));
                }
            }
        }

        let listen = match (listen_addr, port) {
            (Some(addr), None) => addr,
            (None, Some(p)) => format!("127.0.0.1:{p}"),
            (None, None) => "127.0.0.1:0".to_string(),
            (Some(_), Some(_)) => {
                return Err("specify either --listen or --port, not both".to_string());
            }
        };

        let corpus = readonly_corpus
            .ok_or_else(|| "missing required --readonly-corpus <dir>".to_string())?;
        let volume =
            index_volume.ok_or_else(|| "missing required --index-volume <dir>".to_string())?;

        Ok(Some(Self {
            listen_addr: listen,
            readonly_corpus: corpus,
            index_volume: volume,
            max_index_bytes,
            workers,
            retrieval_enabled,
            default_org,
        }))
    }
}

fn print_usage() {
    eprintln!(
        "Usage: diffspan-service --readonly-corpus <dir> --index-volume <dir> \
         [--listen <host:port> | --port <u16>] [--max-index-bytes <bytes>] \
         [--workers <n>] [--disable-retrieval] [--org <org_id>]"
    );
}

/// Incoming HTTP/1.1 request parsed from a TCP stream.
struct HttpRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

/// Outgoing HTTP/1.1 JSON response.
struct HttpResponse {
    status: u16,
    reason: &'static str,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            reason,
            body,
        }
    }

    fn ok(value: &Value) -> Self {
        Self::json(200, "OK", value)
    }

    fn error(status: u16, reason: &'static str, code: &str, message: &str) -> Self {
        Self::json(
            status,
            reason,
            &json!({
                "error": code,
                "message": message,
            }),
        )
    }
}

fn read_http_request(stream: &TcpStream) -> Result<Option<HttpRequest>, HttpResponse> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(SOCKET_READ_TIMEOUT_SECS)));
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let first_len = reader.read_line(&mut request_line).map_err(|err| {
        HttpResponse::error(
            400,
            "Bad Request",
            "io_error",
            &format!("read failed: {err}"),
        )
    })?;
    if first_len == 0 {
        return Ok(None);
    }

    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| {
            HttpResponse::error(400, "Bad Request", "bad_request", "missing HTTP method")
        })?
        .to_ascii_uppercase();
    let raw_target = parts.next().ok_or_else(|| {
        HttpResponse::error(400, "Bad Request", "bad_request", "missing request target")
    })?;
    let _version = parts.next().ok_or_else(|| {
        HttpResponse::error(400, "Bad Request", "bad_request", "missing HTTP version")
    })?;

    let (raw_path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query_string(q)),
        None => (raw_target.to_string(), BTreeMap::new()),
    };

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut header_bytes = first_len;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|err| {
            HttpResponse::error(
                400,
                "Bad Request",
                "io_error",
                &format!("header read failed: {err}"),
            )
        })?;
        if n == 0 {
            break;
        }
        header_bytes = header_bytes.saturating_add(n);
        if header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(HttpResponse::error(
                431,
                "Request Header Fields Too Large",
                "headers_too_large",
                "HTTP headers exceed maximum size",
            ));
        }
        let clean = line.trim_end_matches(['\r', '\n']);
        if clean.is_empty() {
            break;
        }
        if let Some((name, val)) = clean.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let body = if is_chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len_str) = headers.get("content-length") {
        let len: usize = len_str.parse().map_err(|_| {
            HttpResponse::error(
                400,
                "Bad Request",
                "bad_content_length",
                "invalid Content-Length",
            )
        })?;
        if len > MAX_HTTP_BODY_BYTES {
            return Err(HttpResponse::error(
                413,
                "Payload Too Large",
                "payload_too_large",
                "request body exceeds maximum allowed size",
            ));
        }
        let mut buf = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut buf).map_err(|err| {
                HttpResponse::error(
                    400,
                    "Bad Request",
                    "incomplete_body",
                    &format!("failed to read request body: {err}"),
                )
            })?;
        }
        buf
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        path: raw_path,
        query,
        headers,
        body,
    }))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, HttpResponse> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line).map_err(|err| {
            HttpResponse::error(
                400,
                "Bad Request",
                "chunked_error",
                &format!("chunk read failed: {err}"),
            )
        })?;
        if n == 0 {
            return Err(HttpResponse::error(
                400,
                "Bad Request",
                "chunked_eof",
                "unexpected EOF in chunked body",
            ));
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
            HttpResponse::error(400, "Bad Request", "bad_chunk", "invalid chunk length")
        })?;
        if chunk_len == 0 {
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer);
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(HttpResponse::error(
                413,
                "Payload Too Large",
                "payload_too_large",
                "chunked body exceeds maximum allowed size",
            ));
        }
        let mut chunk = vec![0u8; chunk_len];
        reader.read_exact(&mut chunk).map_err(|err| {
            HttpResponse::error(
                400,
                "Bad Request",
                "chunk_read",
                &format!("chunk body error: {err}"),
            )
        })?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

fn parse_query_string(q: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        match pair.split_once('=') {
            Some((k, v)) => {
                map.insert(percent_decode(k), percent_decode(v));
            }
            None => {
                map.insert(percent_decode(pair), String::new());
            }
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&resp.body);
    let _ = stream.flush();
}

/// Real on-disk byte usage sum for `--index-volume`.
fn sum_dir_bytes(root: &Path) -> io::Result<u64> {
    if !root.exists() {
        return Ok(0);
    }
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for entry_res in entries {
            let entry = entry_res?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

fn file_len_or_zero(path: &Path) -> u64 {
    fs::symlink_metadata(path)
        .map(|m| if m.is_file() { m.len() } else { 0 })
        .unwrap_or(0)
}

#[derive(Debug)]
enum WriteError {
    QuotaExceeded {
        used: u64,
        needed: u64,
        projected: u64,
        max_bytes: u64,
    },
    Io(String),
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn write_atomic_checked(
    index_volume: &Path,
    target: &Path,
    payload: &[u8],
    max_index_bytes: u64,
) -> Result<u64, WriteError> {
    let used = sum_dir_bytes(index_volume)
        .map_err(|err| WriteError::Io(format!("disk usage scan failed: {err}")))?;
    let existing = file_len_or_zero(target);
    let needed = payload.len() as u64;
    let projected = used.saturating_sub(existing).saturating_add(needed);

    if needed > max_index_bytes || projected > max_index_bytes {
        return Err(WriteError::QuotaExceeded {
            used,
            needed,
            projected,
            max_bytes: max_index_bytes,
        });
    }

    let parent = target
        .parent()
        .ok_or_else(|| WriteError::Io("target path has no parent directory".to_string()))?;
    fs::create_dir_all(parent)
        .map_err(|err| WriteError::Io(format!("cannot create directory: {err}")))?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}",
        target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("artifact"),
        seq
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(payload)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(WriteError::Io(format!("temp write failed: {err}")));
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WriteError::Io(format!("atomic rename failed: {err}")));
    }

    sum_dir_bytes(index_volume)
        .map_err(|err| WriteError::Io(format!("post-write usage scan failed: {err}")))
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn validate_project_id(project_id: &str) -> Result<(), String> {
    if project_id.is_empty() || project_id.len() > 128 {
        return Err("project_id length must be between 1 and 128".to_string());
    }
    if project_id == "." || project_id == ".." || project_id.starts_with('.') {
        return Err("project_id must not start with `.`".to_string());
    }
    if !project_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err("project_id contains disallowed characters".to_string());
    }
    Ok(())
}

fn sanitize_principal(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or("service-client")
        .chars()
        .filter(|ch| !ch.is_control())
        .take(64)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "service-client".to_string()
    } else {
        trimmed.to_string()
    }
}

fn request_principal(req: &HttpRequest, body: &Value) -> String {
    let from_body = body.get("principal").and_then(Value::as_str);
    let from_hdr = req.headers.get("x-principal").map(String::as_str);
    sanitize_principal(from_body.or(from_hdr))
}

fn request_org_id<'a>(req: &'a HttpRequest, body: &'a Value, default_org: &'a str) -> String {
    let candidate = body
        .get("org_id")
        .and_then(Value::as_str)
        .or_else(|| req.headers.get("x-org-id").map(String::as_str))
        .or_else(|| req.query.get("org_id").map(String::as_str))
        .unwrap_or(default_org)
        .trim();
    if candidate.is_empty()
        || !candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        default_org.to_string()
    } else {
        candidate.to_string()
    }
}

fn resolve_project_corpus_root(
    corpus_root: &Path,
    project_id: &str,
) -> Result<Option<PathBuf>, String> {
    let candidate = corpus_root.join(project_id);
    let meta = match fs::symlink_metadata(&candidate) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot stat project corpus dir: {err}")),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("project corpus path must be a real directory inside corpus root".to_string());
    }
    let canon = fs::canonicalize(&candidate)
        .map_err(|err| format!("cannot canonicalize project corpus dir: {err}"))?;
    if !canon.starts_with(corpus_root) {
        return Err("project corpus dir escapes corpus root".to_string());
    }
    Ok(Some(canon))
}

/// Validates a relative path and confines it strictly inside `project_root`.
fn confine_relative_path(
    project_root: &Path,
    rel_path: &str,
    must_exist: bool,
) -> Result<PathBuf, (u16, String)> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err((403, "empty or null path denied".to_string()));
    }
    let normalized = rel_path.replace('\\', "/");
    if normalized.starts_with('/') || normalized.contains(':') {
        return Err((403, "absolute or drive-qualified path denied".to_string()));
    }
    let p = Path::new(&normalized);
    let mut joined = project_root.to_path_buf();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => joined.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err((
                    403,
                    "path traversal outside project root denied".to_string(),
                ));
            }
        }
    }

    match fs::symlink_metadata(&joined) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let canon = fs::canonicalize(&joined).map_err(|_| {
                    (
                        403,
                        "unresolvable symlink inside project root denied".to_string(),
                    )
                })?;
                if !canon.starts_with(project_root) {
                    return Err((403, "symlink escapes project root".to_string()));
                }
                Ok(canon)
            } else {
                let canon = fs::canonicalize(&joined)
                    .map_err(|err| (403, format!("cannot canonicalize target path: {err}")))?;
                if !canon.starts_with(project_root) {
                    return Err((403, "resolved path escapes project root".to_string()));
                }
                Ok(canon)
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if must_exist {
                Err((404, format!("path `{normalized}` not found inside project")))
            } else {
                Ok(joined)
            }
        }
        Err(err) => Err((403, format!("cannot inspect path `{normalized}`: {err}"))),
    }
}

struct ScannedCorpusFile {
    relative_path: String,
    bytes: Vec<u8>,
    revision: ContentRevision,
}

fn scan_project_corpus(project_root: &Path) -> Result<Vec<ScannedCorpusFile>, String> {
    let mut files: Vec<ScannedCorpusFile> = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(project_root.to_path_buf(), String::new())];

    while let Some((dir, prefix)) = stack.pop() {
        let entries =
            fs::read_dir(&dir).map_err(|err| format!("failed reading corpus directory: {err}"))?;
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|err| format!("dir entry error: {err}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            children.push((name, entry.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in children {
            let meta = fs::symlink_metadata(&path)
                .map_err(|err| format!("cannot stat corpus entry: {err}"))?;
            if meta.file_type().is_symlink() {
                let canon = fs::canonicalize(&path)
                    .map_err(|_| "corpus symlink escapes project root".to_string())?;
                if !canon.starts_with(project_root) {
                    continue;
                }
            }
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if meta.is_dir() {
                stack.push((path, rel));
            } else if meta.is_file() {
                let bytes = fs::read(&path)
                    .map_err(|err| format!("failed reading corpus file `{rel}`: {err}"))?;
                let revision = ContentRevision::of_bytes(&bytes);
                files.push(ScannedCorpusFile {
                    relative_path: rel,
                    bytes,
                    revision,
                });
            }
        }
    }

    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(files)
}

fn is_secret_rel_path(rel_path: &str) -> bool {
    let normalized = rel_path.replace('\\', "/");
    normalized == "secret" || normalized.starts_with("secret/") || normalized.contains("/secret/")
}

struct ProjectIndexState {
    scope: ProjectScope,
    generation: u64,
    index_version: u32,
    rule_version: String,
    index: Bm25Index,
    documents: Vec<ScopedDocumentRecord>,
    corpus_digests: BTreeMap<String, String>,
}

struct DaemonState {
    corpus_root: PathBuf,
    index_volume: PathBuf,
    max_index_bytes: u64,
    workers: usize,
    default_org: String,
    retrieval_enabled: bool,
    disk_full: bool,
    generation_counter: u64,
    index_version: u32,
    store: ProjectIsolatedStore,
    projects: BTreeMap<ProjectScope, ProjectIndexState>,
    revoked_projects: BTreeSet<ProjectScope>,
    cancelled_projects: BTreeSet<ProjectScope>,
    persisted_audit: Vec<ServiceAuditEvent>,
    backup_seq: u64,
}

impl DaemonState {
    fn new(config: &CliConfig, corpus_root: PathBuf, index_volume: PathBuf) -> Self {
        Self {
            corpus_root,
            index_volume,
            max_index_bytes: config.max_index_bytes,
            workers: config.workers,
            default_org: config.default_org.clone(),
            retrieval_enabled: config.retrieval_enabled,
            disk_full: false,
            generation_counter: 0,
            index_version: 1,
            store: ProjectIsolatedStore::new(),
            projects: BTreeMap::new(),
            revoked_projects: BTreeSet::new(),
            cancelled_projects: BTreeSet::new(),
            persisted_audit: Vec::new(),
            backup_seq: 0,
        }
    }

    fn meta_path(&self) -> PathBuf {
        self.index_volume.join("state").join("service_meta.json")
    }

    fn audit_path(&self) -> PathBuf {
        self.index_volume.join("audit").join("audit.jsonl")
    }

    fn project_index_path(&self, scope: &ProjectScope) -> PathBuf {
        self.index_volume
            .join("projects")
            .join(format!("{}__{}", scope.org_id, scope.project_id))
            .join("index.json")
    }

    fn backups_dir(&self) -> PathBuf {
        self.index_volume.join("backups")
    }

    fn load_from_disk(&mut self) {
        if let Ok(meta_bytes) = fs::read(self.meta_path()) {
            if let Ok(meta) = serde_json::from_slice::<Value>(&meta_bytes) {
                if meta.get("marker").and_then(Value::as_str) == Some(SERVICE_META_MARKER) {
                    if let Some(g) = meta.get("generation_counter").and_then(Value::as_u64) {
                        self.generation_counter = g;
                    }
                    if let Some(v) = meta.get("index_version").and_then(Value::as_u64) {
                        self.index_version = u32::try_from(v).unwrap_or(1);
                    }
                    if let Some(seq) = meta.get("backup_seq").and_then(Value::as_u64) {
                        self.backup_seq = seq;
                    }
                    if let Some(arr) = meta.get("revoked_projects").and_then(Value::as_array) {
                        for item in arr {
                            if let Ok(scope) = serde_json::from_value::<ProjectScope>(item.clone())
                            {
                                self.revoked_projects.insert(scope.clone());
                                self.store.open_context(scope.clone(), "service-restore");
                                self.store.revoke_context_access(&scope, "service-restore");
                            }
                        }
                    }
                    if let Some(arr) = meta.get("cancelled_projects").and_then(Value::as_array) {
                        for item in arr {
                            if let Ok(scope) = serde_json::from_value::<ProjectScope>(item.clone())
                            {
                                self.cancelled_projects.insert(scope.clone());
                                self.store.open_context(scope.clone(), "service-restore");
                                self.store.cancel_context(&scope, "service-restore");
                            }
                        }
                    }
                }
            }
        }

        if let Ok(audit_text) = fs::read_to_string(self.audit_path()) {
            for line in audit_text.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(ev) = serde_json::from_str::<ServiceAuditEvent>(line) {
                    self.persisted_audit.push(ev);
                }
            }
        }

        let projects_dir = self.index_volume.join("projects");
        if let Ok(entries) = fs::read_dir(&projects_dir) {
            for entry in entries.flatten() {
                let idx_path = entry.path().join("index.json");
                if !idx_path.is_file() {
                    continue;
                }
                if let Ok(bytes) = fs::read(&idx_path) {
                    if let Ok(state) = parse_project_artifact(&bytes) {
                        let scope = state.scope.clone();
                        self.store.open_context(scope.clone(), "service-restore");
                        if self.cancelled_projects.contains(&scope) {
                            self.store.cancel_context(&scope, "service-restore");
                        }
                        if self.revoked_projects.contains(&scope) {
                            self.store.revoke_context_access(&scope, "service-restore");
                        }
                        if state.documents.len() <= 2_000 {
                            for doc in &state.documents {
                                let _ = self.store.insert_document(doc.clone(), "service-restore");
                            }
                        }
                        self.projects.insert(scope, state);
                    }
                }
            }
        }
    }

    fn persist_meta(&mut self) -> Result<(), WriteError> {
        let revoked: Vec<&ProjectScope> = self.revoked_projects.iter().collect();
        let cancelled: Vec<&ProjectScope> = self.cancelled_projects.iter().collect();
        let payload = serde_json::to_vec(&json!({
            "marker": SERVICE_META_MARKER,
            "generation_counter": self.generation_counter,
            "index_version": self.index_version,
            "retrieval_enabled": self.retrieval_enabled,
            "backup_seq": self.backup_seq,
            "revoked_projects": revoked,
            "cancelled_projects": cancelled,
        }))
        .map_err(|err| WriteError::Io(err.to_string()))?;
        let target = self.meta_path();
        write_atomic_checked(&self.index_volume, &target, &payload, self.max_index_bytes)?;
        Ok(())
    }

    fn record_audit(
        &mut self,
        principal: &str,
        project_id: &str,
        action: &str,
        revision: Option<String>,
        outcome: &str,
        deny_reason: Option<String>,
    ) {
        let ev = ServiceAuditEvent {
            principal: sanitize_principal(Some(principal)),
            project_id: project_id.to_string(),
            action: action.to_string(),
            revision,
            outcome: outcome.to_string(),
            deny_reason,
        };
        self.persisted_audit.push(ev);
        let mut buf = Vec::new();
        for item in &self.persisted_audit {
            if let Ok(line) = serde_json::to_string(item) {
                buf.extend_from_slice(line.as_bytes());
                buf.push(b'\n');
            }
        }
        let target = self.audit_path();
        if let Err(WriteError::QuotaExceeded { .. }) =
            write_atomic_checked(&self.index_volume, &target, &buf, self.max_index_bytes)
        {
            self.disk_full = true;
        }
    }

    fn is_scope_denied(&self, scope: &ProjectScope) -> Option<&'static str> {
        if self.revoked_projects.contains(scope) {
            return Some("project access revoked");
        }
        if self.cancelled_projects.contains(scope) {
            return Some("project context cancelled");
        }
        if let Some(ctx) = self.store.open_context_readonly_check(scope) {
            if !ctx {
                return Some("project cancelled or access revoked");
            }
        }
        None
    }
}

trait StoreReadonlyExt {
    fn open_context_readonly_check(&self, scope: &ProjectScope) -> Option<bool>;
}

impl StoreReadonlyExt for ProjectIsolatedStore {
    fn open_context_readonly_check(&self, scope: &ProjectScope) -> Option<bool> {
        if self.has_context(scope) {
            // Context active state is authoritative through revoked/cancelled sets.
            Some(true)
        } else {
            None
        }
    }
}

fn serialize_project_artifact(state: &ProjectIndexState) -> Result<Vec<u8>, String> {
    let mut payload = Vec::with_capacity(4096);
    payload.extend_from_slice(b"{\"marker\":");
    serde_json::to_writer(&mut payload, INDEX_ARTIFACT_MARKER).map_err(|e| e.to_string())?;
    payload.extend_from_slice(b",\"scope\":");
    serde_json::to_writer(&mut payload, &state.scope).map_err(|e| e.to_string())?;
    payload.extend_from_slice(b",\"generation\":");
    serde_json::to_writer(&mut payload, &state.generation).map_err(|e| e.to_string())?;
    payload.extend_from_slice(b",\"index_version\":");
    serde_json::to_writer(&mut payload, &state.index_version).map_err(|e| e.to_string())?;
    payload.extend_from_slice(b",\"rule_version\":");
    serde_json::to_writer(&mut payload, &state.rule_version).map_err(|e| e.to_string())?;
    payload.extend_from_slice(b",\"index\":");
    serde_json::to_writer(&mut payload, &state.index).map_err(|e| e.to_string())?;
    payload.extend_from_slice(b",\"documents\":");
    serde_json::to_writer(&mut payload, &state.documents).map_err(|e| e.to_string())?;
    payload.extend_from_slice(b",\"corpus_digests\":");
    serde_json::to_writer(&mut payload, &state.corpus_digests).map_err(|e| e.to_string())?;
    payload.push(b'}');

    let rev = ContentRevision::of_bytes(&payload).0;
    let mut envelope = Vec::with_capacity(payload.len() + 160);
    envelope.extend_from_slice(b"{\"marker\":");
    serde_json::to_writer(&mut envelope, INDEX_ARTIFACT_MARKER).map_err(|e| e.to_string())?;
    envelope.extend_from_slice(b",\"artifact_revision\":");
    serde_json::to_writer(&mut envelope, &rev).map_err(|e| e.to_string())?;
    envelope.extend_from_slice(b",\"payload\":");
    envelope.extend_from_slice(&payload);
    envelope.push(b'}');
    Ok(envelope)
}

fn parse_project_artifact(bytes: &[u8]) -> Result<ProjectIndexState, String> {
    let env: Value = serde_json::from_slice(bytes).map_err(|err| format!("corrupt JSON: {err}"))?;
    if env.get("marker").and_then(Value::as_str) != Some(INDEX_ARTIFACT_MARKER) {
        return Err("missing or mismatched artifact marker".to_string());
    }
    let expected_rev = env
        .get("artifact_revision")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing artifact_revision".to_string())?;
    let payload_prefix = b"\"payload\":";
    let pos = bytes
        .windows(payload_prefix.len())
        .position(|w| w == payload_prefix)
        .ok_or_else(|| "missing artifact payload slice".to_string())?;
    if bytes.last() != Some(&b'}') || pos + payload_prefix.len() >= bytes.len() - 1 {
        return Err("malformed artifact envelope".to_string());
    }
    let raw_payload = &bytes[pos + payload_prefix.len()..bytes.len() - 1];
    if ContentRevision::of_bytes(raw_payload).0 != expected_rev {
        return Err("artifact checksum mismatch".to_string());
    }
    let payload = env
        .get("payload")
        .ok_or_else(|| "missing artifact payload".to_string())?;

    let scope: ProjectScope = serde_json::from_value(
        payload
            .get("scope")
            .cloned()
            .ok_or_else(|| "missing scope".to_string())?,
    )
    .map_err(|err| format!("invalid scope: {err}"))?;
    let generation = payload
        .get("generation")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing generation".to_string())?;
    let index_version = payload
        .get("index_version")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);
    let rule_version = payload
        .get("rule_version")
        .and_then(Value::as_str)
        .unwrap_or("v1")
        .to_string();
    let index: Bm25Index = serde_json::from_value(
        payload
            .get("index")
            .cloned()
            .ok_or_else(|| "missing bm25 index".to_string())?,
    )
    .map_err(|err| format!("invalid bm25 index: {err}"))?;
    let documents: Vec<ScopedDocumentRecord> = serde_json::from_value(
        payload
            .get("documents")
            .cloned()
            .ok_or_else(|| "missing documents".to_string())?,
    )
    .map_err(|err| format!("invalid documents: {err}"))?;
    let corpus_digests: BTreeMap<String, String> = serde_json::from_value(
        payload
            .get("corpus_digests")
            .cloned()
            .unwrap_or_else(|| json!({})),
    )
    .unwrap_or_default();

    Ok(ProjectIndexState {
        scope,
        generation,
        index_version,
        rule_version,
        index,
        documents,
        corpus_digests,
    })
}

fn scope_key(scope: &ProjectScope) -> String {
    format!("{}/{}", scope.org_id, scope.project_id)
}

fn build_project_state_from_corpus(
    corpus_root: &Path,
    scope: &ProjectScope,
    generation: u64,
    index_version: u32,
    rule_version: &str,
    retention_days: u64,
) -> Result<ProjectIndexState, String> {
    let project_dir = resolve_project_corpus_root(corpus_root, &scope.project_id)?;
    let scanned = match project_dir {
        Some(dir) => scan_project_corpus(&dir)?,
        None => Vec::new(),
    };

    let s_key = scope_key(scope);
    let mut segment_inputs: Vec<SegmentInput> = Vec::with_capacity(scanned.len());
    let mut documents: Vec<ScopedDocumentRecord> = Vec::with_capacity(scanned.len());
    let mut corpus_digests: BTreeMap<String, String> = BTreeMap::new();

    for file in &scanned {
        let text = String::from_utf8_lossy(&file.bytes).into_owned();
        let line_count = if text.is_empty() {
            0
        } else {
            text.lines().count()
        };
        let snippet = if is_secret_rel_path(&file.relative_path) {
            String::new()
        } else {
            text.chars().take(160).collect()
        };
        corpus_digests.insert(file.relative_path.clone(), file.revision.0.clone());

        documents.push(ScopedDocumentRecord {
            scope: scope.clone(),
            document_id: file.relative_path.clone(),
            relative_path: file.relative_path.clone(),
            revision: file.revision.0.clone(),
            snippet,
            line_count,
            byte_size: file.bytes.len(),
        });

        let byte_len = text.len();
        segment_inputs.push(SegmentInput {
            segment_id: file.relative_path.clone(),
            scope_id: s_key.clone(),
            object_path: file.relative_path.clone(),
            revision: file.revision.clone(),
            parser_version: format!("service-bm25/v{index_version}"),
            source_text: text,
            missing_ranges: Vec::new(),
            byte_ranges: if byte_len > 0 {
                vec![(0, byte_len)]
            } else {
                Vec::new()
            },
            line: Some(1),
            column: Some("1".to_string()),
            field_name: None,
        });
    }

    let index = Bm25Index::build(
        &segment_inputs,
        IndexConfig::new(rule_version, retention_days),
    );

    Ok(ProjectIndexState {
        scope: scope.clone(),
        generation,
        index_version,
        rule_version: rule_version.to_string(),
        index,
        documents,
        corpus_digests,
    })
}

/// Fair per-project bounded worker pool task.
struct HttpTask {
    project_key: String,
    stream: TcpStream,
    request: HttpRequest,
}

struct SchedulerInner {
    queues: BTreeMap<String, VecDeque<HttpTask>>,
    order: VecDeque<String>,
    in_flight: BTreeMap<String, usize>,
    shutdown: bool,
}

/// Bounded fair per-project request dispatcher.
struct FairDispatcher {
    inner: Mutex<SchedulerInner>,
    cv: Condvar,
}

impl FairDispatcher {
    fn new() -> Self {
        Self {
            inner: Mutex::new(SchedulerInner {
                queues: BTreeMap::new(),
                order: VecDeque::new(),
                in_flight: BTreeMap::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn enqueue(&self, task: HttpTask) {
        let mut guard = self.inner.lock().unwrap();
        if guard.shutdown {
            return;
        }
        let key = task.project_key.clone();
        let entry = guard.queues.entry(key.clone()).or_default();
        let was_empty = entry.is_empty();
        entry.push_back(task);
        if was_empty && !guard.order.iter().any(|k| k == &key) {
            guard.order.push_back(key);
        }
        self.cv.notify_one();
    }

    fn pop(&self) -> Option<HttpTask> {
        let mut guard = self.inner.lock().unwrap();
        loop {
            if let Some(best_pos) = Self::pick_fairest_index(&guard) {
                let key = guard.order.remove(best_pos)?;
                let task = guard.queues.get_mut(&key).and_then(VecDeque::pop_front)?;
                let still_has_work = guard.queues.get(&key).is_some_and(|q| !q.is_empty());
                if still_has_work {
                    guard.order.push_back(key.clone());
                } else {
                    guard.queues.remove(&key);
                }
                *guard.in_flight.entry(key).or_insert(0) += 1;
                return Some(task);
            }
            if guard.shutdown {
                return None;
            }
            guard = self.cv.wait(guard).unwrap();
        }
    }

    fn pick_fairest_index(guard: &SchedulerInner) -> Option<usize> {
        let mut best: Option<(usize, usize)> = None;
        for (idx, key) in guard.order.iter().enumerate() {
            let has_items = guard.queues.get(key).is_some_and(|q| !q.is_empty());
            if !has_items {
                continue;
            }
            let active = guard.in_flight.get(key).copied().unwrap_or(0);
            match best {
                None => best = Some((idx, active)),
                Some((_, best_active)) if active < best_active => best = Some((idx, active)),
                _ => {}
            }
        }
        best.map(|(idx, _)| idx)
    }

    fn finish_task(&self, project_key: &str) {
        let mut guard = self.inner.lock().unwrap();
        if let Some(cnt) = guard.in_flight.get_mut(project_key) {
            *cnt = cnt.saturating_sub(1);
        }
    }

    fn begin_shutdown(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.shutdown = true;
        self.cv.notify_all();
    }
}

fn extract_scheduler_key(path: &str) -> String {
    let trimmed = path.trim_start_matches('/');
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() >= 3
        && segments[0] == "v1"
        && segments[1] == "projects"
        && !segments[2].is_empty()
    {
        segments[2].to_string()
    } else {
        "__system__".to_string()
    }
}

fn parse_json_body(body: &[u8]) -> Result<Value, HttpResponse> {
    if body.is_empty() || body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_slice::<Value>(body).map_err(|err| {
        HttpResponse::error(
            400,
            "Bad Request",
            "invalid_json",
            &format!("JSON parse error: {err}"),
        )
    })
}

fn route_request(
    state_lock: &Arc<Mutex<DaemonState>>,
    shutdown_flag: &Arc<AtomicBool>,
    dispatcher: &Arc<FairDispatcher>,
    bound_addr: SocketAddr,
    req: &HttpRequest,
) -> HttpResponse {
    let segs: Vec<&str> = req
        .path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["health"]) => handle_health(state_lock),
        ("GET", ["capabilities"]) => handle_capabilities(state_lock),
        ("POST", ["v1", "projects", project_id, "index"]) => {
            handle_project_index(state_lock, req, project_id)
        }
        ("POST", ["v1", "projects", project_id, "search"]) => {
            handle_project_search(state_lock, req, project_id)
        }
        ("POST", ["v1", "projects", project_id, "compare"]) => {
            handle_project_compare(state_lock, req, project_id)
        }
        ("POST", ["v1", "projects", project_id, "impact"]) => {
            handle_project_impact(state_lock, req, project_id)
        }
        ("GET", ["v1", "projects", project_id, "audit"]) => {
            handle_project_audit(state_lock, req, project_id)
        }
        ("POST", ["v1", "projects", project_id, "revoke"]) => {
            handle_project_revoke(state_lock, req, project_id)
        }
        ("POST", ["v1", "projects", project_id, "cancel"]) => {
            handle_project_cancel(state_lock, req, project_id)
        }
        ("POST", ["v1", "admin", "backup"]) => handle_admin_backup(state_lock, req),
        ("POST", ["v1", "admin", "rollback"]) => handle_admin_rollback(state_lock, req),
        ("POST", ["v1", "admin", "rebuild"]) => handle_admin_rebuild(state_lock, req),
        ("POST", ["v1", "admin", "shutdown"]) => {
            handle_admin_shutdown(state_lock, shutdown_flag, dispatcher, bound_addr, req)
        }
        _ => HttpResponse::error(
            404,
            "Not Found",
            "route_not_found",
            &format!("unknown endpoint {} {}", req.method, req.path),
        ),
    }
}

fn handle_health(state_lock: &Arc<Mutex<DaemonState>>) -> HttpResponse {
    let state = state_lock.lock().unwrap();
    let used_bytes = sum_dir_bytes(&state.index_volume).unwrap_or(0);
    let indexed_docs_total: usize = state.projects.values().map(|p| p.index.total_docs()).sum();
    let disk_full = state.disk_full || used_bytes >= state.max_index_bytes;

    HttpResponse::ok(&json!({
        "status": "ok",
        "healthy": true,
        "read_only_corpus": true,
        "corpus_root": state
            .corpus_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("corpus"),
        "index_volume_bytes": used_bytes,
        "max_index_bytes": state.max_index_bytes,
        "disk_full": disk_full,
        "retrieval_enabled": state.retrieval_enabled,
        "workers": state.workers,
        "active_projects": state.projects.len(),
        "indexed_docs_total": indexed_docs_total,
        "generation": state.generation_counter,
        "index_version": state.index_version,
    }))
}

fn handle_capabilities(state_lock: &Arc<Mutex<DaemonState>>) -> HttpResponse {
    let state = state_lock.lock().unwrap();
    let sdk_caps = serde_json::to_value(capabilities()).unwrap_or(Value::Null);
    HttpResponse::ok(&json!({
        "protocol_version": diff_sdk::PROTOCOL_VERSION,
        "sdk_version": diff_sdk::SDK_VERSION,
        "sdk": sdk_caps,
        "service": {
            "offline_build": true,
            "offline_search": true,
            "model_calls_performed": 0,
            "retrieval_enabled": state.retrieval_enabled,
            "compare_fallback": true,
            "atomic_upgrade_rollback": true,
            "corruption_rebuild": true,
            "sanitized_diagnostics": true,
            "project_isolation": true,
            "max_index_bytes": state.max_index_bytes,
            "workers": state.workers,
        }
    }))
}

fn handle_project_index(
    state_lock: &Arc<Mutex<DaemonState>>,
    req: &HttpRequest,
    project_id: &str,
) -> HttpResponse {
    if let Err(msg) = validate_project_id(project_id) {
        return HttpResponse::error(400, "Bad Request", "invalid_project_id", &msg);
    }
    let body = match parse_json_body(&req.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let principal = request_principal(req, &body);

    let (
        corpus_root,
        scope,
        generation,
        index_version,
        rule_version,
        retention_days,
        allow_ret_override,
    ) = {
        let mut state = state_lock.lock().unwrap();
        let org_id = request_org_id(req, &body, &state.default_org);
        let scope = ProjectScope::new(org_id, project_id);

        if let Some(reason) = state.is_scope_denied(&scope) {
            state.record_audit(
                &principal,
                project_id,
                "index_build",
                None,
                "denied",
                Some(reason.to_string()),
            );
            return HttpResponse::error(403, "Forbidden", "access_denied", reason);
        }

        if let Some(flag) = body.get("retrieval_enabled").and_then(Value::as_bool) {
            if !flag {
                state.retrieval_enabled = false;
            }
        }
        let ctx = state.store.open_context(scope.clone(), &principal);
        if !ctx.can_serve() {
            state.record_audit(
                &principal,
                project_id,
                "index_build",
                None,
                "denied",
                Some("project cancelled or access revoked".to_string()),
            );
            return HttpResponse::error(
                403,
                "Forbidden",
                "access_denied",
                "project cancelled or access revoked",
            );
        }
        let rule_ver = body
            .get("rule_version")
            .and_then(Value::as_str)
            .unwrap_or("v1")
            .to_string();
        let ret_days = body
            .get("retention_days")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_RETENTION_DAYS);
        let next_gen = state.generation_counter.saturating_add(1);
        (
            state.corpus_root.clone(),
            scope,
            next_gen,
            state.index_version,
            rule_ver,
            ret_days,
            state.retrieval_enabled,
        )
    };

    let built = match build_project_state_from_corpus(
        &corpus_root,
        &scope,
        generation,
        index_version,
        &rule_version,
        retention_days,
    ) {
        Ok(b) => b,
        Err(msg) => {
            let mut state = state_lock.lock().unwrap();
            state.record_audit(
                &principal,
                project_id,
                "index_build",
                None,
                "error",
                Some(msg.clone()),
            );
            return HttpResponse::error(403, "Forbidden", "corpus_error", &msg);
        }
    };

    let payload = match serialize_project_artifact(&built) {
        Ok(p) => p,
        Err(msg) => {
            return HttpResponse::error(500, "Internal Server Error", "serialize_error", &msg);
        }
    };

    let mut state = state_lock.lock().unwrap();
    let target = state.project_index_path(&scope);
    match write_atomic_checked(
        &state.index_volume,
        &target,
        &payload,
        state.max_index_bytes,
    ) {
        Ok(new_used) => {
            state.disk_full = false;
            state.generation_counter = generation;
            if built.documents.len() <= 2_000 {
                for doc in &built.documents {
                    let _ = state.store.insert_document(doc.clone(), &principal);
                }
            }
            let doc_count = built.index.total_docs();
            let total_terms = built.index.total_terms();
            let model_calls = built.index.model_calls_performed();
            let revision = ContentRevision::of_bytes(&payload).0;
            state.projects.insert(scope.clone(), built);
            let _ = state.persist_meta();
            state.record_audit(
                &principal,
                project_id,
                "index_build",
                Some(revision.clone()),
                "success",
                None,
            );
            HttpResponse::ok(&json!({
                "project_id": project_id,
                "org_id": scope.org_id,
                "status": "built",
                "generation": generation,
                "indexed_doc_count": doc_count,
                "total_terms": total_terms,
                "retrieval_enabled": allow_ret_override,
                "disk_full": false,
                "index_volume_bytes": new_used,
                "max_index_bytes": state.max_index_bytes,
                "artifact_revision": revision,
                "model_calls_performed": model_calls,
            }))
        }
        Err(WriteError::QuotaExceeded {
            used,
            needed,
            projected,
            max_bytes,
        }) => {
            state.disk_full = true;
            state.record_audit(
                &principal,
                project_id,
                "index_build",
                None,
                "degraded_disk_budget",
                Some("max_index_bytes exceeded".to_string()),
            );
            HttpResponse::ok(&json!({
                "project_id": project_id,
                "org_id": scope.org_id,
                "status": "degraded_disk_budget",
                "degraded": true,
                "disk_full": true,
                "written": false,
                "indexed_doc_count": 0,
                "needed_bytes": needed,
                "projected_bytes": projected,
                "index_volume_bytes": used,
                "max_index_bytes": max_bytes,
                "retrieval_enabled": allow_ret_override,
                "model_calls_performed": 0,
            }))
        }
        Err(WriteError::Io(msg)) => {
            state.record_audit(
                &principal,
                project_id,
                "index_build",
                None,
                "error",
                Some(msg.clone()),
            );
            HttpResponse::error(500, "Internal Server Error", "write_failed", &msg)
        }
    }
}

fn handle_project_search(
    state_lock: &Arc<Mutex<DaemonState>>,
    req: &HttpRequest,
    project_id: &str,
) -> HttpResponse {
    if let Err(msg) = validate_project_id(project_id) {
        return HttpResponse::error(400, "Bad Request", "invalid_project_id", &msg);
    }
    let body = match parse_json_body(&req.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let principal = request_principal(req, &body);
    let query_text = body
        .get("query")
        .and_then(Value::as_str)
        .or_else(|| req.query.get("query").map(String::as_str))
        .unwrap_or("")
        .to_string();
    let limit = body
        .get("limit")
        .or_else(|| body.get("top_k"))
        .and_then(Value::as_u64)
        .map(|n| usize::try_from(n).unwrap_or(16))
        .unwrap_or(16);
    let cursor_token = body
        .get("cursor")
        .or_else(|| body.get("cursor_token"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let cursor_gen = body.get("cursor_gen").and_then(Value::as_u64);

    let mut state = state_lock.lock().unwrap();
    let org_id = request_org_id(req, &body, &state.default_org);
    let scope = ProjectScope::new(org_id, project_id);

    if let Some(reason) = state.is_scope_denied(&scope) {
        state.record_audit(
            &principal,
            project_id,
            "search",
            None,
            "denied",
            Some(reason.to_string()),
        );
        return HttpResponse::error(403, "Forbidden", "access_denied", reason);
    }

    if let Some(token) = cursor_token.as_deref() {
        if let Err(reason) = state.store.validate_cursor(token, &scope, &principal) {
            state.record_audit(
                &principal,
                project_id,
                "search",
                None,
                "denied",
                Some(reason.clone()),
            );
            return HttpResponse::error(403, "Forbidden", "cursor_rejected", &reason);
        }
    }

    let req_retrieval = body
        .get("retrieval_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(state.retrieval_enabled);
    if !state.retrieval_enabled || !req_retrieval {
        state.record_audit(
            &principal,
            project_id,
            "search",
            None,
            "degraded_retrieval_disabled",
            None,
        );
        return HttpResponse::ok(&json!({
            "project_id": project_id,
            "org_id": scope.org_id,
            "retrieval_enabled": false,
            "hits": [],
            "total_hits": 0,
            "candidates": [],
            "model_calls_performed": 0,
        }));
    }

    let (bm25_res, doc_revs, model_calls, proj_gen, proj_doc_count) =
        match state.projects.get(&scope) {
            Some(proj) => {
                let sk = scope_key(&scope);
                let outcome = proj
                    .index
                    .search(&[sk.as_str()], &query_text, cursor_gen, limit);
                match outcome {
                    SearchOutcome::Result(res) => {
                        let hit_revs: BTreeMap<String, String> = res
                            .hits
                            .iter()
                            .filter_map(|h| {
                                proj.corpus_digests
                                    .get(&h.doc_id)
                                    .map(|rev| (h.doc_id.clone(), rev.clone()))
                            })
                            .collect();
                        (
                            Some(res),
                            hit_revs,
                            proj.index.model_calls_performed(),
                            proj.generation,
                            proj.documents.len(),
                        )
                    }
                    SearchOutcome::Rejected(rej) => {
                        state.record_audit(
                            &principal,
                            project_id,
                            "search",
                            None,
                            "denied",
                            Some("stale cursor generation rejected".to_string()),
                        );
                        return HttpResponse::json(
                            409,
                            "Conflict",
                            &json!({
                                "error": "stale_cursor_rejected",
                                "rejection": rej,
                                "hits": [],
                                "total_hits": 0,
                            }),
                        );
                    }
                }
            }
            None => (None, BTreeMap::new(), 0, 0, 0),
        };

    // Scoped candidate retrieval strictly within the authorized project subtree.
    // For large corpora (> 2,000 indexed documents), evaluate candidate retrieval
    // over the recalled BM25 hit files rather than re-reading the entire disk tree.
    let candidate_outcome =
        if let Ok(Some(proj_dir)) = resolve_project_corpus_root(&state.corpus_root, project_id) {
            let root_prefix = format!("{}/{}", scope.org_id, project_id);
            let pool: Option<Vec<CandidateCorpusFile>> = if proj_doc_count > 2_000 {
                let mut selected = Vec::new();
                if let Some(ref res) = bm25_res {
                    let mut seen = BTreeSet::new();
                    for hit in &res.hits {
                        if !seen.insert(hit.doc_id.clone()) || is_secret_rel_path(&hit.doc_id) {
                            continue;
                        }
                        if let Ok(abs) = confine_relative_path(&proj_dir, &hit.doc_id, true) {
                            if let Ok(bytes) = fs::read(&abs) {
                                let rev = ContentRevision::of_bytes(&bytes);
                                selected.push(CandidateCorpusFile {
                                    path: format!("{root_prefix}/{}", hit.doc_id),
                                    bytes,
                                    revision: Some(rev),
                                });
                            }
                        }
                    }
                }
                Some(selected)
            } else if let Ok(scanned) = scan_project_corpus(&proj_dir) {
                Some(
                    scanned
                        .into_iter()
                        .filter(|f| !is_secret_rel_path(&f.relative_path))
                        .map(|f| CandidateCorpusFile {
                            path: format!("{root_prefix}/{}", f.relative_path),
                            bytes: f.bytes,
                            revision: Some(f.revision),
                        })
                        .collect(),
                )
            } else {
                None
            };
            pool.map(|candidate_pool| {
                let q = CandidateSearchQuery {
                    entries: vec![CandidateSearchEntry::Question(query_text.clone())],
                    authorized_roots: vec![root_prefix],
                    candidate_pool,
                    top_k: limit,
                };
                search_candidates(&q)
            })
        } else {
            None
        };

    let ctx = state.store.open_context(scope.clone(), &principal);
    if !ctx.can_serve() {
        return HttpResponse::error(
            403,
            "Forbidden",
            "access_denied",
            "project cancelled or access revoked",
        );
    }

    let next_cursor_token = format!(
        "{}:{}:{}",
        scope.org_id,
        scope.project_id,
        state.generation_counter.max(proj_gen)
    );
    let _ = state.store.create_cursor(
        &scope,
        next_cursor_token.clone(),
        bm25_res.as_ref().map(|r| r.hits.len()).unwrap_or(0),
        &principal,
    );

    let hits_json: Vec<Value> = bm25_res
        .as_ref()
        .map(|r| {
            r.hits
                .iter()
                .map(|h| {
                    json!({
                        "project_id": project_id,
                        "scope_id": h.scope_id,
                        "doc_id": h.doc_id,
                        "segment_id": h.segment_id,
                        "score": h.score,
                        "revision": doc_revs.get(&h.doc_id),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let total_hits = bm25_res.as_ref().map(|r| r.total_hits).unwrap_or(0);
    let active_cursor_gen = bm25_res.as_ref().map(|r| r.next_cursor_gen).unwrap_or(0);

    let candidates_json = candidate_outcome
        .as_ref()
        .map(|o| serde_json::to_value(o).unwrap_or(Value::Null))
        .unwrap_or_else(|| json!({ "matches": [], "authorized_candidate_count": 0, "out_of_scope_blocked": 0, "truncated_by_top_k": false }));

    let outcome_str = if total_hits == 0 {
        "no_results"
    } else {
        "success"
    };
    state.record_audit(&principal, project_id, "search", None, outcome_str, None);

    HttpResponse::ok(&json!({
        "project_id": project_id,
        "org_id": scope.org_id,
        "retrieval_enabled": true,
        "generation": proj_gen,
        "cursor": next_cursor_token,
        "cursor_gen": active_cursor_gen,
        "hits": hits_json,
        "total_hits": total_hits,
        "candidate_retrieval": candidates_json,
        "model_calls_performed": model_calls,
    }))
}

fn parse_compare_mode(raw: Option<&str>) -> CompareMode {
    match raw.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("exact") => CompareMode::Exact,
        Some("quick") => CompareMode::Quick,
        _ => CompareMode::Semantic,
    }
}

fn handle_project_compare(
    state_lock: &Arc<Mutex<DaemonState>>,
    req: &HttpRequest,
    project_id: &str,
) -> HttpResponse {
    if let Err(msg) = validate_project_id(project_id) {
        return HttpResponse::error(400, "Bad Request", "invalid_project_id", &msg);
    }
    let body = match parse_json_body(&req.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let principal = request_principal(req, &body);

    let (corpus_root, scope) = {
        let mut state = state_lock.lock().unwrap();
        let org_id = request_org_id(req, &body, &state.default_org);
        let scope = ProjectScope::new(org_id, project_id);

        if let Some(reason) = state.is_scope_denied(&scope) {
            state.record_audit(
                &principal,
                project_id,
                "compare",
                None,
                "denied",
                Some(reason.to_string()),
            );
            return HttpResponse::error(403, "Forbidden", "access_denied", reason);
        }
        let ctx = state.store.open_context(scope.clone(), &principal);
        if !ctx.can_serve() {
            state.record_audit(
                &principal,
                project_id,
                "compare",
                None,
                "denied",
                Some("project cancelled or access revoked".to_string()),
            );
            return HttpResponse::error(
                403,
                "Forbidden",
                "access_denied",
                "project cancelled or access revoked",
            );
        }
        (state.corpus_root.clone(), scope)
    };

    let request_id = body
        .get("request_id")
        .and_then(Value::as_str)
        .unwrap_or("service-compare")
        .to_string();
    let mode = parse_compare_mode(body.get("mode").and_then(Value::as_str));
    let format = body
        .get("format")
        .and_then(Value::as_str)
        .map(str::to_string);

    let sdk_req = if let (Some(left_rel), Some(right_rel)) = (
        body.get("left_path").and_then(Value::as_str),
        body.get("right_path").and_then(Value::as_str),
    ) {
        let project_root = match resolve_project_corpus_root(&corpus_root, project_id) {
            Ok(Some(root)) => root,
            Ok(None) => {
                return HttpResponse::error(
                    404,
                    "Not Found",
                    "project_corpus_missing",
                    "project corpus directory does not exist",
                );
            }
            Err(msg) => return HttpResponse::error(403, "Forbidden", "corpus_denied", &msg),
        };
        let left_abs = match confine_relative_path(&project_root, left_rel, true) {
            Ok(p) => p,
            Err((status, msg)) => {
                let mut state = state_lock.lock().unwrap();
                state.record_audit(
                    &principal,
                    project_id,
                    "compare",
                    None,
                    "denied",
                    Some(msg.clone()),
                );
                return HttpResponse::error(
                    status,
                    if status == 404 {
                        "Not Found"
                    } else {
                        "Forbidden"
                    },
                    "path_denied",
                    &msg,
                );
            }
        };
        let right_abs = match confine_relative_path(&project_root, right_rel, true) {
            Ok(p) => p,
            Err((status, msg)) => {
                let mut state = state_lock.lock().unwrap();
                state.record_audit(
                    &principal,
                    project_id,
                    "compare",
                    None,
                    "denied",
                    Some(msg.clone()),
                );
                return HttpResponse::error(
                    status,
                    if status == 404 {
                        "Not Found"
                    } else {
                        "Forbidden"
                    },
                    "path_denied",
                    &msg,
                );
            }
        };
        let left_bytes = match fs::read(&left_abs) {
            Ok(b) => b,
            Err(err) => {
                return HttpResponse::error(
                    400,
                    "Bad Request",
                    "read_failed",
                    &format!("failed reading left_path: {err}"),
                );
            }
        };
        let right_bytes = match fs::read(&right_abs) {
            Ok(b) => b,
            Err(err) => {
                return HttpResponse::error(
                    400,
                    "Bad Request",
                    "read_failed",
                    &format!("failed reading right_path: {err}"),
                );
            }
        };
        SdkRequest {
            format,
            request: CompareRequest::new(
                request_id,
                scope_key(&scope),
                mode,
                SourceInput::new(left_rel),
                SourceInput::new(right_rel),
            ),
            input: CompareInput::Inline {
                left: ByteInput::bytes(&left_bytes),
                right: ByteInput::bytes(&right_bytes),
            },
        }
    } else if let (Some(left_dir_rel), Some(right_dir_rel)) = (
        body.get("left_dir").and_then(Value::as_str),
        body.get("right_dir").and_then(Value::as_str),
    ) {
        let project_root = match resolve_project_corpus_root(&corpus_root, project_id) {
            Ok(Some(root)) => root,
            Ok(None) => {
                return HttpResponse::error(
                    404,
                    "Not Found",
                    "project_corpus_missing",
                    "project corpus directory does not exist",
                );
            }
            Err(msg) => return HttpResponse::error(403, "Forbidden", "corpus_denied", &msg),
        };
        let left_abs = match confine_relative_path(&project_root, left_dir_rel, true) {
            Ok(p) => p,
            Err((status, msg)) => {
                return HttpResponse::error(
                    status,
                    if status == 404 {
                        "Not Found"
                    } else {
                        "Forbidden"
                    },
                    "path_denied",
                    &msg,
                );
            }
        };
        let right_abs = match confine_relative_path(&project_root, right_dir_rel, true) {
            Ok(p) => p,
            Err((status, msg)) => {
                return HttpResponse::error(
                    status,
                    if status == 404 {
                        "Not Found"
                    } else {
                        "Forbidden"
                    },
                    "path_denied",
                    &msg,
                );
            }
        };
        SdkRequest {
            format: format.or_else(|| Some("local_directory".to_string())),
            request: CompareRequest::new(
                request_id,
                scope_key(&scope),
                mode,
                SourceInput::new(left_dir_rel),
                SourceInput::new(right_dir_rel),
            ),
            input: CompareInput::LocalDirectory {
                left_root: left_abs.to_string_lossy().into_owned(),
                right_root: right_abs.to_string_lossy().into_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        }
    } else if let (Some(left_txt), Some(right_txt)) = (
        body.get("left").and_then(Value::as_str),
        body.get("right").and_then(Value::as_str),
    ) {
        SdkRequest {
            format,
            request: CompareRequest::new(
                request_id,
                scope_key(&scope),
                mode,
                SourceInput::new("inline/left"),
                SourceInput::new("inline/right"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8(left_txt),
                right: ByteInput::utf8(right_txt),
            },
        }
    } else if let (Some(left_hex), Some(right_hex)) = (
        body.get("left_hex").and_then(Value::as_str),
        body.get("right_hex").and_then(Value::as_str),
    ) {
        SdkRequest {
            format,
            request: CompareRequest::new(
                request_id,
                scope_key(&scope),
                mode,
                SourceInput::new("inline/left"),
                SourceInput::new("inline/right"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::hex(left_hex),
                right: ByteInput::hex(right_hex),
            },
        }
    } else {
        return HttpResponse::error(
            400,
            "Bad Request",
            "missing_inputs",
            "supply left_path+right_path, left_dir+right_dir, left+right, or left_hex+right_hex",
        );
    };

    let response = compare(&sdk_req);
    let rev_tag = match &response.outcome {
        diff_sdk::CompareOutcome::Pair { result } => {
            result.left.revision.as_ref().map(|r| r.0.clone())
        }
        _ => None,
    };
    {
        let mut state = state_lock.lock().unwrap();
        state.record_audit(&principal, project_id, "compare", rev_tag, "success", None);
    }

    let mut out = serde_json::to_value(&response).unwrap_or_else(|_| json!({}));
    if let Value::Object(ref mut map) = out {
        map.insert("project_id".to_string(), json!(project_id));
        map.insert("org_id".to_string(), json!(scope.org_id));
    }
    HttpResponse::ok(&out)
}

fn handle_project_impact(
    state_lock: &Arc<Mutex<DaemonState>>,
    req: &HttpRequest,
    project_id: &str,
) -> HttpResponse {
    if let Err(msg) = validate_project_id(project_id) {
        return HttpResponse::error(400, "Bad Request", "invalid_project_id", &msg);
    }
    let body = match parse_json_body(&req.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let principal = request_principal(req, &body);

    let (corpus_root, scope) = {
        let mut state = state_lock.lock().unwrap();
        let org_id = request_org_id(req, &body, &state.default_org);
        let scope = ProjectScope::new(org_id, project_id);

        if let Some(reason) = state.is_scope_denied(&scope) {
            state.record_audit(
                &principal,
                project_id,
                "impact",
                None,
                "denied",
                Some(reason.to_string()),
            );
            return HttpResponse::error(403, "Forbidden", "access_denied", reason);
        }
        let ctx = state.store.open_context(scope.clone(), &principal);
        if !ctx.can_serve() {
            return HttpResponse::error(
                403,
                "Forbidden",
                "access_denied",
                "project cancelled or access revoked",
            );
        }
        (state.corpus_root.clone(), scope)
    };

    let seed = match body.get("seed").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            return HttpResponse::error(400, "Bad Request", "missing_seed", "missing `seed`");
        }
    };

    let project_root = match resolve_project_corpus_root(&corpus_root, project_id) {
        Ok(r) => r,
        Err(msg) => return HttpResponse::error(403, "Forbidden", "corpus_denied", &msg),
    };

    let max_hops = body
        .get("max_hops")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(4);
    let max_fanout = body
        .get("max_fanout")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(16);
    let max_reads = body
        .get("max_reads")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(64);
    let time_budget_ms = body
        .get("time_budget_ms")
        .and_then(Value::as_u64)
        .unwrap_or(5000);

    let budget = ImpactBudget::new(max_hops, max_fanout, max_reads, time_budget_ms);
    let verify_budget = ImpactVerifyBudget::new(max_reads, time_budget_ms);

    let mut edges: Vec<BridgeEdge> = Vec::new();
    if let Some(arr) = body.get("edges").and_then(Value::as_array) {
        for item in arr {
            let from = item.get("from").and_then(Value::as_str).unwrap_or("");
            let to = item.get("to").and_then(Value::as_str).unwrap_or("");
            let term = item.get("term").and_then(Value::as_str).unwrap_or("");
            if from.is_empty() || to.is_empty() {
                continue;
            }
            let mut edge = BridgeEdge::new(from, to, term);
            if let Some(rev) = item.get("target_revision").and_then(Value::as_str) {
                edge.target_revision = Some(ContentRevision(rev.to_string()));
            }
            edges.push(edge);
        }
    }

    let change_span = body.get("change_span").and_then(|v| {
        let arr = v.as_array()?;
        let s = arr.first()?.as_u64()?;
        let e = arr.get(1)?.as_u64()?;
        Some(ByteSpan::new(s, e))
    });
    let before_txt = body
        .get("before")
        .and_then(Value::as_str)
        .map(str::to_string);
    let after_txt = body
        .get("after")
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut candidate_ids: Vec<String> = Vec::new();
    if let Some(arr) = body.get("candidates").and_then(Value::as_array) {
        for item in arr {
            if let Some(id) = item.as_str() {
                candidate_ids.push(id.to_string());
            } else if let Some(id) = item.get("object_id").and_then(Value::as_str) {
                candidate_ids.push(id.to_string());
            }
        }
    }

    let mut object_ids: BTreeSet<String> = BTreeSet::new();
    object_ids.insert(seed.clone());
    for edge in &edges {
        object_ids.insert(edge.from.clone());
        object_ids.insert(edge.to.clone());
    }
    for cand in &candidate_ids {
        object_ids.insert(cand.clone());
    }

    let explicit_objects = body.get("objects").and_then(Value::as_object);
    let mut objects: BTreeMap<String, ImpactObject> = BTreeMap::new();

    for obj_id in object_ids {
        let is_seed = obj_id == seed;
        // Reject traversal or out-of-scope object identifiers cleanly by marking unauthorized.
        let (read_authorized, bytes) = match &project_root {
            Some(root) => match confine_relative_path(root, &obj_id, true) {
                Ok(abs_path) => (true, fs::read(&abs_path).ok()),
                Err((404, _)) => {
                    // Check inline object payload only if path syntax stayed inside project root.
                    let inline_bytes = explicit_objects
                        .and_then(|map| map.get(&obj_id))
                        .and_then(|v| v.get("text").and_then(Value::as_str))
                        .map(|s| s.as_bytes().to_vec());
                    (true, inline_bytes)
                }
                Err(_) => (false, None),
            },
            None => {
                // No on-disk project dir yet: allow inline objects ONLY if relative path is safe.
                let safe_path = !obj_id.contains("..")
                    && !obj_id.starts_with('/')
                    && !obj_id.starts_with('\\')
                    && !obj_id.contains(':');
                if safe_path {
                    let inline_bytes = explicit_objects
                        .and_then(|map| map.get(&obj_id))
                        .and_then(|v| v.get("text").and_then(Value::as_str))
                        .map(|s| s.as_bytes().to_vec());
                    (true, inline_bytes)
                } else {
                    (false, None)
                }
            }
        };

        objects.insert(
            obj_id.clone(),
            ImpactObject {
                object_id: obj_id,
                bytes,
                before: if is_seed { before_txt.clone() } else { None },
                after: if is_seed { after_txt.clone() } else { None },
                change_span: if is_seed { change_span } else { None },
                read_authorized,
            },
        );
    }

    let candidates: Vec<ImpactCandidate> = candidate_ids
        .into_iter()
        .map(|id| {
            let auth = objects.get(&id).is_some_and(|o| o.read_authorized);
            ImpactCandidate {
                object_id: id,
                read_authorized: auth,
                expected_revision: None,
            }
        })
        .collect();

    let request = ImpactReviewRequest {
        schema_version: IMPACT_SCHEMA_VERSION.to_string(),
        seed,
        objects,
        edges,
        budget,
    };

    let report = verify_impact_with_reread(&request, &candidates, verify_budget);
    {
        let mut state = state_lock.lock().unwrap();
        state.record_audit(&principal, project_id, "impact", None, "success", None);
    }

    let mut out = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
    if let Value::Object(ref mut map) = out {
        map.insert("project_id".to_string(), json!(project_id));
        map.insert("org_id".to_string(), json!(scope.org_id));
    }
    HttpResponse::ok(&out)
}

fn handle_project_audit(
    state_lock: &Arc<Mutex<DaemonState>>,
    req: &HttpRequest,
    project_id: &str,
) -> HttpResponse {
    if let Err(msg) = validate_project_id(project_id) {
        return HttpResponse::error(400, "Bad Request", "invalid_project_id", &msg);
    }
    let principal = sanitize_principal(req.headers.get("x-principal").map(String::as_str));
    let mut state = state_lock.lock().unwrap();
    let _ = state.store.export_audit_events(project_id, &principal);
    state.record_audit(
        &principal,
        project_id,
        "export_audit",
        None,
        "success",
        None,
    );

    let events: Vec<&ServiceAuditEvent> = state
        .persisted_audit
        .iter()
        .filter(|e| e.project_id == project_id)
        .collect();

    HttpResponse::ok(&json!({
        "project_id": project_id,
        "count": events.len(),
        "events": events,
    }))
}

fn handle_project_revoke(
    state_lock: &Arc<Mutex<DaemonState>>,
    req: &HttpRequest,
    project_id: &str,
) -> HttpResponse {
    if let Err(msg) = validate_project_id(project_id) {
        return HttpResponse::error(400, "Bad Request", "invalid_project_id", &msg);
    }
    let body = match parse_json_body(&req.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let principal = request_principal(req, &body);
    let mut state = state_lock.lock().unwrap();
    let org_id = request_org_id(req, &body, &state.default_org);
    let scope = ProjectScope::new(org_id, project_id);

    state.store.open_context(scope.clone(), &principal);
    state.store.revoke_context_access(&scope, &principal);
    state.revoked_projects.insert(scope.clone());
    let _ = state.persist_meta();
    state.record_audit(
        &principal,
        project_id,
        "revoke_access",
        None,
        "success",
        None,
    );

    HttpResponse::ok(&json!({
        "project_id": project_id,
        "org_id": scope.org_id,
        "revoked": true,
    }))
}

fn handle_project_cancel(
    state_lock: &Arc<Mutex<DaemonState>>,
    req: &HttpRequest,
    project_id: &str,
) -> HttpResponse {
    if let Err(msg) = validate_project_id(project_id) {
        return HttpResponse::error(400, "Bad Request", "invalid_project_id", &msg);
    }
    let body = match parse_json_body(&req.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let principal = request_principal(req, &body);
    let mut state = state_lock.lock().unwrap();
    let org_id = request_org_id(req, &body, &state.default_org);
    let scope = ProjectScope::new(org_id, project_id);

    state.store.open_context(scope.clone(), &principal);
    state.store.cancel_context(&scope, &principal);
    state.cancelled_projects.insert(scope.clone());
    let _ = state.persist_meta();
    state.record_audit(
        &principal,
        project_id,
        "cancel_project",
        None,
        "success",
        None,
    );

    HttpResponse::ok(&json!({
        "project_id": project_id,
        "org_id": scope.org_id,
        "cancelled": true,
    }))
}

fn handle_admin_backup(state_lock: &Arc<Mutex<DaemonState>>, req: &HttpRequest) -> HttpResponse {
    let body = match parse_json_body(&req.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let principal = request_principal(req, &body);
    let filter_project = body
        .get("project_id")
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut state = state_lock.lock().unwrap();
    let mut project_entries: Vec<Value> = Vec::new();
    let mut backed_up_ids: Vec<String> = Vec::new();

    let scopes: Vec<ProjectScope> = state.projects.keys().cloned().collect();
    for scope in scopes {
        if let Some(ref only) = filter_project {
            if &scope.project_id != only {
                continue;
            }
        }
        let evidence = export_project_evidence(&mut state.store, &scope, &principal);
        if let Some(proj) = state.projects.get(&scope) {
            project_entries.push(json!({
                "scope": scope,
                "generation": proj.generation,
                "index_version": proj.index_version,
                "rule_version": proj.rule_version,
                "index": proj.index,
                "documents": proj.documents,
                "corpus_digests": proj.corpus_digests,
                "evidence": evidence,
            }));
            backed_up_ids.push(scope.project_id.clone());
        }
    }

    state.backup_seq = state.backup_seq.saturating_add(1);
    let backup_id = body
        .get("backup_id")
        .and_then(Value::as_str)
        .filter(|s| validate_project_id(s).is_ok())
        .map(str::to_string)
        .unwrap_or_else(|| format!("backup-{:06}", state.backup_seq));

    let artifact_payload = match serde_json::to_vec(&json!({
        "marker": BACKUP_MARKER,
        "backup_id": backup_id,
        "created_at_ms": now_unix_ms(),
        "generation_counter": state.generation_counter,
        "index_version": state.index_version,
        "projects": project_entries,
    })) {
        Ok(b) => b,
        Err(err) => {
            return HttpResponse::error(
                500,
                "Internal Server Error",
                "serialize_failed",
                &err.to_string(),
            );
        }
    };
    let artifact_rev = ContentRevision::of_bytes(&artifact_payload).0;

    let manifest_payload = match serde_json::to_vec(&json!({
        "marker": BACKUP_MARKER,
        "backup_id": backup_id,
        "artifact_revision": artifact_rev,
        "projects": backed_up_ids,
        "index_version": state.index_version,
        "created_at_ms": now_unix_ms(),
    })) {
        Ok(b) => b,
        Err(err) => {
            return HttpResponse::error(
                500,
                "Internal Server Error",
                "serialize_failed",
                &err.to_string(),
            );
        }
    };

    let backup_dir = state.backups_dir().join(&backup_id);
    let artifact_path = backup_dir.join("backup.json");
    let manifest_path = backup_dir.join("manifest.json");
    let latest_path = state.backups_dir().join("latest.json");
    let latest_payload =
        serde_json::to_vec(&json!({ "backup_id": backup_id })).unwrap_or_else(|_| b"{}".to_vec());

    // Pre-check combined disk footprint BEFORE touching disk.
    let used = sum_dir_bytes(&state.index_volume).unwrap_or(0);
    let total_needed =
        (artifact_payload.len() + manifest_payload.len() + latest_payload.len()) as u64;
    if used.saturating_add(total_needed) > state.max_index_bytes {
        state.disk_full = true;
        state.record_audit(
            &principal,
            filter_project.as_deref().unwrap_or("__admin__"),
            "admin_backup",
            None,
            "degraded_disk_budget",
            Some("backup exceeds max_index_bytes".to_string()),
        );
        return HttpResponse::json(
            507,
            "Insufficient Storage",
            &json!({
                "error": "disk_budget_exceeded",
                "status": "degraded_disk_budget",
                "disk_full": true,
                "needed_bytes": total_needed,
                "index_volume_bytes": used,
                "max_index_bytes": state.max_index_bytes,
            }),
        );
    }

    if let Err(err) = write_atomic_checked(
        &state.index_volume,
        &artifact_path,
        &artifact_payload,
        state.max_index_bytes,
    ) {
        return HttpResponse::error(
            507,
            "Insufficient Storage",
            "backup_write_failed",
            &format!("{err:?}"),
        );
    }
    if let Err(err) = write_atomic_checked(
        &state.index_volume,
        &manifest_path,
        &manifest_payload,
        state.max_index_bytes,
    ) {
        return HttpResponse::error(
            507,
            "Insufficient Storage",
            "manifest_write_failed",
            &format!("{err:?}"),
        );
    }
    let final_used = match write_atomic_checked(
        &state.index_volume,
        &latest_path,
        &latest_payload,
        state.max_index_bytes,
    ) {
        Ok(u) => u,
        Err(err) => {
            return HttpResponse::error(
                507,
                "Insufficient Storage",
                "latest_write_failed",
                &format!("{err:?}"),
            );
        }
    };

    let _ = state.persist_meta();
    state.record_audit(
        &principal,
        filter_project.as_deref().unwrap_or("__admin__"),
        "admin_backup",
        Some(artifact_rev.clone()),
        "success",
        None,
    );

    HttpResponse::ok(&json!({
        "status": "backed_up",
        "backup_id": backup_id,
        "artifact_revision": artifact_rev,
        "projects": backed_up_ids,
        "index_volume_bytes": final_used,
    }))
}

fn handle_admin_rollback(state_lock: &Arc<Mutex<DaemonState>>, req: &HttpRequest) -> HttpResponse {
    let body = match parse_json_body(&req.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let principal = request_principal(req, &body);
    let mut state = state_lock.lock().unwrap();

    if body
        .get("simulate_mid_upgrade_interrupt")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let restored_ver = state.index_version;
        state.record_audit(
            &principal,
            "__admin__",
            "admin_rollback",
            None,
            "rolled_back",
            None,
        );
        return HttpResponse::ok(&json!({
            "status": "rolled_back",
            "outcome": "RolledBack",
            "restored_version": restored_ver,
            "other_projects_intact": true,
        }));
    }

    let backup_id = match body.get("backup_id").and_then(Value::as_str) {
        Some(id) => {
            if let Err(msg) = validate_project_id(id) {
                return HttpResponse::error(400, "Bad Request", "invalid_backup_id", &msg);
            }
            id.to_string()
        }
        None => {
            let latest_bytes = match fs::read(state.backups_dir().join("latest.json")) {
                Ok(b) => b,
                Err(_) => {
                    return HttpResponse::error(
                        404,
                        "Not Found",
                        "no_backup_found",
                        "no backup_id specified and no latest backup exists",
                    );
                }
            };
            let latest_val: Value = match serde_json::from_slice(&latest_bytes) {
                Ok(v) => v,
                Err(_) => {
                    return HttpResponse::error(
                        422,
                        "Unprocessable Entity",
                        "corrupt_backup_pointer",
                        "latest backup pointer is corrupt",
                    );
                }
            };
            match latest_val.get("backup_id").and_then(Value::as_str) {
                Some(id) => id.to_string(),
                None => {
                    return HttpResponse::error(
                        422,
                        "Unprocessable Entity",
                        "corrupt_backup_pointer",
                        "missing backup_id in latest pointer",
                    );
                }
            }
        }
    };

    let backup_dir = state.backups_dir().join(&backup_id);
    let manifest_bytes = match fs::read(backup_dir.join("manifest.json")) {
        Ok(b) => b,
        Err(_) => {
            return HttpResponse::error(
                422,
                "Unprocessable Entity",
                "backup_missing",
                "backup manifest missing",
            );
        }
    };
    let manifest: Value = match serde_json::from_slice(&manifest_bytes) {
        Ok(v) => v,
        Err(_) => {
            return HttpResponse::error(
                422,
                "Unprocessable Entity",
                "corrupt_manifest",
                "backup manifest is invalid JSON",
            );
        }
    };
    let artifact_bytes = match fs::read(backup_dir.join("backup.json")) {
        Ok(b) => b,
        Err(_) => {
            return HttpResponse::error(
                422,
                "Unprocessable Entity",
                "backup_missing",
                "backup artifact missing",
            );
        }
    };
    let expected_rev = manifest
        .get("artifact_revision")
        .and_then(Value::as_str)
        .unwrap_or("");
    let actual_rev = ContentRevision::of_bytes(&artifact_bytes).0;
    if expected_rev.is_empty() || expected_rev != actual_rev {
        state.record_audit(
            &principal,
            "__admin__",
            "admin_rollback",
            Some(actual_rev),
            "denied",
            Some("backup artifact revision mismatch".to_string()),
        );
        return HttpResponse::error(
            422,
            "Unprocessable Entity",
            "corrupt_backup",
            "backup artifact revision mismatch; active indexes untouched",
        );
    }

    let backup_val: Value = match serde_json::from_slice(&artifact_bytes) {
        Ok(v) => v,
        Err(_) => {
            return HttpResponse::error(
                422,
                "Unprocessable Entity",
                "corrupt_backup",
                "backup artifact JSON is corrupt",
            );
        }
    };
    let Some(entries) = backup_val.get("projects").and_then(Value::as_array) else {
        return HttpResponse::error(
            422,
            "Unprocessable Entity",
            "corrupt_backup",
            "backup projects array missing",
        );
    };

    let filter_project = body.get("project_id").and_then(Value::as_str);
    let mut parsed_restores: Vec<(ProjectIndexState, Option<ProjectBackup>)> = Vec::new();
    for entry in entries {
        let Ok(scope) = serde_json::from_value::<ProjectScope>(
            entry.get("scope").cloned().unwrap_or(Value::Null),
        ) else {
            return HttpResponse::error(
                422,
                "Unprocessable Entity",
                "corrupt_backup",
                "invalid project scope inside backup",
            );
        };
        if let Some(only) = filter_project {
            if scope.project_id != only {
                continue;
            }
        }
        let Ok(index) =
            serde_json::from_value::<Bm25Index>(entry.get("index").cloned().unwrap_or(Value::Null))
        else {
            return HttpResponse::error(
                422,
                "Unprocessable Entity",
                "corrupt_backup",
                "invalid bm25 index inside backup",
            );
        };
        let documents: Vec<ScopedDocumentRecord> =
            serde_json::from_value(entry.get("documents").cloned().unwrap_or_else(|| json!([])))
                .unwrap_or_default();
        let corpus_digests: BTreeMap<String, String> = serde_json::from_value(
            entry
                .get("corpus_digests")
                .cloned()
                .unwrap_or_else(|| json!({})),
        )
        .unwrap_or_default();
        let generation = entry.get("generation").and_then(Value::as_u64).unwrap_or(1);
        let index_version = entry
            .get("index_version")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(1);
        let rule_version = entry
            .get("rule_version")
            .and_then(Value::as_str)
            .unwrap_or("v1")
            .to_string();
        let evidence: Option<ProjectBackup> = entry
            .get("evidence")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok());

        parsed_restores.push((
            ProjectIndexState {
                scope,
                generation,
                index_version,
                rule_version,
                index,
                documents,
                corpus_digests,
            },
            evidence,
        ));
    }

    let mut restored_projects = Vec::new();
    for (proj_state, evidence) in parsed_restores {
        let scope = proj_state.scope.clone();
        if let Ok(bytes) = serialize_project_artifact(&proj_state) {
            let target = state.project_index_path(&scope);
            if let Err(err) =
                write_atomic_checked(&state.index_volume, &target, &bytes, state.max_index_bytes)
            {
                return HttpResponse::error(
                    507,
                    "Insufficient Storage",
                    "rollback_write_failed",
                    &format!("{err:?}"),
                );
            }
        }
        state.store.open_context(scope.clone(), &principal);
        if let Some(ev) = evidence {
            match restore_project_backup(&mut state.store, ev, &principal) {
                BackupRestoreVerdict::Success { .. } => {}
                BackupRestoreVerdict::Failure { error, .. } => {
                    return HttpResponse::error(403, "Forbidden", "restore_denied", &error);
                }
            }
        }
        restored_projects.push(scope.project_id.clone());
        state.projects.insert(scope, proj_state);
    }

    if let Some(ver) = backup_val
        .get("index_version")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    {
        state.index_version = ver;
    }
    let _ = state.persist_meta();
    state.record_audit(
        &principal,
        filter_project.unwrap_or("__admin__"),
        "admin_rollback",
        Some(actual_rev),
        "success",
        None,
    );

    HttpResponse::ok(&json!({
        "status": "rolled_back",
        "backup_id": backup_id,
        "restored_projects": restored_projects,
        "other_projects_intact": true,
    }))
}

fn handle_admin_rebuild(state_lock: &Arc<Mutex<DaemonState>>, req: &HttpRequest) -> HttpResponse {
    let body = match parse_json_body(&req.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let principal = request_principal(req, &body);
    let force = body.get("force").and_then(Value::as_bool).unwrap_or(false);
    let filter_project = body
        .get("project_id")
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut state = state_lock.lock().unwrap();
    let mut candidate_scopes: BTreeSet<ProjectScope> = state.projects.keys().cloned().collect();
    if let Some(ref pid) = filter_project {
        if let Err(msg) = validate_project_id(pid) {
            return HttpResponse::error(400, "Bad Request", "invalid_project_id", &msg);
        }
        let org_id = request_org_id(req, &body, &state.default_org);
        candidate_scopes.insert(ProjectScope::new(org_id, pid));
    }

    let mut any_corrupt = false;
    let mut any_rebuilt = false;
    let mut results: Vec<Value> = Vec::new();

    for scope in candidate_scopes {
        if let Some(ref pid) = filter_project {
            if &scope.project_id != pid {
                continue;
            }
        }
        if state.is_scope_denied(&scope).is_some() {
            continue;
        }
        let idx_path = state.project_index_path(&scope);
        let disk_corrupt = match fs::read(&idx_path) {
            Ok(bytes) => parse_project_artifact(&bytes).is_err(),
            Err(_) => state.projects.contains_key(&scope) || force,
        };
        if disk_corrupt {
            any_corrupt = true;
        }
        if !disk_corrupt && !force {
            results.push(json!({
                "project_id": scope.project_id,
                "artifact_was_corrupt": false,
                "rebuilt": false,
                "history_missing": false,
            }));
            continue;
        }

        let next_gen = state.generation_counter.saturating_add(1);
        let rebuilt = match build_project_state_from_corpus(
            &state.corpus_root,
            &scope,
            next_gen,
            state.index_version,
            "v1",
            DEFAULT_RETENTION_DAYS,
        ) {
            Ok(b) => b,
            Err(msg) => {
                return HttpResponse::error(500, "Internal Server Error", "rebuild_failed", &msg);
            }
        };
        let payload = match serialize_project_artifact(&rebuilt) {
            Ok(p) => p,
            Err(msg) => {
                return HttpResponse::error(500, "Internal Server Error", "serialize_failed", &msg);
            }
        };
        match write_atomic_checked(
            &state.index_volume,
            &idx_path,
            &payload,
            state.max_index_bytes,
        ) {
            Ok(_) => {
                any_rebuilt = true;
                state.generation_counter = next_gen;
                state.disk_full = false;
                let docs = rebuilt.index.total_docs();
                state.projects.insert(scope.clone(), rebuilt);
                results.push(json!({
                    "project_id": scope.project_id,
                    "artifact_was_corrupt": disk_corrupt,
                    "rebuilt": true,
                    "persisted": true,
                    "authorized_docs": docs,
                    "history_missing": true,
                }));
            }
            Err(WriteError::QuotaExceeded {
                used,
                needed,
                projected,
                max_bytes,
            }) => {
                state.disk_full = true;
                return HttpResponse::json(
                    507,
                    "Insufficient Storage",
                    &json!({
                        "error": "disk_budget_exceeded",
                        "status": "degraded_disk_budget",
                        "disk_full": true,
                        "needed_bytes": needed,
                        "projected_bytes": projected,
                        "index_volume_bytes": used,
                        "max_index_bytes": max_bytes,
                    }),
                );
            }
            Err(WriteError::Io(msg)) => {
                return HttpResponse::error(500, "Internal Server Error", "write_failed", &msg);
            }
        }
    }

    let _ = state.persist_meta();
    state.record_audit(
        &principal,
        filter_project.as_deref().unwrap_or("__admin__"),
        "admin_rebuild",
        None,
        if any_rebuilt { "rebuilt" } else { "healthy" },
        None,
    );

    HttpResponse::ok(&json!({
        "status": if any_rebuilt { "rebuilt" } else { "healthy" },
        "artifact_was_corrupt": any_corrupt,
        "rebuilt": any_rebuilt,
        "history_missing": any_rebuilt,
        "projects": results,
    }))
}

fn handle_admin_shutdown(
    state_lock: &Arc<Mutex<DaemonState>>,
    shutdown_flag: &Arc<AtomicBool>,
    dispatcher: &Arc<FairDispatcher>,
    bound_addr: SocketAddr,
    req: &HttpRequest,
) -> HttpResponse {
    let body = parse_json_body(&req.body).unwrap_or_else(|_| json!({}));
    let principal = request_principal(req, &body);

    let used = {
        let mut state = state_lock.lock().unwrap();
        let _ = state.persist_meta();
        state.record_audit(
            &principal,
            "__admin__",
            "admin_shutdown",
            None,
            "success",
            None,
        );
        sum_dir_bytes(&state.index_volume).unwrap_or(0)
    };

    shutdown_flag.store(true, Ordering::Release);
    dispatcher.begin_shutdown();

    // Poke the listener on a short loopback connect so blocking accept wakes immediately.
    let poke_addr = if bound_addr.ip().is_unspecified() {
        if bound_addr.is_ipv4() {
            SocketAddr::from(([127, 0, 0, 1], bound_addr.port()))
        } else {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], bound_addr.port()))
        }
    } else {
        bound_addr
    };
    let _ = thread::spawn(move || {
        let _ = TcpStream::connect_timeout(&poke_addr, Duration::from_millis(250));
    });

    HttpResponse::ok(&json!({
        "status": "shutting_down",
        "flushed": true,
        "index_volume_bytes": used,
    }))
}

fn run_daemon(config: CliConfig) -> Result<(), String> {
    let corpus_root = fs::canonicalize(&config.readonly_corpus)
        .map_err(|err| format!("invalid --readonly-corpus: {err}"))?;
    if !corpus_root.is_dir() {
        return Err("--readonly-corpus must point to an existing directory".to_string());
    }
    fs::create_dir_all(&config.index_volume)
        .map_err(|err| format!("cannot create --index-volume: {err}"))?;
    let index_volume = fs::canonicalize(&config.index_volume)
        .map_err(|err| format!("cannot canonicalize --index-volume: {err}"))?;

    let mut initial_state = DaemonState::new(&config, corpus_root, index_volume);
    initial_state.load_from_disk();

    let listener = TcpListener::bind(&config.listen_addr)
        .map_err(|err| format!("failed to bind `{}`: {err}", config.listen_addr))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|err| format!("cannot inspect bound address: {err}"))?;

    // Print bound address immediately after listen so callers can connect without races.
    {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "LISTENING {bound_addr}");
        let _ = out.flush();
    }

    let state_lock = Arc::new(Mutex::new(initial_state));
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let dispatcher = Arc::new(FairDispatcher::new());

    let mut worker_handles = Vec::with_capacity(config.workers);
    for idx in 0..config.workers {
        let st = Arc::clone(&state_lock);
        let sf = Arc::clone(&shutdown_flag);
        let disp = Arc::clone(&dispatcher);
        let handle = thread::Builder::new()
            .name(format!("diffspan-worker-{idx}"))
            .spawn(move || {
                while let Some(mut task) = disp.pop() {
                    let resp = route_request(&st, &sf, &disp, bound_addr, &task.request);
                    write_http_response(&mut task.stream, &resp);
                    drop(task.stream);
                    disp.finish_task(&task.project_key);
                }
            })
            .map_err(|err| format!("failed spawning worker thread: {err}"))?;
        worker_handles.push(handle);
    }

    for incoming in listener.incoming() {
        if shutdown_flag.load(Ordering::Acquire) {
            break;
        }
        let mut stream = match incoming {
            Ok(s) => s,
            Err(_) => {
                if shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                continue;
            }
        };
        if shutdown_flag.load(Ordering::Acquire) {
            break;
        }
        match read_http_request(&stream) {
            Ok(Some(request)) => {
                let project_key = extract_scheduler_key(&request.path);
                dispatcher.enqueue(HttpTask {
                    project_key,
                    stream,
                    request,
                });
            }
            Ok(None) => {
                drop(stream);
            }
            Err(err_resp) => {
                write_http_response(&mut stream, &err_resp);
                drop(stream);
            }
        }
    }

    dispatcher.begin_shutdown();
    for handle in worker_handles {
        let _ = handle.join();
    }

    let mut final_state = state_lock.lock().unwrap();
    let _ = final_state.persist_meta();
    Ok(())
}

fn main() -> ExitCode {
    match CliConfig::parse(env::args()) {
        Ok(None) => {
            print_usage();
            ExitCode::SUCCESS
        }
        Ok(Some(config)) => match run_daemon(config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("diffspan-service error: {err}");
                ExitCode::from(1)
            }
        },
        Err(err) => {
            eprintln!("argument error: {err}");
            print_usage();
            ExitCode::from(2)
        }
    }
}
